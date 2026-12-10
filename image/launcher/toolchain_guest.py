#!/usr/bin/env python3
"""Install only the signed Go compiler in a disposable Fedora build stage."""

import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


# This compiler stage is disposable: it has no network, no product output mount
# and is never a product layer. The reviewed seven-package closure (hosted
# discovery run 48624940273) carries tesseract 5.5.5, whose two libraries
# replace exactly these packages of the selected base; the old identities were
# recorded by hosted run 48630089309. Any other replacement, version or count
# is refused.
REVIEWED_PACKAGE_NAMES = frozenset({
    'go-filesystem', 'golang', 'golang-bin', 'golang-src', 'tesseract', 'tesseract-common', 'tesseract-libs'})
REVIEWED_BASE_UPGRADES = {
    'tesseract-common': ('tesseract-common\t0\t5.5.4\t1.fc45\tnoarch',
                         'tesseract-common\t0\t5.5.5\t1.fc45\tnoarch'),
    'tesseract-libs': ('tesseract-libs\t0\t5.5.4\t1.fc45\tx86_64',
                       'tesseract-libs\t0\t5.5.5\t1.fc45\tx86_64'),
}


def require_reviewed_transaction(before, after, expected, upgrades):
    """Accept additions plus exactly the named old-to-new base replacements."""
    if not before or not expected or any(len(rows) != len(set(rows)) for rows in (before, after, expected)):
        raise ValueError('Missing or ambiguous package transaction')
    if any(len(row.split('\t')) != 5 or not all(row.split('\t')) for row in [*before, *after, *expected]):
        raise ValueError('Malformed package identity')
    retired = set()
    for name, pair in upgrades.items():
        if (len(pair) != 2 or pair[0] == pair[1]
                or any(len(row.split('\t')) != 5 or row.split('\t')[0] != name for row in pair)
                or [row for row in before if row.split('\t')[0] == name] != [pair[0]]
                or [row for row in expected if row.split('\t')[0] == name] != [pair[1]]):
            raise ValueError('A reviewed base upgrade is absent or differs from its exact old and new identity')
        retired.add(pair[0])
    if {row.split('\t')[0] for row in before} & {row.split('\t')[0] for row in expected} != set(upgrades):
        raise ValueError('A candidate would replace an unreviewed base package')
    kept = set(before)-retired
    if kept & set(expected) or set(after) != kept | set(expected):
        raise ValueError('The transaction must preserve the remaining base and add only reviewed packages')


def main():
    if os.geteuid() != 0 or not Path('/run/.containerenv').exists():
        raise SystemExit('Use the disposable authenticated Fedora runtime container')
    from guest_inventory import require_fedora_family
    from resolve_packages import require_keyring, require_verified_rpm
    from go_identity import require_compiler
    require_fedora_family(platform.freedesktop_os_release())
    inputs, output = Path('/inputs'), Path('/output')
    evidence = output / 'toolchain-evidence'
    evidence.mkdir()
    group = Path('/sys/fs/cgroup') / Path(Path('/proc/self/cgroup').read_text().strip().split('::', 1)[1]).relative_to('/')
    limits = {name: (group / name).read_text().strip() for name in ('memory.max', 'memory.swap.max', 'cpu.max', 'pids.max')}
    require((limits == {'memory.max': '2147483648', 'memory.swap.max': '0', 'cpu.max': '100000 100000', 'pids.max': '128'}), "Validation failed: limits == {'memory.max': '2147483648', 'memory.swap.max': '0', 'cpu.max': '100000 100000', 'pids.max': '128'}")
    lock = json.loads((inputs / 'build-rpms.lock.json').read_text())
    key = inputs / 'fedora-45-primary.asc'
    require((digest(key) == lock['key']['sha256']), "Validation failed: digest(key) == lock['key']['sha256']")
    record = {'passed': False, 'os_qualified': False, 'limits': limits, 'commands': [],
              'scope': 'Disposable signed Go compiler installation only; no product installation or acceptance'}

    def save():
        (evidence / 'result.json').write_text(json.dumps(record, indent=2) + '\n')

    def run(name, command, timeout=60):
        record['active_command'] = {'name': name, 'command': command}
        save()
        result = subprocess.run(command, capture_output=True, text=True, timeout=timeout)
        (evidence / (name + '.log')).write_text(result.stdout + result.stderr)
        record['commands'].append({'name': name, 'command': command, 'exit_code': result.returncode})
        del record['active_command']
        save()
        result.check_returncode()
        return result

    try:
        format_string = '%{NAME}\t%{EPOCHNUM}\t%{VERSION}\t%{RELEASE}\t%{ARCH}\n'
        query = ['rpm', '-qa', '--qf', format_string]
        before = sorted(run('installed-before', query).stdout.splitlines())
        for name in ('keyring', 'rpmdb', 'empty-repos'):
            (output / name).mkdir(mode=0o700)
        rpmkeys = ['rpmkeys', '--define', '_keyring fs', '--define', '_keyringpath /output/keyring',
                   '--dbpath', '/output/rpmdb', '--define', '_pkgverify_level all']
        run('import-key', rpmkeys + ['--import', str(key)])
        require_keyring(run('keyring', rpmkeys + ['--list']).stdout, lock['key']['fingerprint'])
        packages, expected = [], []
        for index, row in enumerate(lock['packages']):
            path = inputs / 'packages/rpms' / row['filename']
            require((path.name == row['filename'] and path.is_file() and not path.is_symlink()), "Validation failed: path.name == row['filename'] and path.is_file() and (not path.is_symlink())")
            require((path.stat().st_size == row['bytes'] and digest(path) == row['sha256']), "Validation failed: path.stat().st_size == row['bytes'] and digest(path) == row['sha256']")
            response = run(f'rpm-{index:03}-signature', rpmkeys + ['--checksig', '--verbose', str(path)])
            require_verified_rpm(response.returncode, response.stdout, lock['key']['fingerprint'])
            identities = run(f'rpm-{index:03}-identity', ['rpm', '-qp', '--qf', format_string, str(path)]).stdout.splitlines()
            require((len(identities) == 1 and identities[0] not in before), 'Validation failed: len(identities) == 1 and identities[0] not in before')
            expected += identities
            packages.append(str(path))
        require((len(packages) == len(REVIEWED_PACKAGE_NAMES) == 7 and not any((output / 'empty-repos').iterdir())), "Validation failed: len(packages) == len(REVIEWED_PACKAGE_NAMES) == 7 and (not any((output / 'empty-repos').iterdir()))")
        require(({row['nevra'].rsplit('-', 2)[0] for row in lock['packages']} == REVIEWED_PACKAGE_NAMES), "Validation failed: {row['nevra'].rsplit('-', 2)[0] for row in lock['packages']} == REVIEWED_PACKAGE_NAMES")
        retired = {old for old, _ in REVIEWED_BASE_UPGRADES.values()}
        require_reviewed_transaction(before, sorted((set(before) - retired) | set(expected)), expected, REVIEWED_BASE_UPGRADES)
        run('offline-runtime-install', ['dnf5', '--assumeyes', '--disable-plugin=*',
                                       '--setopt=reposdir=/output/empty-repos', '--setopt=localpkg_gpgcheck=True',
                                       '--setopt=install_weak_deps=False', '--setopt=tsflags=nodocs',
                                       'install', '--', *packages], timeout=300)
        after = sorted(run('installed-after', query).stdout.splitlines())
        require_reviewed_transaction(before, after, expected, REVIEWED_BASE_UPGRADES)
        record['added_packages'] = sorted(expected)
        record['all_base_packages_unchanged'] = False
        record['reviewed_base_upgrades'] = sorted(list(pair) for pair in REVIEWED_BASE_UPGRADES.values())
        compiler_env = ['env', 'GOTOOLCHAIN=local', 'GOENV=off', 'GOPROXY=off', 'CGO_ENABLED=1']
        version = run('go-version', compiler_env+['go', 'version']).stdout.strip()
        record['go_version'] = version
        identity = json.loads(run('go-identity', compiler_env+['go', 'env', '-json',
                                  'GOVERSION', 'GOOS', 'GOARCH', 'GOTOOLCHAIN', 'CGO_ENABLED', 'GOEXPERIMENT']).stdout)
        record['go_identity'] = identity
        require_compiler(identity)
        record['ocr_tool_version'] = run('ocr-tool-version', ['/usr/bin/tesseract', '--version']).stdout.strip()
        record['passed'] = True
    except Exception as error:
        record['failure'] = type(error).__name__ + ': ' + str(error)
        raise
    finally:
        record['cgroup_final'] = {name: (group / name).read_text().strip()
                                  for name in (*limits, 'memory.peak', 'memory.events', 'cpu.stat')}
        save()


if __name__ == '__main__':
    main()
