#!/usr/bin/env python3
"""Discover and authenticate candidate build RPMs without installing any package."""

import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import stat
import subprocess
import sys


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def _network_file_identity(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid,
            info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _bounded_file(path, limit=65536):
    """Read one diagnostic file without allowing an unbounded artifact."""
    descriptor = os.open(
        Path(path), os.O_RDONLY | os.O_CLOEXEC | os.O_NONBLOCK)
    try:
        before = os.fstat(descriptor)
        if (not stat.S_ISREG(before.st_mode)
                or before.st_size > limit):
            raise ValueError('Network diagnostic input is not bounded')
        content = bytearray()
        while len(content) <= limit:
            chunk = os.read(descriptor, min(65536, limit + 1 - len(content)))
            if not chunk:
                break
            content.extend(chunk)
        after = os.fstat(descriptor)
        if (len(content) > limit
                or _network_file_identity(before) !=
                _network_file_identity(after)):
            raise ValueError('Network diagnostic file exceeds its bound')
        return bytes(content), before
    finally:
        os.close(descriptor)


def network_context(resolver=Path('/etc/resolv.conf'),
                    nsswitch=Path('/etc/nsswitch.conf'),
                    mountinfo=Path('/proc/self/mountinfo')):
    """Describe the resolver inputs presented to this exact container."""
    result = {'schema': 1, 'files': {}, 'resolv_mounts': []}
    for name, path in (('resolv.conf', Path(resolver)),
                       ('nsswitch.conf', Path(nsswitch))):
        direct = path.lstat()
        symlink_target = (os.readlink(path)
                          if stat.S_ISLNK(direct.st_mode) else None)
        content, opened = _bounded_file(path)
        direct_after = path.lstat()
        if (_network_file_identity(direct) !=
                _network_file_identity(direct_after)
                or (symlink_target is not None
                    and os.readlink(path) != symlink_target)):
            raise ValueError('Network diagnostic path changed while reading')
        resolved = path.resolve(strict=True)
        if (_network_file_identity(resolved.stat()) !=
                _network_file_identity(opened)
                or (stat.S_ISREG(direct.st_mode)
                    and _network_file_identity(direct) !=
                    _network_file_identity(opened))):
            raise ValueError('Network diagnostic target changed while reading')
        text = content.decode('utf-8', errors='strict')
        row = {
            'path': str(path),
            'kind': ('symlink' if stat.S_ISLNK(direct.st_mode)
                     else 'regular' if stat.S_ISREG(direct.st_mode)
                     else 'other'),
            'symlink_target': symlink_target,
            'resolved': str(resolved),
            'bytes': len(content),
            'sha256': hashlib.sha256(content).hexdigest(),
            'content': text,
        }
        result['files'][name] = row
    mount_content, _mount_identity = _bounded_file(
        mountinfo, 1024 * 1024)
    mount_rows = mount_content.decode(
        'utf-8', errors='strict').splitlines()
    result['resolv_mounts'] = [
        line for line in mount_rows
        if ' /etc/resolv.conf ' in line or line.endswith(' /etc/resolv.conf')]
    if len(result['resolv_mounts']) > 4:
        raise ValueError('Resolver mount evidence is ambiguous')
    return result


def inspect_image_owned_key(path, reviewed_bytes, expected_sha256,
                            expected_uid=0, expected_gid=0):
    """Describe and verify one direct, bounded regular key file."""
    result = {
        'schema': 1,
        'path': str(path),
        'kind': 'missing',
        'bytes': None,
        'uid': None,
        'gid': None,
        'mode': None,
        'links': None,
        'sha256': None,
        'matches_reviewed': False,
        'passed': False,
    }
    if (not path.is_absolute() or not isinstance(reviewed_bytes, bytes)
            or not 0 < len(reviewed_bytes) <= 65536
            or not re.fullmatch(r'[0-9a-f]{64}', expected_sha256)
            or hashlib.sha256(reviewed_bytes).hexdigest() != expected_sha256):
        result['kind'] = 'invalid-contract'
        return result
    parent = Path(path.anchor)
    try:
        for component in path.parts[1:-1]:
            parent /= component
            parent_info = parent.lstat()
            if not stat.S_ISDIR(parent_info.st_mode):
                result['kind'] = 'linked-or-nondirectory-parent'
                return result
        direct = path.lstat()
    except OSError:
        return result
    if stat.S_ISLNK(direct.st_mode):
        result['kind'] = 'symlink'
        return result
    if not stat.S_ISREG(direct.st_mode):
        result['kind'] = 'other'
        return result
    result['kind'] = 'regular'
    result['bytes'] = direct.st_size
    result['uid'] = direct.st_uid
    result['gid'] = direct.st_gid
    result['mode'] = stat.S_IMODE(direct.st_mode)
    result['links'] = direct.st_nlink
    if (direct.st_size != len(reviewed_bytes)
            or direct.st_uid != expected_uid
            or direct.st_gid != expected_gid
            or stat.S_IMODE(direct.st_mode) != 0o644
            or direct.st_nlink != 1):
        return result
    descriptor = None
    try:
        descriptor = os.open(
            path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
        before = os.fstat(descriptor)
        if ((before.st_dev, before.st_ino, before.st_size) !=
                (direct.st_dev, direct.st_ino, direct.st_size)
                or not stat.S_ISREG(before.st_mode)):
            return result
        content = bytearray()
        while len(content) <= 65536:
            chunk = os.read(descriptor, min(65536, 65537 - len(content)))
            if not chunk:
                break
            content.extend(chunk)
        after = os.fstat(descriptor)
        if ((after.st_dev, after.st_ino, after.st_size) !=
                (before.st_dev, before.st_ino, before.st_size)
                or len(content) > 65536 or len(content) != before.st_size):
            return result
    except OSError:
        return result
    finally:
        if descriptor is not None:
            os.close(descriptor)
    result['sha256'] = hashlib.sha256(content).hexdigest()
    result['matches_reviewed'] = bytes(content) == reviewed_bytes
    result['passed'] = (result['sha256'] == expected_sha256
                        and result['matches_reviewed'])
    return result


def require_keyring(output, fingerprint):
    rows = [line.split() for line in output.splitlines() if line.strip()]
    if len(rows) != 1 or rows[0][0].upper() != fingerprint:
        raise ValueError('RPM keyring must contain only the pinned Fedora key')


def require_verified_rpm(status, output, fingerprint):
    if status != 0:
        raise ValueError('RPM verification command failed')
    elements = [line.strip() for line in output.splitlines() if line.startswith((' ', '\t'))]
    if not elements or any(not line.endswith(': OK') for line in elements):
        raise ValueError('RPM contains failed or unrecognized verification elements')
    signatures = [line for line in elements if ' signature,' in line.lower()]
    if not signatures or not any(line.startswith('Payload ') and ' digest: OK' in line for line in elements):
        raise ValueError('RPM needs a verified signature and payload digest, not digest-only success')
    for line in signatures:
        match = re.search(r'key fingerprint: ([0-9a-fA-F]{40}): OK$', line)
        if not match or fingerprint != match[1].upper():
            raise ValueError('Unexpected RPM signing key')


def package_specs(requirements):
    """Return the reviewed package specs accepted by the shared DNF workflow."""
    packages = requirements.get('packages')
    if (not isinstance(packages, list) or not packages
            or any(not isinstance(spec, str) or not spec or spec.startswith('-')
                   for spec in packages)):
        raise ValueError('Package requirements are invalid')
    return packages


def container_package_names(requirements):
    """Return strict package names suitable for installed-root RPM queries."""
    packages = package_specs(requirements)
    if (len(packages) != len(set(packages))
            or any(any(character.isspace() for character in name) for name in packages)):
        raise ValueError('Container runtime requirements must be duplicate-free package names')
    return packages


def validate_installed_roots(requirements, roots):
    """Bind candidate roots to the exact NEVRAs already in the selected base."""
    packages = container_package_names(requirements)
    if not isinstance(roots, dict) or list(roots) != packages:
        raise ValueError('Installed package roots are incomplete or reordered')
    for name, nevra in roots.items():
        if (not isinstance(nevra, str) or not nevra.startswith(name + '-')
                or any(character.isspace() for character in nevra)):
            raise ValueError('Installed package root is not an exact NEVRA')
    return roots


def requires_offline_closure(requirements):
    """Select the stricter retained-closure path only for the runtime profile."""
    return requirements.get('profile') == 'container-runtime'


def is_headless_selinux(requirements):
    return requirements.get('profile') == 'headless-selinux-build-requirements'


def rpm_row_nevra(row):
    """Convert the canonical five-field inventory row to RPM's NEVRA form."""
    fields = row.split('\t')
    if len(fields) != 5 or any(not field for field in fields):
        raise ValueError('Malformed base RPM inventory row')
    name, epoch, version, release, architecture = fields
    if not epoch.isdigit():
        raise ValueError('Malformed base RPM epoch')
    version_part = version if epoch == '0' else epoch + ':' + version
    return name, f'{name}-{version_part}-{release}.{architecture}'


def canonical_rpm_inventory(rows):
    """Return the exact bounded digest used by the headless base inventory."""
    if (not isinstance(rows, list) or not 0 < len(rows) <= 10000
            or rows != sorted(set(rows))):
        raise ValueError('Base RPM inventory is not canonical')
    for row in rows:
        rpm_row_nevra(row)
    canonical = ('\n'.join(rows) + '\n').encode()
    if len(canonical) > 4 * 1024**2:
        raise ValueError('Base RPM inventory is too large')
    return {'count': len(rows),
            'sha256': hashlib.sha256(canonical).hexdigest()}


def validate_headless_base(requirements, rows):
    """Bind GCC discovery to the retained child inventory and build tools."""
    if not is_headless_selinux(requirements):
        return None
    base = requirements.get('base')
    required = requirements.get('inherited_removal_nevras')
    if (not isinstance(base, dict)
            or canonical_rpm_inventory(rows) != base.get('rpm_inventory')
            or not isinstance(required, list) or not required):
        raise ValueError('Headless base RPM inventory differs from requirements')
    inherited = {}
    for row in rows:
        name, nevra = rpm_row_nevra(row)
        if name == 'gcc':
            raise ValueError('Headless base unexpectedly contains GCC')
        if nevra in required:
            inherited[name] = nevra
    if sorted(inherited.values()) != sorted(required):
        raise ValueError('Headless inherited build packages changed')
    return inherited


def resolve_command(requirements, installed_roots=None):
    """Return the fixed no-transaction command for one reviewed package profile."""
    packages = package_specs(requirements)
    command = ['dnf5', '--config=/inputs/dnf.conf', '--releasever=45', '--assumeyes',
               '--disable-plugin=*']
    if requires_offline_closure(requirements):
        # The selected Secureblue base already contains the engine packages.
        # `install --downloadonly` therefore resolves an empty transaction.
        # DNF5's download command with --alldeps intentionally retains the
        # complete repository closure even when those packages are installed.
        roots = validate_installed_roots(requirements, installed_roots)
        return command + ['download', '--resolve', '--alldeps',
                          '--destdir', '/output/rpms', '--', *roots.values()]
    return command + ['install', '--downloadonly', '--', *packages]


def require_downloaded_roots(installed_roots, downloaded_nevras):
    """Require every exact installed root in the signed downloaded set."""
    expected = set(installed_roots.values())
    observed = set(downloaded_nevras)
    if not expected.issubset(observed):
        raise ValueError('Downloaded RPM roots differ from the selected base')
    return sorted(expected)


def offline_closure_commands(packages):
    """Build the fixed empty-database transaction without requiring chroot."""
    rpm_directory = Path('/output/rpms')
    database = Path('/output/closure-rpmdb')
    if (not isinstance(packages, list) or not packages
            or any(not isinstance(package, Path) or package.parent != rpm_directory
                   or package.name == '' or not package.name.endswith('.rpm')
                   for package in packages)):
        raise ValueError('Offline closure package paths changed')
    prefix = ['rpm', '--dbpath', str(database)]
    query = prefix + ['-qa', '--qf', '%{NEVRA}\n']
    return {
        'init': prefix + ['--initdb'],
        'query': query,
        'test': prefix + [
            '--test', '--noscripts', '--notriggers', '--nosignature', '--ignoresize', '-Uvh',
            *[str(package) for package in packages],
        ],
    }


def main():
    if not Path('/run/.containerenv').exists() or os.geteuid() != 0:
        raise SystemExit('Use the disposable hosted Fedora discovery container')
    from guest_inventory import require_fedora_family
    require_fedora_family(platform.freedesktop_os_release())
    group = Path('/sys/fs/cgroup') / Path(Path('/proc/self/cgroup').read_text().strip().split('::', 1)[1]).relative_to('/')
    limits = {name: (group / name).read_text().strip() for name in ('memory.max', 'memory.swap.max', 'cpu.max', 'pids.max')}
    require((limits == {'memory.max': '2147483648', 'memory.swap.max': '0', 'cpu.max': '100000 100000', 'pids.max': '128'}), "Validation failed: limits == {'memory.max': '2147483648', 'memory.swap.max': '0', 'cpu.max': '100000 100000', 'pids.max': '128'}")
    inputs, output = Path('/inputs'), Path('/output')
    trust = json.loads((inputs / 'fedora-package-trust.json').read_text())
    requirements = json.loads((inputs / 'build-requirements.json').read_text())
    headless = is_headless_selinux(requirements)
    require((trust['release'] == platform.freedesktop_os_release()['VERSION_ID'] == '45'), "Validation failed: trust['release'] == platform.freedesktop_os_release()['VERSION_ID'] == '45'")
    require((trust['architecture'] == platform.machine() == 'x86_64'), "Validation failed: trust['architecture'] == platform.machine() == 'x86_64'")
    key = inputs / 'fedora-45-primary.asc'
    require((digest(key) == trust['key']['sha256']), "Validation failed: digest(key) == trust['key']['sha256']")
    evidence = output / 'evidence'
    evidence.mkdir()
    if headless:
        if (trust.get('source', {}).get('index') != requirements['base']['index']
                or trust['source'].get('child') != requirements['base']['child']
                or trust['source'].get('rpm_inventory') !=
                    requirements['base']['rpm_inventory']
                or trust.get('os_qualified') is not False):
            raise ValueError('Headless trust does not select the exact base')
        image_key_result = inspect_image_owned_key(
            Path(trust['source']['path']), key.read_bytes(),
            trust['key']['sha256'])
        (evidence / 'image-owned-key.json').write_text(
            json.dumps(image_key_result, indent=2) + '\n')
        if not image_key_result['passed']:
            raise ValueError('Image-owned Fedora key differs from reviewed bytes')
    fingerprint = trust['key']['fingerprint']
    rpms = output / 'rpms'
    rpms.mkdir()
    record = {'schema': 1, 'scope': 'Candidate RPM download and signature verification; no package install or build',
              'base': requirements['base'] if headless else trust['source']['image'],
              'key': trust['key'], 'requirements': requirements,
              'limits': limits, 'commands': [], 'packages': [], 'passed': False, 'os_qualified': False}

    def save():
        (evidence / 'result.json').write_text(json.dumps(record, indent=2) + '\n')

    def run(name, command, timeout=30, check=True):
        record['active_command'] = {'name': name, 'command': command}
        save()
        result = subprocess.run(command, capture_output=True, text=True, timeout=timeout)
        (evidence / (name + '.log')).write_text(result.stdout + result.stderr)
        record['commands'].append({'name': name, 'command': command, 'exit_code': result.returncode})
        del record['active_command']
        save()
        if check:
            result.check_returncode()
        return result

    rpm_query = ['rpm', '-qa', '--qf', '%{NAME}\t%{EPOCHNUM}\t%{VERSION}\t%{RELEASE}\t%{ARCH}\n']
    before = sorted(run('installed-before', rpm_query).stdout.splitlines())
    if headless:
        record['inherited_base_nevras'] = validate_headless_base(
            requirements, before)
        record['base_inventory_verified'] = True
        save()
    for name in ('keyring', 'empty-keyring', 'rpmdb', 'gnupg'):
        (output / name).mkdir(mode=0o700)
    gpg = run('public-key', ['gpg', '--homedir', str(output / 'gnupg'), '--batch', '--no-options',
                             '--with-colons', '--show-keys', str(key)])
    require(([line.split(':')[9] for line in gpg.stdout.splitlines() if line.startswith('fpr:')] == [fingerprint]), "Validation failed: [line.split(':')[9] for line in gpg.stdout.splitlines() if line.startswith('fpr:')] == [fingerprint]")
    rpmkeys = ['rpmkeys', '--define', '_keyring fs', '--define', '_keyringpath /output/keyring',
               '--dbpath', '/output/rpmdb', '--define', '_pkgverify_level all']
    try:
        run('import-key', rpmkeys + ['--import', str(key)])
        require_keyring(run('keyring', rpmkeys + ['--list']).stdout, fingerprint)
        container_runtime = requires_offline_closure(requirements)
        installed_roots = None
        if container_runtime:
            installed_roots = {}
            for index, name in enumerate(container_package_names(requirements)):
                query = run(f'installed-root-{index:03}',
                            ['rpm', '-q', '--qf', '%{NEVRA}\n', '--', name])
                rows = [line.strip() for line in query.stdout.splitlines() if line.strip()]
                if len(rows) != 1:
                    raise ValueError('Selected base does not contain exactly one requested root')
                installed_roots[name] = rows[0]
            validate_installed_roots(requirements, installed_roots)
            record['installed_root_nevras'] = installed_roots
            save()
        if headless:
            (evidence / 'network-context.json').write_text(
                json.dumps(network_context(), indent=2) + '\n')
            run('dns-preflight',
                ['/usr/bin/getent', 'ahostsv4',
                 'mirrors.fedoraproject.org'], timeout=15)
        # The root filesystem is read-only. DNF gets only the two reviewed Fedora
        # repos and private cache/log/state paths. Both command forms only download.
        command = resolve_command(requirements, installed_roots)
        run('resolve-download', command, timeout=1200)
        packages = sorted(rpms.glob('*.rpm'))
        if not packages or len(packages) > 512 or sum(p.stat().st_size for p in packages) > 2 * 1024**3:
            raise ValueError('Unexpected empty or excessive candidate package set')
        downloaded_nevras = []
        for index, package in enumerate(packages):
            require((package.is_file() and not package.is_symlink()), 'Validation failed: package.is_file() and (not package.is_symlink())')
            verified = run(f'rpm-{index:03}-signature', rpmkeys + ['--checksig', '--verbose', str(package)], check=False)
            require_verified_rpm(verified.returncode, verified.stdout, fingerprint)
            query_format = ('%{NAME}\t%{NEVRA}\t%{VENDOR}\t%{LICENSE}\n'
                            if headless else
                            '%{NEVRA}\t%{VENDOR}\t%{LICENSE}\n')
            query = run(f'rpm-{index:03}-identity',
                        ['rpm', '-qp', '--qf', query_format, str(package)])
            fields = query.stdout.strip().split('\t')
            if headless:
                name, nevra, vendor, license_name = fields
            else:
                nevra, vendor, license_name = fields
            if nevra in downloaded_nevras:
                raise ValueError('Candidate closure contains a duplicate NEVRA')
            downloaded_nevras.append(nevra)
            row = {'filename': package.name, 'bytes': package.stat().st_size,
                   'sha256': digest(package), 'nevra': nevra, 'vendor': vendor,
                   'license': license_name, 'signature_verified': True,
                   'key_fingerprint': fingerprint}
            if headless:
                row['name'] = name
            record['packages'].append(row)
            save()
        if headless:
            gcc = [row for row in record['packages'] if row['name'] == 'gcc']
            if len(gcc) != 1:
                raise ValueError('Candidate delta needs exactly one GCC root RPM')
            record['requested_root_nevras'] = {'gcc': gcc[0]['nevra']}
            save()
        if container_runtime:
            record['downloaded_root_nevras'] = require_downloaded_roots(
                installed_roots, downloaded_nevras)
            closure_database = output / 'closure-rpmdb'
            closure_database.mkdir(mode=0o700)
            closure = offline_closure_commands(packages)
            run('closure-rpmdb-init', closure['init'])
            closure_before = run('closure-installed-before', closure['query']).stdout
            if closure_before:
                raise ValueError('Offline closure database is not empty')
            run('offline-closure-test', closure['test'], timeout=1200)
            closure_after = run('closure-installed-after', closure['query']).stdout
            if closure_after:
                raise ValueError('Offline closure test installed packages')
            for package, row in zip(packages, record['packages'], strict=True):
                if package.stat().st_size != row['bytes'] or digest(package) != row['sha256']:
                    raise ValueError('Candidate RPM changed after closure verification')
            record['offline_closure_verified'] = True
            record['closure_package_count'] = len(packages)
            save()
        probe = max(packages, key=lambda p: p.stat().st_size)
        empty = rpmkeys.copy()
        empty[empty.index('_keyringpath /output/keyring')] = '_keyringpath /output/empty-keyring'
        missing = run('missing-key-control', empty + ['--checksig', '--verbose', str(probe)], check=False)
        require((missing.returncode != 0), 'An untrusted key must fail real RPM verification')
        tampered = output / 'tampered.rpm'
        shutil.copyfile(probe, tampered)
        with tampered.open('r+b') as stream:
            stream.seek(tampered.stat().st_size // 2)
            byte = stream.read(1)
            stream.seek(-1, 1)
            stream.write(bytes([byte[0] ^ 1]))
        invalid = run('tampered-package-control', rpmkeys + ['--checksig', '--verbose', str(tampered)], check=False)
        require((invalid.returncode != 0), 'Changed package bytes must fail real RPM verification')
        tampered.unlink()
        after = sorted(run('installed-after', rpm_query).stdout.splitlines())
        require((before == after), 'Discovery must not change installed packages')
        if headless:
            if (canonical_rpm_inventory(after) !=
                    requirements['base']['rpm_inventory']
                    or validate_headless_base(requirements, after) !=
                    record['inherited_base_nevras']):
                raise ValueError('Headless base changed during package discovery')
        record['installed_packages_unchanged'] = True
        record['negative_controls'] = {'missing_key_rejected': True, 'tampered_package_rejected': True}
        record['passed'] = True
        save()
    except BaseException as error:
        record['failure'] = str(error)
        save()
        raise
    finally:
        final = {name: (group / name).read_text().strip() for name in (*limits, 'memory.peak', 'memory.events', 'cpu.stat')}
        (evidence / 'cgroup-final.json').write_text(json.dumps(final, indent=2) + '\n')
        require((all(final[name] == value for name, value in limits.items())), 'Validation failed: all((final[name] == value for name, value in limits.items()))')


if __name__ == '__main__':
    main()
