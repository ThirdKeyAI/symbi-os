"""Verify and install the exact runtime libraries and experimental desktop tools."""
import json
import os
from pathlib import Path
import platform

try:
    from image.desktop.inputs import required_package_delta, require_transaction
    from image.desktop.repository_trust import repository_trust_snapshot
    from image.walker.inputs import require_package_identity
    from image.assembly.runtime_install import digest, snapshot_crypto_configuration
    from image.hyprland.resolve_packages import require_keyring, require_verified_rpm
    from image.hyprland.guest_inventory import require_fedora_family
    from image.launcher.probes.bounded_process import run_bounded
except ModuleNotFoundError:  # Copied standalone into the image-build input mount.
    from inputs import required_package_delta, require_transaction
    from repository_trust import repository_trust_snapshot
    from package_identity import require_package_identity
    from runtime_install import digest, snapshot_crypto_configuration
    from resolve_packages import require_keyring, require_verified_rpm
    from guest_inventory import require_fedora_family
    from bounded_process import run_bounded


RUNTIME_NAMES = {'libeis', 'muParser', 'tomlplusplus', 'gtk4-layer-shell',
                 'openssl3-libs', 'iniparser'}
TOOL_NAMES = {
    'bat', 'btop', 'compat-lua-libs', 'eza', 'fastfetch', 'fd-find', 'jemalloc',
    'lazygit', 'libgit2_1.9', 'libluv', 'libtree-sitter', 'libutempter', 'libvterm',
    'llhttp', 'lua5.1-lpeg', 'luajit', 'luajit2.1-luv', 'neovim', 'pamixer',
    'ripgrep', 'tmux', 'unibilium', 'yyjson', 'zoxide',
}
BASE_PRESENT_NAMES = {'bash-completion', 'brightnessctl', 'ffmpegthumbnailer', 'fzf',
                      'grim', 'imv', 'jq', 'playerctl', 'slurp', 'wl-clipboard'}
BASE_PRESENT_ROWS = {
    'bash-completion\t1\t2.18\t1.fc45\tnoarch',
    'brightnessctl\t0\t0.5.1\t17.fc45\tx86_64',
    'ffmpegthumbnailer\t0\t2.3.0\t4.fc45\tx86_64',
    'fzf\t0\t0.75.0\t2.fc45\tx86_64',
    'grim\t0\t1.5.0\t4.fc45\tx86_64',
    'imv\t0\t5.0.1\t4.fc45\tx86_64',
    'jq\t0\t1.8.2\t5.fc45\tx86_64',
    'playerctl\t0\t2.4.1\t13.fc45\tx86_64',
    'slurp\t0\t1.5.0\t7.fc45\tx86_64',
    'wl-clipboard\t0\t2.3.0\t2.fc45\tx86_64',
}


def require_combined_lock(lock):
    if (not isinstance(lock, dict) or lock.get('schema') != 2
            or any(lock.get(flag) is not False for flag in
                   ('qualified', 'packages_selected', 'security_qualified',
                    'os_qualified', 'release_qualified'))
            or lock.get('development_image_included') is not True):
        raise ValueError('Expected an unqualified experimental desktop package selection')
    runtime = lock.get('runtime_packages')
    tools = lock.get('development_packages')
    packages = lock.get('packages')
    base_packages = lock.get('required_base_packages')
    runtime_names = set()
    if isinstance(runtime, list):
        for row in runtime:
            if not isinstance(row, dict):
                continue
            matches = [name for name in RUNTIME_NAMES
                       if row.get('name') == name or row.get('nevra', '').startswith(name + '-')]
            if len(matches) == 1:
                runtime_names.add(matches[0])
    if (not isinstance(runtime, list) or len(runtime) != 6
            or not isinstance(tools, list) or len(tools) != 24
            or not isinstance(packages, list) or packages != runtime + tools
            or not isinstance(base_packages, list) or len(base_packages) != 10
            or {row.split('\t')[0] for row in base_packages
                if isinstance(row, str) and len(row.split('\t')) == 5} != BASE_PRESENT_NAMES
            or set(base_packages) != BASE_PRESENT_ROWS
            or len({row.get('filename') for row in packages if isinstance(row, dict)}) != 30
            or runtime_names != RUNTIME_NAMES
            or {row.get('name') for row in tools} != TOOL_NAMES):
        raise ValueError('Expected six runtime and 24 exact desktop tool packages')
    return runtime, tools, packages, base_packages


def main():
    inputs, output = Path('/symbi-build-inputs'), Path('/symbi-build-evidence')
    if (os.geteuid() != 0 or not (Path('/run/.containerenv').exists() or Path('/.dockerenv').exists())
            or not inputs.is_dir() or not output.is_mount()):
        raise SystemExit('Use the isolated image build with its private evidence mount')
    release = platform.freedesktop_os_release()
    require_fedora_family(release)
    if release['VERSION_ID'] != '45': raise ValueError('Runtime packages require Fedora 45')
    group = Path('/sys/fs/cgroup')/Path(Path('/proc/self/cgroup').read_text().strip().split('::', 1)[1]).relative_to('/')
    limits = {n: (group/n).read_text().strip() for n in ('memory.max', 'memory.swap.max', 'cpu.max', 'pids.max')}
    if any(limits[n] != value for n, value in {'memory.max':'2147483648', 'memory.swap.max':'0', 'cpu.max':'100000 100000'}.items()):
        raise ValueError('Image RUN memory/CPU/swap limits differ from the reviewed build')
    # The hosted controller separately records the enclosing 128-task cgroup.
    # Buildah does not expose a pids-limit build flag on the selected host.
    if sorted(p.name for p in Path('/sys/class/net').iterdir()) != ['lo']:
        raise ValueError('Offline image assembly must have only loopback')
    lock = json.loads((inputs/'combined-lock.json').read_text())
    runtime_packages, tool_packages, selected_packages, base_packages = require_combined_lock(lock)
    key = inputs/'fedora-45-primary.asc'
    if digest(key) != lock['key']['sha256']: raise ValueError('Fedora key changed')
    record = {'passed': False, 'os_qualified': False, 'security_qualified': False,
              'release_qualified': False, 'packages_selected': False,
              'development_image_included': True, 'crypto_policy_qualified': False,
              'limits': limits, 'commands': [], 'target_base': lock['target_base'],
              'scope': 'Exact offline runtime and experimental desktop-tool installation; package, security, boot and release acceptance remain separate'}

    def save(): (output/'result.json').write_text(json.dumps(record, indent=2)+'\n')

    def run(name, command, timeout=60):
        record['active_command'] = {'name': name, 'command': command}; save()
        result = run_bounded(command, output/(name+'-stdout.log'), output/(name+'-stderr.log'), timeout, 1024**2)
        record['commands'].append({'name': name, 'exit_code': result.returncode})
        del record['active_command']; save(); result.check_returncode()
        return result

    try:
        before_config = snapshot_crypto_configuration(Path('/'))
        (output/'crypto-before.json').write_text(json.dumps(before_config, indent=2)+'\n')
        before_trust = repository_trust_snapshot(Path('/'))
        (output/'repository-trust-before.json').write_text(json.dumps(before_trust, indent=2)+'\n')
        fmt = '%{NAME}\t%{EPOCHNUM}\t%{VERSION}\t%{RELEASE}\t%{ARCH}\n'
        before = sorted(run('installed-before', ['rpm', '-qa', '--qf', fmt]).stdout.splitlines())
        if not set(base_packages).issubset(before):
            raise ValueError('Selected-base desktop roots changed or are missing from the target image')
        gpg_before = sorted(run('installed-gpg-before', ['rpm', '-qa', 'gpg-pubkey*', '--qf',
                                                          '%{NAME}\t%{VERSION}\t%{RELEASE}\n']).stdout.splitlines())
        for name in ('keyring', 'rpmdb', 'empty-repos', 'dnf-cache'): (output/name).mkdir(mode=0o700)
        rpmkeys = ['rpmkeys', '--define', '_keyring fs', '--define', '_keyringpath '+str(output/'keyring'),
                   '--dbpath', str(output/'rpmdb'), '--define', '_pkgverify_level all']
        run('import-key', rpmkeys+['--import', str(key)])
        require_keyring(run('keyring', rpmkeys+['--list']).stdout, lock['key']['fingerprint'])
        identities, packages = [], {}
        for index, row in enumerate(selected_packages):
            path = inputs/'rpms'/row['filename']
            if (path.name != row['filename'] or path.is_symlink() or not path.is_file()
                    or path.stat().st_size != row['bytes'] or digest(path) != row['sha256']
                    or row.get('signature_verified') is not True or row['key_fingerprint'] != lock['key']['fingerprint']):
                raise ValueError('Runtime package bytes or signing identity changed')
            signature = run(f'rpm-{index}-signature', rpmkeys+['--checksig', '--verbose', str(path)])
            require_verified_rpm(signature.returncode, signature.stdout, lock['key']['fingerprint'])
            rows = run(f'rpm-{index}-identity', ['rpm', '-qp', '--qf', fmt, str(path)]).stdout.splitlines()
            if len(rows) != 1: raise ValueError('Ambiguous package identity')
            require_package_identity(rows[0], row['nevra'])
            identities.append(rows[0]); packages[rows[0]] = str(path)
        if {row.split('\t')[0] for row in identities[:len(runtime_packages)]} != RUNTIME_NAMES:
            raise ValueError('Unexpected runtime package provider')
        if {row.split('\t')[0] for row in identities[len(runtime_packages):]} != TOOL_NAMES:
            raise ValueError('Unexpected desktop tool package provider')
        delta = required_package_delta(before, identities)
        if delta:
            run('offline-install', ['dnf5', '--assumeyes', '--disable-plugin=*', '--setopt=reposdir='+str(output/'empty-repos'),
                                   '--setopt=cachedir='+str(output/'dnf-cache'), '--setopt=localpkg_gpgcheck=True',
                                   '--setopt=install_weak_deps=False', '--setopt=tsflags=nodocs',
                                   'install', '--', *[packages[row] for row in delta]], 600)
        after = sorted(run('installed-after', ['rpm', '-qa', '--qf', fmt]).stdout.splitlines())
        gpg_after = sorted(run('installed-gpg-after', ['rpm', '-qa', 'gpg-pubkey*', '--qf',
                                                        '%{NAME}\t%{VERSION}\t%{RELEASE}\n']).stdout.splitlines())
        require_transaction(before, after, identities)
        after_config = snapshot_crypto_configuration(Path('/'))
        (output/'crypto-after.json').write_text(json.dumps(after_config, indent=2)+'\n')
        if any(after_config.get(k) != v for k, v in before_config.items()):
            raise ValueError('Original base crypto configuration changed')
        after_trust = repository_trust_snapshot(Path('/'))
        (output/'repository-trust-after.json').write_text(json.dumps(after_trust, indent=2)+'\n')
        if gpg_after != gpg_before or after_trust != before_trust:
            raise ValueError('Offline desktop transaction changed repository or key configuration')
        compatibility = Path('/etc/pki/tls/openssl3.cnf')
        if compatibility.is_symlink() or not compatibility.is_file() or compatibility.stat().st_size > 65536:
            raise ValueError('Expected bounded compatibility configuration')
        (output/'openssl3.cnf').write_bytes(compatibility.read_bytes())
        record.update(base_package_count=len(before), required_packages=identities, added_packages=delta,
                      all_base_packages_unchanged=True, base_crypto_configuration_unchanged=True,
                      repository_and_key_configuration_unchanged=True,
                      runtime_packages_verified=len(runtime_packages),
                      desktop_tool_packages_verified=len(tool_packages),
                      required_base_packages=base_packages,
                      compatibility_configuration_sha256=digest(compatibility), passed=True)
    except Exception as error:
        record['failure'] = type(error).__name__+': '+str(error)
        raise
    finally:
        record['cgroup_final'] = {n: (group/n).read_text().strip() for n in (*limits, 'memory.peak', 'memory.events', 'cpu.stat')}
        save()


if __name__ == '__main__': main()
