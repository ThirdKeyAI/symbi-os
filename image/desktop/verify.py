"""Inspect installed payload bytes from an unprivileged read-only image container."""
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess


CONTROLLER_ENTRYPOINT = Path('/usr/libexec/symbi-atomic-update')
CONTROLLER_INTERPRETER = Path('/usr/libexec/symbi-atomic-python3')
CONTROLLER_BRIDGE = Path('/usr/libexec/symbi-bootc-transition')
CONTROLLER = Path('/usr/libexec/symbi-atomic-update-controller.py')
CONTROLLER_MANIFEST = Path(
    '/usr/share/symbi-os/selinux/symbi-atomic-update.json')
CONTROLLER_CONTEXT = 'system_u:system_r:symbi_atomic_update_t:s0'
CONTROLLER_ENTRYPOINT_CONTEXT = (
    'system_u:object_r:symbi_atomic_update_exec_t:s0')
CONTROLLER_INTERPRETER_CONTEXT = (
    'system_u:object_r:symbi_atomic_python_exec_t:s0')
CONTROLLER_BRIDGE_CONTEXT = (
    'system_u:object_r:symbi_bootc_transition_exec_t:s0')
INSTALL_CONTEXT = 'system_u:system_r:install_t:s0'
DEFAULT_CONTEXT_MAX_BYTES = 4096


def unique_json(raw):
    def unique(pairs):
        value = {}
        for key, item in pairs:
            if key in value:
                raise ValueError('Duplicate Atomic update manifest key')
            value[key] = item
        return value
    value = json.loads(raw, object_pairs_hook=unique)
    if not isinstance(value, dict):
        raise ValueError('Atomic update manifest is not an object')
    return value


def fixed_file(path, mode, maximum):
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        before = os.fstat(descriptor)
        if (not stat.S_ISREG(before.st_mode) or before.st_uid != 0
                or before.st_gid != 0 or before.st_nlink != 1
                or stat.S_IMODE(before.st_mode) != mode
                or not 0 < before.st_size <= maximum):
            raise ValueError('Installed Atomic update file controls differ')
        with os.fdopen(os.dup(descriptor), 'rb') as stream:
            raw = stream.read(maximum + 1)
        if len(raw) != before.st_size:
            raise ValueError('Installed Atomic update file read differs')
        digest = hashlib.sha256(raw).hexdigest()
        after = os.fstat(descriptor)
        identity = lambda item: (
            item.st_dev, item.st_ino, item.st_mode, item.st_uid, item.st_gid,
            item.st_nlink, item.st_size, item.st_mtime_ns, item.st_ctime_ns)
        if identity(before) != identity(after):
            raise ValueError('Installed Atomic update file changed')
        return {'sha256': digest, 'bytes': before.st_size, 'raw': raw}
    finally:
        os.close(descriptor)


def require_default_file_context(path, expected, *, runner=None):
    """Require the exact default context recorded in the installed image policy."""
    runner = subprocess.run if runner is None else runner
    result = runner(
        ['/usr/bin/matchpathcon', '-N', '-n', '-m', 'file', str(path)],
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
        stderr=subprocess.PIPE, timeout=15, check=False,
        env={'LANG': 'C.UTF-8', 'PATH': '/usr/sbin:/usr/bin:/sbin:/bin'})
    try:
        returncode = result.returncode
        stdout = result.stdout
        stderr = result.stderr
    except AttributeError as error:
        raise ValueError(
            'Installed Atomic update default file context differs') from error
    if (type(returncode) is not int or returncode != 0
            or not isinstance(stdout, bytes) or not isinstance(stderr, bytes)
            or len(stdout) > DEFAULT_CONTEXT_MAX_BYTES
            or len(stderr) > DEFAULT_CONTEXT_MAX_BYTES or stderr
            or stdout != (expected + '\n').encode('ascii')):
        raise ValueError('Installed Atomic update default file context differs')


def verify_atomic_update_controller(source):
    """Bind the immutable controller and minimal expanded SELinux policy."""
    entrypoint = fixed_file(CONTROLLER_ENTRYPOINT, 0o755, 256 * 1024)
    interpreter = fixed_file(
        CONTROLLER_INTERPRETER, 0o755, 32 * 1024 * 1024)
    bridge = fixed_file(CONTROLLER_BRIDGE, 0o755, 256 * 1024)
    controller = fixed_file(CONTROLLER, 0o444, 256 * 1024)
    manifest_file = fixed_file(CONTROLLER_MANIFEST, 0o444, 128 * 1024)
    require_default_file_context(
        CONTROLLER_ENTRYPOINT, CONTROLLER_ENTRYPOINT_CONTEXT)
    require_default_file_context(
        CONTROLLER_INTERPRETER, CONTROLLER_INTERPRETER_CONTEXT)
    require_default_file_context(
        CONTROLLER_BRIDGE, CONTROLLER_BRIDGE_CONTEXT)
    manifest = unique_json(manifest_file['raw'])
    expansion = {
        'schema': 2, 'policy': 'symbi_atomic_update',
        'install_transition_inventory': {
            'schema': 1,
            'source': 'symbi_atomic_update_t',
            'class': 'process',
            'destination': 'install_t',
            'rules': [
                'type_transition symbi_atomic_update_t '
                'symbi_bootc_transition_exec_t:process install_t;',
            ],
        },
        'required': {
            'controller_interpreter_execute': True,
            'controller_interpreter_execute_no_trans': True,
            'init_entrypoint': True, 'init_transition': True,
            'bridge_entrypoint': True, 'bridge_transition': True,
            'bridge_type_transition': True,
            'install_sigchld': True,
        },
        'forbidden': {
            'controller_generic_bin_execute': False,
            'shared_install_type_transition': False,
            'generic_install_transition': False,
            'controller_forbidden_process_permissions': False,
            'controller_policy_load': False,
            'controller_enforcing_change': False,
        },
    }
    expected_entrypoint = {
        'path': str(CONTROLLER_ENTRYPOINT), 'sha256': entrypoint['sha256'],
        'uid': 0, 'gid': 0, 'mode': '0755',
        'selinux_label': CONTROLLER_ENTRYPOINT_CONTEXT,
    }
    expected_controller = {
        'path': str(CONTROLLER), 'sha256': controller['sha256'],
        'uid': 0, 'gid': 0, 'mode': '0444',
    }
    expected_interpreter = {
        'path': str(CONTROLLER_INTERPRETER),
        'sha256': interpreter['sha256'],
        'uid': 0, 'gid': 0, 'mode': '0755',
        'selinux_label': CONTROLLER_INTERPRETER_CONTEXT,
    }
    expected_bridge = {
        'path': str(CONTROLLER_BRIDGE), 'sha256': bridge['sha256'],
        'uid': 0, 'gid': 0, 'mode': '0755',
        'selinux_label': CONTROLLER_BRIDGE_CONTEXT,
    }
    context = source.get('context')
    if not isinstance(context, dict):
        raise ValueError('Preparation context identity is missing')
    source_paths = {
        'controller': 'image/atomic/update_guest.py',
        'te_sha256': 'image/atomic/selinux/symbi_atomic_update.te',
        'fc_sha256': 'image/atomic/selinux/symbi_atomic_update.fc',
        'launcher_sha256': 'image/atomic/selinux/symbi-atomic-update.c',
        'bridge_sha256': 'image/atomic/selinux/symbi-bootc-transition.c',
    }
    try:
        sources = {key: context[path]['sha256']
                   for key, path in source_paths.items() if key != 'controller'}
        controller_source = context[source_paths['controller']]['sha256']
    except (KeyError, TypeError) as error:
        raise ValueError('Preparation Atomic update inputs are incomplete') from error
    if (set(manifest) != {
            'schema', 'policy', 'entrypoint', 'interpreter', 'bridge',
            'controller',
            'controller_context', 'install_context', 'policy_sources',
            'expanded_policy'}
            or type(manifest.get('schema')) is not int
            or manifest['schema'] != 2
            or manifest.get('policy') != 'symbi_atomic_update'
            or manifest.get('entrypoint') != expected_entrypoint
            or manifest.get('interpreter') != expected_interpreter
            or manifest.get('bridge') != expected_bridge
            or manifest.get('controller') != expected_controller
            or manifest.get('controller_context') != CONTROLLER_CONTEXT
            or manifest.get('install_context') != INSTALL_CONTEXT
            or manifest.get('policy_sources') != sources
            or not isinstance(manifest.get('expanded_policy'), dict)
            or type(manifest['expanded_policy'].get('schema')) is not int
            or not isinstance(manifest['expanded_policy'].get(
                'install_transition_inventory'), dict)
            or type(manifest['expanded_policy']['install_transition_inventory'].get(
                'schema')) is not int
            or manifest.get('expanded_policy') != expansion
            or controller['sha256'] != controller_source
            or any(re.fullmatch(r'[a-f0-9]{64}', item) is None
                   for item in (*sources.values(), controller_source))):
        raise ValueError('Installed Atomic update controller identity differs')
    return {
        'schema': 2,
        'policy': 'symbi_atomic_update',
        'entrypoint': str(CONTROLLER_ENTRYPOINT),
        'entrypoint_sha256': entrypoint['sha256'],
        'entrypoint_selinux_label': CONTROLLER_ENTRYPOINT_CONTEXT,
        'interpreter': str(CONTROLLER_INTERPRETER),
        'interpreter_sha256': interpreter['sha256'],
        'interpreter_selinux_label': CONTROLLER_INTERPRETER_CONTEXT,
        'bridge': str(CONTROLLER_BRIDGE),
        'bridge_sha256': bridge['sha256'],
        'bridge_selinux_label': CONTROLLER_BRIDGE_CONTEXT,
        'controller': str(CONTROLLER),
        'controller_sha256': controller['sha256'],
        'manifest': str(CONTROLLER_MANIFEST),
        'manifest_sha256': manifest_file['sha256'],
        'controller_context': CONTROLLER_CONTEXT,
        'install_context': INSTALL_CONTEXT,
        'policy_sources': sources,
        'expanded_policy': expansion,
    }


def verify_font_payload(source):
    """Require and check the installed font payload for every retained image."""
    if "fonts" not in source:
        raise ValueError("Retained development image is missing font evidence")
    from font_verify import verify_installed_fonts
    return {"checked": True, **verify_installed_fonts(source["fonts"])}


def main():
    if os.geteuid() != 10001 or not Path('/run/.containerenv').exists():
        raise SystemExit('Use the unprivileged installed-image inspection container')
    from controller_inputs import (parse_controller_inputs,
                                   validate_installed_package_inventory)
    source = parse_controller_inputs(
        Path('/qualification/controller-inputs.json').read_bytes())
    group = Path('/sys/fs/cgroup')/Path(Path('/proc/self/cgroup').read_text().strip().split('::', 1)[1]).relative_to('/')
    limits = {n: (group/n).read_text().strip() for n in ('memory.max', 'memory.swap.max', 'cpu.max', 'pids.max')}
    status = dict(row.split(':', 1) for row in Path('/proc/self/status').read_text().splitlines() if ':' in row)
    if (limits != {'memory.max':'536870912', 'memory.swap.max':'0', 'cpu.max':'100000 100000', 'pids.max':'64'}
            or status['CapEff'].strip() != '0000000000000000' or status['NoNewPrivs'].strip() != '1'
            or not os.statvfs('/').f_flag & os.ST_RDONLY
            or sorted(p.name for p in Path('/sys/class/net').iterdir()) != ['lo']):
        raise ValueError('Installed-image inspection isolation changed')
    count = 0
    for relative, expected in {**source['payload'], **source['overlay']}.items():
        if not relative.startswith(('usr/', 'etc/')) or '..' in Path(relative).parts:
            raise ValueError('Unexpected installed payload path')
        path = Path('/')/relative
        info = path.lstat()
        if info.st_uid != 0 or (not path.is_symlink() and info.st_mode & 0o022):
            raise ValueError('Installed payload must be root-owned and not writable by others: '+relative)
        if 'link' in expected:
            if not path.is_symlink() or os.readlink(path) != expected['link'] or not path.resolve(strict=True).is_file():
                raise ValueError('Installed link changed: '+relative)
        else:
            if path.is_symlink() or not path.is_file() or path.stat().st_size != expected['bytes']:
                raise ValueError('Installed file shape changed: '+relative)
            with path.open('rb') as stream: actual = hashlib.file_digest(stream, 'sha256').hexdigest()
            if actual != expected['sha256'] or info.st_mode & 0o777 != expected['mode']:
                raise ValueError('Installed content/mode changed: '+relative)
        count += 1
    for name in ('/usr/bin/hyprpm', '/usr/lib/symbi/hyprland/bin/hyprpm'):
        if os.path.lexists(name): raise ValueError('Hyprland package manager remains installed')
    for name in ('symbi-desktop-session', 'symbi-seed-config', 'symbi-launch-desktop-services',
                 'symbi-qualification-source-diagnostic.py'):
        if not os.access('/usr/libexec/'+name, os.X_OK): raise ValueError('Desktop helper is not executable')
    launcher = Path('/usr/bin/start-hyprland')
    expected_launcher = Path('/usr/lib/symbi/hyprland/bin/start-hyprland')
    if (not launcher.is_symlink() or launcher.resolve(strict=True) != expected_launcher
            or not os.access(launcher, os.X_OK)):
        raise ValueError('Installed Hyprland watchdog launcher binding differs')
    dialog = Path('/usr/bin/hyprland-dialog')
    expected_dialog = Path('/usr/lib/symbi/guiutils/bin/hyprland-dialog')
    license_path = Path(
        '/usr/lib/symbi/guiutils/share/licenses/hyprland-guiutils/LICENSE')
    if (not dialog.is_symlink() or dialog.resolve(strict=True) != expected_dialog
            or not os.access(dialog, os.X_OK) or license_path.is_symlink()
            or not license_path.is_file()):
        raise ValueError('Installed Hyprland dialog or license binding differs')
    dialog_help = subprocess.run(
        [str(dialog), '--help'], stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        timeout=15, check=False,
        env={'LANG': 'C.UTF-8', 'PATH': '/usr/sbin:/usr/bin:/sbin:/bin'})
    if (dialog_help.returncode != 0 or dialog_help.stderr
            or not dialog_help.stdout.startswith(
                'hyprland-dialog, part of hyprland-guiutils v0.2.2\nUsage:\n')):
        raise ValueError('Installed Hyprland dialog runtime probe failed')
    fmt = '%{NAME}\t%{EPOCHNUM}\t%{VERSION}\t%{RELEASE}\t%{ARCH}\n'
    inventory = subprocess.check_output(['rpm', '-qa', '--qf', fmt], text=True, timeout=30).splitlines()
    validate_installed_package_inventory(inventory, source['package_inventory'])
    fonts = verify_font_payload(source)
    atomic_update_controller = verify_atomic_update_controller(source)
    scope = 'Installed bytes and native font parsing only; no boot or containment qualification'
    print(json.dumps({'passed':True, 'os_qualified':False, 'installed_files_checked':count,
                      'installed_package_count':len(inventory), 'all_package_identities_preserved_after_build':True,
                      'fonts':fonts, 'atomic_update_controller':atomic_update_controller,
                      'uid':os.geteuid(), 'limits':limits, 'scope':scope}))


if __name__ == '__main__': main()
