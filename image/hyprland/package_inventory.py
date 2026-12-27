#!/usr/bin/env python3
"""Resolve candidate RPMs in the authenticated base on a hosted runner only."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


FEDORA_45_FINGERPRINT = '4F50A6114CD5C6976A7F1179655A4B02F577861E'
FEDORA_45_KEY_SHA256 = (
    '846912c73a910dab32da8ef0c0d68cb89d11ff514f598d2d1dd96d04d58b2425')
HEADLESS_INHERITED_NAMES = {
    'checkpolicy', 'm4', 'make', 'policycoreutils-devel',
    'selinux-policy-devel'}
MAX_CANDIDATE_RPMS = 512
MAX_CANDIDATE_BYTES = 2 * 1024**3
HOST_COPY_RESERVE_BYTES = 4 * 1024**3
MAX_EVIDENCE_DIRECTORIES = 1024
MAX_EVIDENCE_FILES = 4096
MAX_EVIDENCE_BYTES = 64 * 1024**2
MAX_EVIDENCE_DEPTH = 64
HEADLESS_NETWORK_MODE = (
    'slirp4netns:allow_host_loopback=false,enable_ipv6=false')
SLIRP4NETNS = Path('/usr/bin/slirp4netns')
PODMAN_SLIRP_SEMANTICS_VERSION = '5.7.0'
SLIRP4NETNS_VERSION = '1.3.3'
MAX_HELPER_BYTES = 32 * 1024**2
DNS_PROBE_HOST = 'mirrors.fedoraproject.org'
LEGACY_DISCOVERY_CONTAINER = 'symbi-fedora-packages-discovery'
RUNROOT_IDENTITY_KEYS = frozenset({
    'path', 'parent_device', 'parent_inode', 'device', 'inode',
})


def package_runroot(run_id, attempt, base=Path('/run')):
    """Return a short, run-scoped Podman runroot for hosted discovery."""
    if (not isinstance(run_id, str) or not run_id.isascii() or not run_id.isdigit()
            or not isinstance(attempt, str) or not attempt.isascii()
            or not attempt.isdigit()):
        raise ValueError('Package discovery run identity must be numeric')
    path = base / ('symbi-fpkg-' + run_id + '-' + attempt)
    if len(os.fsencode(path)) > 50:
        raise ValueError('Package discovery Podman runroot is too long')
    return path


def create_package_runroot(run_id, attempt, base=Path('/run')):
    """Create and bind one direct runroot without adopting a collision."""
    path = package_runroot(run_id, attempt, base)
    parent = path.parent
    try:
        if not parent.is_absolute() or parent.resolve(strict=True) != parent:
            raise ValueError('Package discovery runroot parent is indirect')
        parent_fd = os.open(
            parent, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC
            | os.O_NOFOLLOW)
    except (OSError, RuntimeError) as error:
        raise ValueError(
            'Package discovery runroot parent is unavailable') from error
    try:
        parent_info = os.fstat(parent_fd)
        try:
            os.mkdir(path.name, mode=0o700, dir_fd=parent_fd)
        except FileExistsError as error:
            raise ValueError(
                'Package discovery runroot already exists') from error
        try:
            runroot_fd = os.open(
                path.name, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC
                | os.O_NOFOLLOW, dir_fd=parent_fd)
        except OSError as error:
            # Preserve a created path whose identity cannot be proven.
            raise ValueError(
                'Created package discovery runroot is unavailable') from error
        try:
            runroot_info = os.fstat(runroot_fd)
            if (not stat.S_ISDIR(runroot_info.st_mode)
                    or stat.S_IMODE(runroot_info.st_mode) != 0o700):
                raise ValueError(
                    'Created package discovery runroot has unsafe metadata')
            return {
                'path': path,
                'parent_device': parent_info.st_dev,
                'parent_inode': parent_info.st_ino,
                'device': runroot_info.st_dev,
                'inode': runroot_info.st_ino,
            }
        finally:
            os.close(runroot_fd)
    finally:
        os.close(parent_fd)


def remove_legacy_discovery_container(podman, runner=subprocess.run):
    """Force-remove and then prove absence through the live Podman store."""
    if (not isinstance(podman, list) or not podman
            or any(not isinstance(item, str) or not item for item in podman)):
        raise ValueError('Legacy Podman command is unavailable')
    removed = runner(
        podman + [
            'rm', '--force', '--ignore', LEGACY_DISCOVERY_CONTAINER,
        ], capture_output=True, text=True, timeout=60)
    if removed.returncode != 0:
        raise ValueError('Legacy discovery container removal failed')
    absent = runner(
        podman + ['container', 'exists', LEGACY_DISCOVERY_CONTAINER],
        capture_output=True, text=True, timeout=30)
    if absent.returncode != 1:
        if absent.returncode == 0:
            raise ValueError('Legacy discovery container survived cleanup')
        raise ValueError('Legacy discovery container absence is unverified')
    return True


def cleanup_package_runroot(identity, container_absent):
    """Remove only this invocation's exact runroot after container cleanup."""
    if container_absent is not True:
        raise ValueError('Runroot cleanup requires confirmed container absence')
    if (not isinstance(identity, dict)
            or set(identity) != RUNROOT_IDENTITY_KEYS
            or not isinstance(identity.get('path'), Path)
            or any(type(identity.get(name)) is not int
                   for name in RUNROOT_IDENTITY_KEYS - {'path'})):
        raise ValueError('Package discovery runroot identity is incomplete')
    path = identity['path']
    parent = path.parent
    try:
        if not parent.is_absolute() or parent.resolve(strict=True) != parent:
            raise ValueError('Package discovery runroot parent changed')
        parent_fd = os.open(
            parent, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC
            | os.O_NOFOLLOW)
    except (OSError, RuntimeError) as error:
        raise ValueError(
            'Package discovery runroot parent is unavailable') from error
    runroot_fd = None
    try:
        parent_info = os.fstat(parent_fd)
        if ((parent_info.st_dev, parent_info.st_ino) !=
                (identity['parent_device'], identity['parent_inode'])):
            raise ValueError('Package discovery runroot parent changed')
        try:
            current = os.stat(
                path.name, dir_fd=parent_fd, follow_symlinks=False)
        except OSError as error:
            raise ValueError(
                'Package discovery runroot is unavailable') from error
        if (not stat.S_ISDIR(current.st_mode)
                or (current.st_dev, current.st_ino) !=
                (identity['device'], identity['inode'])):
            raise ValueError('Package discovery runroot identity changed')
        try:
            runroot_fd = os.open(
                path.name, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC
                | os.O_NOFOLLOW, dir_fd=parent_fd)
        except OSError as error:
            raise ValueError(
                'Package discovery runroot cannot be opened') from error
        opened = os.fstat(runroot_fd)
        if ((opened.st_dev, opened.st_ino) !=
                (identity['device'], identity['inode'])):
            raise ValueError('Package discovery runroot changed while opening')
        shutil.rmtree(path.name, dir_fd=parent_fd)
        try:
            os.stat(path.name, dir_fd=parent_fd, follow_symlinks=False)
        except FileNotFoundError:
            pass
        else:
            raise ValueError('Package discovery runroot survived cleanup')
        after = os.fstat(runroot_fd)
        if ((after.st_dev, after.st_ino) !=
                (identity['device'], identity['inode'])
                or after.st_nlink != 0):
            raise ValueError('Exact package discovery runroot was not removed')
        return True
    finally:
        if runroot_fd is not None:
            os.close(runroot_fd)
        os.close(parent_fd)


def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def requirements_input(root, profile):
    profiles = {'hyprland': 'image/hyprland/build-requirements.json',
                'hyprland-runtime': 'image/hyprland/runtime-requirements.json',
                'launcher': 'image/launcher/runtime-requirements.json',
                'elephant-build': 'image/launcher/elephant-build-requirements.json',
                'walker-build': 'image/launcher/walker-build-requirements.json',
                'tolaria-build': 'image/tolaria/build-requirements.json',
                'container-runtime': 'image/container/runtime-requirements.json',
                'headless-selinux':
                    'image/headless/selinux-build-requirements.json'}
    if profile not in profiles:
        raise ValueError('Unknown package discovery profile')
    relative = profiles[profile]
    path = root / relative
    if not path.is_file() or path.is_symlink() or path.resolve() != path:
        raise ValueError('Package requirements must be a regular reviewed file without linked parents')
    return relative


def package_network_mode(profile):
    """Keep legacy discovery unchanged and isolate the headless resolver."""
    if profile == 'headless-selinux':
        return HEADLESS_NETWORK_MODE
    return 'bridge'


def inspect_slirp4netns(path=SLIRP4NETNS, *, expected_uid=0,
                        expected_gid=0):
    """Hash one direct, root-owned helper without following path links."""
    path = Path(path)
    if not path.is_absolute():
        raise ValueError('slirp4netns path must be absolute')
    parent = Path(path.anchor)
    for component in path.parts[1:-1]:
        parent /= component
        parent_info = parent.lstat()
        if not stat.S_ISDIR(parent_info.st_mode):
            raise ValueError('slirp4netns has a linked path component')
    direct = path.lstat()
    if (not stat.S_ISREG(direct.st_mode) or direct.st_nlink != 1
            or direct.st_uid != expected_uid or direct.st_gid != expected_gid
            or stat.S_IMODE(direct.st_mode) != 0o755
            or not 0 < direct.st_size <= MAX_HELPER_BYTES):
        raise ValueError('slirp4netns helper identity is unsafe')
    descriptor = os.open(
        path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
    try:
        opened = os.fstat(descriptor)
        if _file_identity(opened) != _file_identity(direct):
            raise ValueError('slirp4netns changed while opening')
        value = hashlib.sha256()
        count = 0
        while True:
            chunk = os.read(descriptor, min(1024 * 1024,
                                            MAX_HELPER_BYTES + 1 - count))
            if not chunk:
                break
            count += len(chunk)
            if count > MAX_HELPER_BYTES:
                raise ValueError('slirp4netns exceeds the helper bound')
            value.update(chunk)
        if (count != opened.st_size
                or _file_identity(os.fstat(descriptor)) !=
                _file_identity(opened)):
            raise ValueError('slirp4netns changed while hashing')
    finally:
        os.close(descriptor)
    return {
        'path': str(path), 'bytes': count, 'uid': opened.st_uid,
        'gid': opened.st_gid, 'mode': stat.S_IMODE(opened.st_mode),
        'links': opened.st_nlink, 'device': opened.st_dev,
        'inode': opened.st_ino, 'sha256': value.hexdigest(),
    }


def slirp4netns_processes(identity, proc_root=Path('/proc')):
    """Inventory only processes executing the exact reviewed helper inode."""
    if (not isinstance(identity, dict)
            or type(identity.get('device')) is not int
            or type(identity.get('inode')) is not int):
        raise ValueError('slirp4netns identity is incomplete')
    rows = []
    for process in sorted(
            (entry for entry in Path(proc_root).iterdir()
             if entry.name.isdigit()), key=lambda entry: int(entry.name)):
        try:
            executable = (process / 'exe').stat()
        except (FileNotFoundError, ProcessLookupError):
            continue
        if ((executable.st_dev, executable.st_ino) !=
                (identity['device'], identity['inode'])):
            continue
        try:
            raw = (process / 'stat').read_text()
        except (FileNotFoundError, ProcessLookupError):
            continue
        parts = raw.split(') ', 1)
        if len(parts) != 2:
            raise ValueError('malformed slirp4netns process identity')
        fields = parts[1].split()
        if len(fields) <= 19:
            raise ValueError('malformed slirp4netns process identity')
        rows.append({'pid': int(process.name),
                     'start_time_ticks': int(fields[19])})
    return rows


def resource_snapshot(group, evidence, name):
    """Retain one bounded phase view of the enclosing resource unit."""
    if re.fullmatch(r'[a-z0-9-]+', name) is None:
        raise ValueError('resource snapshot name is unsafe')
    fields = ('memory.max', 'memory.current', 'memory.peak',
              'memory.swap.max', 'memory.swap.current', 'memory.events',
              'cpu.max', 'cpu.stat', 'pids.max', 'pids.current')
    result = {field: (Path(group) / field).read_text().strip()
              for field in fields}
    (Path(evidence) / ('resource-' + name + '.json')).write_text(
        json.dumps(result, indent=2) + '\n')
    return result


def qualify_slirp4netns(info, evidence, bounded_run):
    """Require the observed Podman helper and its isolation features."""
    try:
        observed = info['host']['slirp4netns']
        podman_version = info['version']
        if (set(observed) != {'executable', 'package', 'version'}
                or observed['executable'] != str(SLIRP4NETNS)
                or not all(isinstance(observed[name], str)
                           and observed[name]
                           for name in ('package', 'version'))):
            raise ValueError('Podman reported an unexpected slirp4netns helper')
        if (podman_version.get('Version') !=
                PODMAN_SLIRP_SEMANTICS_VERSION
                or podman_version.get('APIVersion') !=
                PODMAN_SLIRP_SEMANTICS_VERSION
                or podman_version.get('BuildOrigin') != 'Ubuntu'
                or podman_version.get('OsArch') != 'linux/amd64'):
            raise ValueError('Podman rootful slirp semantics are unreviewed')
    except (KeyError, TypeError) as error:
        raise ValueError('Podman slirp4netns inventory is incomplete') from error
    identity = inspect_slirp4netns()
    version = bounded_run(
        [str(SLIRP4NETNS), '--version'], 15, evidence,
        'slirp4netns-version')
    version.check_returncode()
    help_result = bounded_run(
        [str(SLIRP4NETNS), '--help'], 15, evidence, 'slirp4netns-help')
    help_result.check_returncode()
    help_text = help_result.stdout + help_result.stderr
    features = ('--disable-host-loopback', '--enable-sandbox',
                '--enable-seccomp')
    version_text = version.stdout + version.stderr
    if (version_text.strip() != observed['version'].strip()
            or version_text.splitlines()[:1] != [
                'slirp4netns version ' + SLIRP4NETNS_VERSION]
            or any(feature not in help_text for feature in features)):
        raise ValueError('slirp4netns lacks required isolation features')
    result = {
        'schema': 1,
        'identity': identity,
        'podman_inventory': observed,
        'podman_semantics': {
            'version': podman_version['Version'],
            'api_version': podman_version['APIVersion'],
            'build_origin': podman_version['BuildOrigin'],
            'os_arch': podman_version['OsArch'],
        },
        'required_features': list(features),
        'network_mode': HEADLESS_NETWORK_MODE,
    }
    (Path(evidence) / 'slirp4netns-helper.json').write_text(
        json.dumps(result, indent=2) + '\n')
    return result


def write_slirp4netns_processes(identity, evidence, name):
    if name not in ('before', 'after'):
        raise ValueError('slirp4netns process phase is invalid')
    rows = slirp4netns_processes(identity)
    (Path(evidence) / ('slirp4netns-processes-' + name + '.json')).write_text(
        json.dumps({'schema': 1, 'processes': rows}, indent=2) + '\n')
    return rows


CONTAINER_CLOSURE_FIELDS = {
    'installed_root_nevras', 'downloaded_root_nevras',
    'offline_closure_verified', 'closure_package_count',
}
LEGACY_SUMMARY_FIELDS = {
    'passed', 'base', 'source_commit', 'profile', 'requirements_sha256',
    'repository_configuration_sha256', 'input_bindings_sha256', 'packages',
    'rpm_manifest_sha256', 'os_qualified', 'scope',
}
CONTAINER_SUMMARY_FIELDS = LEGACY_SUMMARY_FIELDS | {
    'installed_root_nevras', 'downloaded_root_nevras',
    'offline_closure_verified',
}
HEADLESS_RESULT_FIELDS = {
    'schema', 'scope', 'base', 'key', 'requirements', 'limits', 'commands',
    'packages', 'passed', 'os_qualified', 'inherited_base_nevras',
    'base_inventory_verified', 'requested_root_nevras',
    'installed_packages_unchanged', 'negative_controls',
}
HEADLESS_PACKAGE_FIELDS = {
    'filename', 'bytes', 'sha256', 'nevra', 'vendor', 'license',
    'signature_verified', 'key_fingerprint', 'name',
}
HEADLESS_COMMAND_FIELDS = {'name', 'command', 'exit_code'}


def validate_discovery_result(profile, result):
    """Validate shared discovery output without extending container claims."""
    if (not isinstance(result, dict) or result.get('passed') is not True
            or result.get('installed_packages_unchanged') is not True
            or result.get('os_qualified') is not False
            or not isinstance(result.get('packages'), list)
            or not result['packages']
            or not isinstance(result.get('requirements'), dict)
            or not isinstance(result['requirements'].get('packages'), list)):
        raise ValueError('Fedora package discovery result is incomplete')
    if profile == 'container-runtime':
        roots = result.get('installed_root_nevras')
        if (result.get('offline_closure_verified') is not True
                or not isinstance(roots, dict)
                or list(roots) != result['requirements']['packages']
                or result.get('downloaded_root_nevras') != sorted(roots.values())
                or result.get('closure_package_count') != len(result['packages'])):
            raise ValueError('Container runtime closure evidence is incomplete')
    elif any(field in result for field in CONTAINER_CLOSURE_FIELDS):
        raise ValueError('Non-container discovery must not claim container closure checks')
    if profile == 'headless-selinux':
        requirements = result['requirements']
        base = requirements.get('base')
        packages = result['packages']
        commands = result.get('commands')
        inherited = result.get('inherited_base_nevras')
        requested = result.get('requested_root_nevras')
        gcc = [row for row in packages
               if isinstance(row, dict) and row.get('name') == 'gcc']
        key = result.get('key')
        if (set(result) != HEADLESS_RESULT_FIELDS
                or type(result.get('schema')) is not int
                or result['schema'] != 1
                or result.get('limits') != {
                    'memory.max': '2147483648',
                    'memory.swap.max': '0',
                    'cpu.max': '100000 100000',
                    'pids.max': '128'}
                or not isinstance(commands, list) or not commands
                or len(commands) > 2048
                or any(not isinstance(row, dict)
                       or set(row) != HEADLESS_COMMAND_FIELDS
                       or not isinstance(row.get('name'), str)
                       or not row['name']
                       or not isinstance(row.get('command'), list)
                       or not row['command']
                       or any(not isinstance(value, str) or not value
                              for value in row['command'])
                       or type(row.get('exit_code')) is not int
                       for row in commands)
                or requirements.get('profile') !=
                'headless-selinux-build-requirements'
                or requirements.get('packages') != ['gcc']
                or not isinstance(base, dict)
                or result.get('base') != base
                or result.get('base_inventory_verified') is not True
                or not isinstance(inherited, dict)
                or set(inherited) != HEADLESS_INHERITED_NAMES
                or sorted(inherited.values()) !=
                    sorted(requirements.get('inherited_removal_nevras', []))
                or len(gcc) != 1
                or requested != {'gcc': gcc[0].get('nevra')}
                or not isinstance(key, dict)
                or key.get('fingerprint') != FEDORA_45_FINGERPRINT
                or any(not isinstance(row, dict)
                       or set(row) != HEADLESS_PACKAGE_FIELDS
                       or row.get('signature_verified') is not True
                       or row.get('key_fingerprint') != FEDORA_45_FINGERPRINT
                       or not isinstance(row.get('name'), str)
                       or not row['name']
                       or not isinstance(row.get('filename'), str)
                       or re.fullmatch(
                           r'[A-Za-z0-9][A-Za-z0-9+_.~-]*\.rpm',
                           row['filename']) is None
                       or type(row.get('bytes')) is not int
                       or not 0 < row['bytes'] <= MAX_CANDIDATE_BYTES
                       or not isinstance(row.get('sha256'), str)
                       or re.fullmatch(r'[a-f0-9]{64}', row['sha256']) is None
                       or any(not isinstance(row.get(field), str)
                              or not row[field]
                              for field in ('nevra', 'vendor', 'license'))
                       for row in packages)
                or len({row['filename'] for row in packages}) != len(packages)
                or len({row['nevra'] for row in packages}) != len(packages)
                or result.get('negative_controls') != {
                    'missing_key_rejected': True,
                    'tampered_package_rejected': True}
                or result.get('scope') !=
                    'Candidate RPM download and signature verification; '
                    'no package install or build'
                or any(result.get(field) is True for field in (
                    'offline_install_verified', 'build_executed',
                    'artifacts_produced', 'qualified'))):
            raise ValueError('Headless SELinux package result is not base-bound')
    return result


def validate_headless_host_bindings(result, requirements, trust):
    """Require guest evidence to repeat the canonical reviewed host inputs."""
    if (not isinstance(result, dict) or not isinstance(requirements, dict)
            or not isinstance(trust, dict)
            or result.get('requirements') != requirements
            or result.get('key') != trust.get('key')):
        raise ValueError('Headless guest evidence changed reviewed host inputs')
    return result


def finalize_legacy_summary(profile, summary, passed):
    """Set only the delayed verdict on an established discovery schema."""
    expected = (CONTAINER_SUMMARY_FIELDS if profile == 'container-runtime'
                else LEGACY_SUMMARY_FIELDS)
    if (not isinstance(summary, dict) or set(summary) != expected
            or type(passed) is not bool):
        raise ValueError('Legacy package summary schema changed')
    result = dict(summary)
    result['passed'] = passed
    return result


def _direct_directory(path):
    """Open one absolute directory without following a linked path component."""
    path = Path(path)
    info = path.lstat()
    if (not path.is_absolute() or not stat.S_ISDIR(info.st_mode)
            or path.is_symlink() or path.resolve(strict=True) != path):
        raise ValueError('Candidate directory is not direct')
    identity = (info.st_dev, info.st_ino, info.st_mode, info.st_uid,
                info.st_gid)
    descriptor = os.open(
        path, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW)
    opened = os.fstat(descriptor)
    if ((opened.st_dev, opened.st_ino, opened.st_mode, opened.st_uid,
         opened.st_gid) != identity):
        os.close(descriptor)
        raise ValueError('Candidate directory changed while opening')
    return descriptor


def _file_identity(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid,
            info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _hash_descriptor(descriptor):
    value = hashlib.sha256()
    total = 0
    while True:
        chunk = os.read(descriptor, 1024 * 1024)
        if not chunk:
            break
        value.update(chunk)
        total += len(chunk)
    return value.hexdigest(), total


def _read_bounded_regular(path, maximum):
    path = Path(path)
    if (not isinstance(maximum, int) or maximum <= 0
            or path.name in ('', '.', '..')):
        raise ValueError('Bounded evidence input is malformed')
    parent_fd = _direct_directory(path.parent)
    descriptor = None
    try:
        descriptor = os.open(
            path.name, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC
            | os.O_NOFOLLOW, dir_fd=parent_fd)
        before = os.fstat(descriptor)
        if (not stat.S_ISREG(before.st_mode) or before.st_nlink != 1
                or not 0 < before.st_size <= maximum):
            raise ValueError('Evidence input is not one bounded regular file')
        chunks = []
        total = 0
        while True:
            chunk = os.read(descriptor, min(1024 * 1024, maximum + 1 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if total > maximum:
                raise ValueError('Evidence input exceeds its byte ceiling')
        if total != before.st_size or _file_identity(os.fstat(descriptor)) != _file_identity(before):
            raise ValueError('Evidence input changed while reading')
        return b''.join(chunks)
    finally:
        if descriptor is not None:
            os.close(descriptor)
        os.close(parent_fd)


def _write_exclusive_regular(path, content):
    path = Path(path)
    if not isinstance(content, bytes) or not content:
        raise ValueError('Retained evidence must contain bytes')
    parent_fd = _direct_directory(path.parent)
    descriptor = None
    try:
        descriptor = os.open(
            path.name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC
            | os.O_NOFOLLOW, 0o600, dir_fd=parent_fd)
        view = memoryview(content)
        while view:
            written = os.write(descriptor, view)
            if written <= 0:
                raise OSError('Retained evidence write made no progress')
            view = view[written:]
        os.fsync(descriptor)
        info = os.fstat(descriptor)
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                or info.st_size != len(content)):
            raise ValueError('Retained evidence changed while writing')
    finally:
        if descriptor is not None:
            os.close(descriptor)
        os.close(parent_fd)
    return {'bytes': len(content),
            'sha256': hashlib.sha256(content).hexdigest()}


def _candidate_rows(packages):
    if (not isinstance(packages, list) or not packages
            or len(packages) > MAX_CANDIDATE_RPMS):
        raise ValueError('Candidate RPM count exceeds its ceiling')
    rows = {}
    total = 0
    for row in packages:
        if not isinstance(row, dict):
            raise ValueError('Candidate RPM manifest is malformed')
        name = row.get('filename')
        size = row.get('bytes')
        expected = row.get('sha256')
        if (not isinstance(name, str)
                or re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9+_.~-]*\.rpm', name)
                is None
                or name in rows
                or not isinstance(size, int) or isinstance(size, bool)
                or not 0 < size <= MAX_CANDIDATE_BYTES
                or not isinstance(expected, str)
                or re.fullmatch(r'[a-f0-9]{64}', expected) is None):
            raise ValueError('Candidate RPM manifest is malformed')
        rows[name] = {'bytes': size, 'sha256': expected}
        total += size
        if total > MAX_CANDIDATE_BYTES:
            raise ValueError('Candidate RPM bytes exceed their ceiling')
    return rows, total


def copy_exact_candidate_rpms(source, destination, packages):
    """Validate and copy exactly the regular, single-link RPM manifest."""
    source = Path(source)
    destination = Path(destination)
    rows, manifest_total = _candidate_rows(packages)
    source_fd = _direct_directory(source)
    destination_fd = None
    try:
        entries = os.listdir(source_fd)
        if len(entries) != len(rows) or set(entries) != set(rows):
            raise ValueError('Candidate RPM directory differs from its manifest')
        identities = {}
        actual_total = 0
        for name, row in rows.items():
            info = os.stat(name, dir_fd=source_fd, follow_symlinks=False)
            if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                    or info.st_size != row['bytes']):
                raise ValueError('Candidate RPM is not one exact regular file')
            identities[name] = _file_identity(info)
            actual_total += info.st_size
        if actual_total != manifest_total or actual_total > MAX_CANDIDATE_BYTES:
            raise ValueError('Candidate RPM byte total changed')
        if destination.exists() or destination.is_symlink():
            raise ValueError('Candidate RPM destination must start absent')
        parent_fd = _direct_directory(destination.parent)
        try:
            available = (os.fstatvfs(parent_fd).f_bavail
                         * os.fstatvfs(parent_fd).f_frsize)
            if available < actual_total + HOST_COPY_RESERVE_BYTES:
                raise ValueError('Host lacks candidate copy space plus reserve')
            os.mkdir(destination.name, mode=0o700, dir_fd=parent_fd)
            os.fsync(parent_fd)
        finally:
            os.close(parent_fd)
        destination_fd = _direct_directory(destination)
        for name, row in rows.items():
            source_file = os.open(
                name, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC
                | os.O_NOFOLLOW, dir_fd=source_fd)
            target_file = None
            try:
                opened = os.fstat(source_file)
                if (_file_identity(opened) != identities[name]
                        or not stat.S_ISREG(opened.st_mode)
                        or opened.st_nlink != 1):
                    raise ValueError('Candidate RPM changed before copying')
                target_file = os.open(
                    name, os.O_WRONLY | os.O_CREAT | os.O_EXCL
                    | os.O_CLOEXEC | os.O_NOFOLLOW, 0o600,
                    dir_fd=destination_fd)
                value = hashlib.sha256()
                copied = 0
                while True:
                    remaining = row['bytes'] - copied
                    chunk = os.read(
                        source_file, min(1024 * 1024, remaining + 1))
                    if not chunk:
                        break
                    copied += len(chunk)
                    if copied > row['bytes']:
                        raise ValueError('Candidate RPM grew while copying')
                    value.update(chunk)
                    view = memoryview(chunk)
                    while view:
                        written = os.write(target_file, view)
                        if written <= 0:
                            raise OSError('Candidate RPM copy made no progress')
                        view = view[written:]
                os.fsync(target_file)
                if (copied != row['bytes'] or value.hexdigest() != row['sha256']
                        or _file_identity(os.fstat(source_file)) !=
                        identities[name]):
                    raise ValueError('Candidate RPM changed while copying')
            finally:
                if target_file is not None:
                    os.close(target_file)
                os.close(source_file)
            retained = os.open(
                name, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC
                | os.O_NOFOLLOW, dir_fd=destination_fd)
            try:
                retained_info = os.fstat(retained)
                retained_hash, retained_bytes = _hash_descriptor(retained)
                if (not stat.S_ISREG(retained_info.st_mode)
                        or retained_info.st_nlink != 1
                        or retained_info.st_size != row['bytes']
                        or retained_bytes != row['bytes']
                        or retained_hash != row['sha256']):
                    raise ValueError('Retained RPM changed after copying')
            finally:
                os.close(retained)
        os.fsync(destination_fd)
        if set(os.listdir(destination_fd)) != set(rows):
            raise ValueError('Retained RPM directory differs from its manifest')
    finally:
        if destination_fd is not None:
            os.close(destination_fd)
        os.close(source_fd)
    return {'files': len(rows), 'bytes': manifest_total}


def headless_final_gate(candidate_passed, final, limits, cleanup_confirmed,
                        host_state_restored, host_state_normal_unmount,
                        storage_teardown_confirmed, backing_absent,
                        evidence_retained,
                        network_helper_cleanup_confirmed):
    """Return the final hosted result and explicit failed gate names."""
    failures = []
    if candidate_passed is not True:
        failures.append('candidate')
    if evidence_retained is not True:
        failures.append('evidence')
    if cleanup_confirmed is not True:
        failures.append('private-store-cleanup')
    if host_state_restored is not True:
        failures.append('host-state-restored')
    if host_state_normal_unmount is not True:
        failures.append('host-state-normal-unmount')
    if storage_teardown_confirmed is not True:
        failures.append('storage-teardown')
    if backing_absent is not True:
        failures.append('storage-backing')
    if network_helper_cleanup_confirmed is not True:
        failures.append('network-helper-cleanup')
    if (not isinstance(final, dict) or not isinstance(limits, dict)
            or any(final.get(name) != value
                   for name, value in limits.items())):
        failures.append('resource-limits')
    if not isinstance(final, dict) or final.get('memory.swap.current') != '0':
        failures.append('swap')
    try:
        events = dict(line.split() for line in final['memory.events'].splitlines())
        if any(events.get(name) != '0'
               for name in ('oom', 'oom_kill', 'oom_group_kill')):
            failures.append('oom')
    except (AttributeError, KeyError, TypeError, ValueError):
        failures.append('oom')
    return not failures, failures


def copy_bounded_evidence(source, target):
    """Copy one bounded tree through verified, no-follow descriptors."""
    source = Path(source)
    target = Path(target)
    if target.exists() or target.is_symlink():
        raise ValueError('Guest evidence destination must start absent')
    if target.name in ('', '.', '..'):
        raise ValueError('Guest evidence destination is malformed')
    source_fd = _direct_directory(source)
    parent_fd = _direct_directory(target.parent)
    target_fd = None
    counts = {'directories': 1, 'files': 0, 'bytes': 0}
    source_device = os.fstat(source_fd).st_dev

    def names(descriptor, maximum):
        observed = []
        with os.scandir(descriptor) as entries:
            for entry in entries:
                if entry.name in ('', '.', '..') or '/' in entry.name:
                    raise ValueError('Guest evidence contains an unsafe name')
                observed.append(entry.name)
                if len(observed) > maximum:
                    raise ValueError('Guest evidence directory is excessive')
        if len(set(observed)) != len(observed):
            raise ValueError('Guest evidence contains duplicate names')
        return sorted(observed)

    def copy_directory(source_directory, target_directory, depth):
        if depth > MAX_EVIDENCE_DEPTH:
            raise ValueError('Guest evidence exceeds its depth ceiling')
        before_directory = os.fstat(source_directory)
        if (not stat.S_ISDIR(before_directory.st_mode)
                or before_directory.st_dev != source_device):
            raise ValueError('Guest evidence directory changed')
        entries = names(
            source_directory,
            MAX_EVIDENCE_DIRECTORIES + MAX_EVIDENCE_FILES)
        for name in entries:
            observed = os.stat(
                name, dir_fd=source_directory, follow_symlinks=False)
            if observed.st_dev != source_device:
                raise ValueError('Guest evidence crossed its filesystem')
            if stat.S_ISDIR(observed.st_mode):
                counts['directories'] += 1
                if counts['directories'] > MAX_EVIDENCE_DIRECTORIES:
                    raise ValueError(
                        'Guest evidence exceeds its directory ceiling')
                source_child = os.open(
                    name, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC
                    | os.O_NOFOLLOW, dir_fd=source_directory)
                target_child = None
                try:
                    if _file_identity(os.fstat(source_child)) != _file_identity(observed):
                        raise ValueError(
                            'Guest evidence directory changed while opening')
                    os.mkdir(name, mode=0o700, dir_fd=target_directory)
                    target_child = os.open(
                        name, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC
                        | os.O_NOFOLLOW, dir_fd=target_directory)
                    copy_directory(source_child, target_child, depth + 1)
                    os.fsync(target_child)
                finally:
                    if target_child is not None:
                        os.close(target_child)
                    os.close(source_child)
                continue
            if not stat.S_ISREG(observed.st_mode) or observed.st_nlink != 1:
                raise ValueError('Guest evidence contains a link or special file')
            counts['files'] += 1
            counts['bytes'] += observed.st_size
            if (counts['files'] > MAX_EVIDENCE_FILES
                    or counts['bytes'] > MAX_EVIDENCE_BYTES):
                raise ValueError('Guest evidence exceeds its retention ceiling')
            source_file = os.open(
                name, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC
                | os.O_NOFOLLOW, dir_fd=source_directory)
            target_file = None
            try:
                before_file = os.fstat(source_file)
                if (_file_identity(before_file) != _file_identity(observed)
                        or not stat.S_ISREG(before_file.st_mode)
                        or before_file.st_nlink != 1):
                    raise ValueError(
                        'Guest evidence file changed while opening')
                target_file = os.open(
                    name, os.O_WRONLY | os.O_CREAT | os.O_EXCL
                    | os.O_CLOEXEC | os.O_NOFOLLOW, 0o600,
                    dir_fd=target_directory)
                source_hash = hashlib.sha256()
                copied = 0
                while True:
                    remaining = observed.st_size - copied
                    chunk = os.read(
                        source_file, min(1024 * 1024, remaining + 1))
                    if not chunk:
                        break
                    source_hash.update(chunk)
                    copied += len(chunk)
                    if (copied > observed.st_size
                            or copied > MAX_EVIDENCE_BYTES):
                        raise ValueError(
                            'Guest evidence grew while copying')
                    view = memoryview(chunk)
                    while view:
                        written = os.write(target_file, view)
                        if written <= 0:
                            raise OSError(
                                'Guest evidence copy made no progress')
                        view = view[written:]
                os.fsync(target_file)
                if (copied != observed.st_size
                        or _file_identity(os.fstat(source_file)) !=
                        _file_identity(observed)):
                    raise ValueError('Guest evidence changed while copying')
            finally:
                if target_file is not None:
                    os.close(target_file)
                os.close(source_file)
            retained = os.open(
                name, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC
                | os.O_NOFOLLOW, dir_fd=target_directory)
            try:
                retained_info = os.fstat(retained)
                retained_hash, retained_bytes = _hash_descriptor(retained)
                if (not stat.S_ISREG(retained_info.st_mode)
                        or retained_info.st_nlink != 1
                        or retained_info.st_size != observed.st_size
                        or retained_bytes != observed.st_size
                        or retained_hash != source_hash.hexdigest()):
                    raise ValueError('Retained guest evidence changed')
            finally:
                os.close(retained)
        if (_file_identity(os.fstat(source_directory)) !=
                _file_identity(before_directory)
                or names(source_directory, len(entries) + 1) != entries):
            raise ValueError('Guest evidence directory changed while copying')
        if names(target_directory, len(entries) + 1) != entries:
            raise ValueError('Retained guest evidence directory changed')

    try:
        os.mkdir(target.name, mode=0o700, dir_fd=parent_fd)
        target_fd = os.open(
            target.name, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC
            | os.O_NOFOLLOW, dir_fd=parent_fd)
        copy_directory(source_fd, target_fd, 1)
        os.fsync(target_fd)
        os.fsync(parent_fd)
    finally:
        if target_fd is not None:
            os.close(target_fd)
        os.close(parent_fd)
        os.close(source_fd)
    return counts


def main():
    if os.environ.get('GITHUB_ACTIONS') != 'true' or os.environ.get('RUNNER_ENVIRONMENT') != 'github-hosted' or os.geteuid() != 0:
        raise SystemExit('Package discovery requires the disposable hosted resource unit')
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--profile', choices=(
        'hyprland', 'hyprland-runtime', 'launcher', 'elephant-build',
        'walker-build', 'tolaria-build', 'container-runtime',
        'headless-selinux'), default='hyprland')
    args = parser.parse_args()
    headless = args.profile == 'headless-selinux'
    root = Path.cwd()
    selected_requirements = requirements_input(root, args.profile)
    sys.path.insert(0, str(root / 'image/toolchain'))
    from bootstrap_cosign import bootstrap
    evidence = root / '.cache/fedora-package-evidence'
    evidence.mkdir(parents=True, exist_ok=True)
    process_group = Path('/sys/fs/cgroup') / Path(Path('/proc/self/cgroup').read_text().strip().split('::', 1)[1]).relative_to('/')
    require((process_group.name == 'supervisor'), "Validation failed: process_group.name == 'supervisor'")
    group = process_group.parent
    require((group.name.startswith('symbi-fedora-packages-') and group.name.endswith('.service')), "Validation failed: group.name.startswith('symbi-fedora-packages-') and group.name.endswith('.service')")
    require((not (group / 'cgroup.procs').read_text().strip()), "Validation failed: not (group / 'cgroup.procs').read_text().strip()")
    names = ('memory.max', 'memory.swap.max', 'cpu.max', 'pids.max')
    limits = {name: (group / name).read_text().strip() for name in names}
    (evidence / 'cgroup-limits.json').write_text(json.dumps(limits, indent=2) + '\n')
    expected_memory = '4294967296' if headless else '3221225472'
    require((limits == {'memory.max': expected_memory, 'memory.swap.max': '0',
                      'cpu.max': '200000 100000', 'pids.max': '256'}), "Validation failed: limits == {'memory.max': expected_memory, 'memory.swap.max': '0', 'cpu.max': '200000 100000', 'pids.max': '256'}")
    output = root / '.cache/fedora-package-output'
    run_output = output
    private_storage = None
    podman = None
    podman_env = None
    container = LEGACY_DISCOVERY_CONTAINER
    private_cleanup = None
    private_release = None
    private_teardown = None
    cleanup_marker = None
    candidate_passed = False
    evidence_retained = False
    cleanup_confirmed = False
    host_state_restored = False
    host_state_normal_unmount = False
    storage_teardown_confirmed = False
    network_helper_cleanup_confirmed = False
    slirp_qualification = None
    slirp_processes_before = None
    legacy_runroot = None
    recovery_authorized = False
    summary = None
    failure = None
    finalization_failures = []
    try:
        if headless:
            sys.path.insert(0, str(root))
            from image.atomic.selinux.artifact import (
                canonical_bytes, unique_json, validate_requirements)
            from image.headless.verify_base import (
                AUTHENTICATED, VERIFIED, load_candidate,
                bind_private_host_state, bounded_run, cleanup_private_store,
                create_storage,
                podman_environment, privatize_mount_namespace,
                release_private_host_state,
                revalidate_private_host_state,
                revalidate_storage_filesystem,
                require_candidate_state, require_signatures,
                select_child_manifest, unique_json_output,
                validate_image_inspect, validate_podman_store,
                teardown_storage, write_cleanup_marker)
            pins, pin, verification_key = load_candidate(root)
            if require_candidate_state(pins) not in (AUTHENTICATED, VERIFIED):
                raise ValueError(
                    'Headless package discovery requires an authenticated base')
            trust_source = 'image/headless/fedora-package-trust.json'
            requirements_path = root / selected_requirements
            requirements_bytes = requirements_path.read_bytes()
            requirements = unique_json(requirements_bytes)
            if requirements_bytes != canonical_bytes(requirements):
                raise ValueError('Headless SELinux requirements are not canonical')
            validate_requirements(requirements, root=root)
            if requirements['base']['index'] != pin['image']:
                raise ValueError('Headless package requirements select another base')
        else:
            sys.path.insert(0, str(root / 'image'))
            from recipe import render
            from inventory import require_subject
            pins = json.loads((root / 'image/base-images.json').read_text())
            render(pins, 'generic', root)
            pin = pins['variants']['generic']
            verification_key = root / pin['public_key']
            trust_source = 'image/hyprland/fedora-package-trust.json'
        trust_bytes = (root / trust_source).read_bytes()
        trust = unique_json(trust_bytes) if headless else json.loads(
            trust_bytes)
        if headless:
            if (trust.get('key', {}).get('path') !=
                    'image/hyprland/keys/fedora-45-primary.asc'
                    or trust['key'].get('sha256') != FEDORA_45_KEY_SHA256
                    or trust['key'].get('fingerprint') !=
                        FEDORA_45_FINGERPRINT
                    or trust['source'].get('path') !=
                        '/usr/share/pki/rpm-gpg/'
                        'RPM-GPG-KEY-fedora-45-primary'
                    or trust['source'].get('index') != pin['image']
                    or trust['source'].get('child') !=
                        requirements['base']['child']
                    or trust['source'].get('rpm_inventory') !=
                        requirements['base']['rpm_inventory']
                    or trust.get('os_qualified') is not False):
                raise ValueError('Headless Fedora trust is not base-bound')
        else:
            require((trust['source']['image'] == pin['image']), "Validation failed: trust['source']['image'] == pin['image']")
        cosign = bootstrap(root, evidence)
        verified = subprocess.check_output([str(cosign), 'verify', '--key', str(verification_key),
                                            '--output', 'json', pin['image']], text=True, timeout=180)
        if headless:
            require_signatures(unique_json_output(verified), pin['image'])
        else:
            require_subject(json.loads(verified), pin['image'])
        (evidence / 'base-signature.json').write_text(verified)
        inputs = root / '.cache/fedora-package-inputs'
        inputs.mkdir()
        paths = {
            'resolve_packages.py': 'image/hyprland/resolve_packages.py',
            'guest_inventory.py': 'image/hyprland/guest_inventory.py',
            'build-requirements.json': selected_requirements,
            'fedora-package-trust.json': trust_source,
            'fedora-45-primary.asc': trust['key']['path'],
            'dnf.conf': 'image/hyprland/package-dnf.conf',
            'repos/fedora-build.repo': 'image/hyprland/fedora-build.repo',
        }
        bindings = {}
        for name, path in paths.items():
            source = (root / path).resolve(strict=True)
            if path in (selected_requirements, trust_source):
                allowed_root = root / Path(path).parent
            elif name == 'build-requirements.json' and args.profile in ('launcher', 'elephant-build', 'walker-build'):
                allowed_root = root / 'image/launcher'
            elif name == 'build-requirements.json' and args.profile == 'tolaria-build':
                allowed_root = root / 'image/tolaria'
            elif name == 'build-requirements.json' and args.profile == 'container-runtime':
                allowed_root = root / 'image/container'
            else:
                allowed_root = root / 'image/hyprland'
            require((source.is_relative_to(allowed_root)), 'Validation failed: source.is_relative_to(allowed_root)')
            target = inputs / name
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source, target)
            bindings[name] = digest(target)
        require((bindings['fedora-45-primary.asc'] == trust['key']['sha256']), "Validation failed: bindings['fedora-45-primary.asc'] == trust['key']['sha256']")
        repo_pin = json.loads((root / 'image/hyprland/package-repository-inputs.json').read_text())
        require((bindings['repos/fedora-build.repo'] == repo_pin['selected_configuration_sha256']), "Validation failed: bindings['repos/fedora-build.repo'] == repo_pin['selected_configuration_sha256']")
        bindings_path = evidence / 'input-bindings.json'
        bindings_path.write_text(json.dumps({'source_commit': os.environ['GITHUB_SHA'], 'profile': args.profile,
                                             'requirements_source': selected_requirements, 'files': bindings}, indent=2) + '\n')
        if headless:
            mount_namespace = privatize_mount_namespace(evidence)
            private_storage = create_storage(
                root, evidence, os.environ['GITHUB_RUN_ID'],
                os.environ['GITHUB_RUN_ATTEMPT'])
            host_write_confinement = bind_private_host_state(
                private_storage, evidence)
            filesystem_after_bind = revalidate_storage_filesystem(
                private_storage, evidence, 'after-host-bind')
            run_output = private_storage['mountpoint'] / 'package-output'
            run_output.mkdir(mode=0o700)
            podman_env = podman_environment(private_storage)
            podman = [
                '/usr/bin/podman', '--cgroup-manager=cgroupfs',
                '--events-backend=none',
                '--root', str(private_storage['graph_root']),
                '--runroot', str(private_storage['run_root']),
                '--tmpdir', str(private_storage['libpod_tmp']),
                '--volumepath', str(private_storage['volume_path']),
                '--hooks-dir', str(private_storage['hooks'])]
            auth = private_storage['auth']
            info_result = bounded_run(
                podman + ['info', '--format=json'], 30, evidence,
                'headless-podman-info', env=podman_env)
            info_result.check_returncode()
            podman_info = unique_json_output(info_result.stdout)
            private_store = validate_podman_store(
                podman_info, private_storage)
            slirp_qualification = qualify_slirp4netns(
                podman_info, evidence, bounded_run)
            slirp_processes_before = write_slirp4netns_processes(
                slirp_qualification['identity'], evidence, 'before')
            host_state_after_info = revalidate_private_host_state(
                private_storage, evidence, 'after-host-info')
            (evidence / 'headless-private-storage.json').write_text(
                json.dumps({
                    'capacity_bytes': private_storage['capacity_bytes'],
                    'mount_namespace': mount_namespace,
                    'host_write_confinement': host_write_confinement,
                    'filesystem_after_bind': filesystem_after_bind,
                    'store': private_store,
                    'host_state_after_info': host_state_after_info,
                }, indent=2) + '\n')
        else:
            output.mkdir()
            storage_root = root / '.cache/fedora-package-storage'
            storage_root.mkdir()
            legacy_runroot = create_package_runroot(
                os.environ['GITHUB_RUN_ID'], os.environ['GITHUB_RUN_ATTEMPT'])
            podman = [
                'podman', '--cgroup-manager=cgroupfs',
                '--root', str(storage_root / 'root'),
                '--runroot', str(legacy_runroot['path'])]
            auth = storage_root / 'auth.json'
            auth.write_text('{"auths": {}}\n')
        resolver_image = pin['image']
        selected = None
        rows_before = None
        if headless:
            manifest_result = bounded_run(
                podman + ['manifest', 'inspect', '--authfile', str(auth),
                          '--tls-verify=true', pin['image']],
                180, evidence, 'exact-manifest', env=podman_env)
            manifest_result.check_returncode()
            manifest = unique_json_output(manifest_result.stdout)
            selected = select_child_manifest(
                manifest, pin['image'],
                {'os': 'linux', 'architecture': 'amd64'})
            repository = pin['image'].split('@', 1)[0]
            resolver_image = repository + '@' + selected['child_digest']
            if resolver_image != requirements['base']['child']:
                raise ValueError('Signed base selected another AMD64 child')
        pull = podman + ['pull', '--authfile', str(auth),
                         '--tls-verify=true']
        if headless:
            pull.append('--platform=linux/amd64')
            pull_result = bounded_run(
                pull + [resolver_image], 1200, evidence, 'pull',
                8 * 1024**2, env=podman_env)
            pull_result.check_returncode()
            resource_snapshot(group, evidence, 'after-pull')
            host_dns = bounded_run(
                ['/usr/bin/getent', 'ahostsv4', DNS_PROBE_HOST],
                15, evidence, 'host-dns-preflight')
            host_dns.check_returncode()
        else:
            with (evidence / 'pull.log').open('w') as log:
                subprocess.run(
                    pull + [resolver_image], stdout=log,
                    stderr=subprocess.STDOUT, check=True, timeout=1200)
        if headless:
            inspect_before = bounded_run(
                podman + ['image', 'inspect', resolver_image],
                30, evidence, 'image-inspect-before', env=podman_env)
            inspect_before.check_returncode()
            rows_before = unique_json_output(inspect_before.stdout)
            resolver_image = validate_image_inspect(
                rows_before, requirements['base']['child'],
                selected['child_digest'])
        command = podman + [
            'run', '--rm', '--pull=never', '--name=' + container,
        ]
        command += ['--user=0', '--read-only',
                            '--network=' + package_network_mode(args.profile),
                            '--cgroup-parent=/' + str(group.relative_to('/sys/fs/cgroup')),
                            '--cap-drop=ALL', '--security-opt=no-new-privileges', '--pids-limit=128',
                            '--memory=2g', '--memory-swap=2g', '--cpus=1',
                            '--mount', f'type=bind,src={inputs},dst=/inputs,ro',
                            '--mount', f'type=bind,src={run_output},dst=/output',
                            '--env=PYTHONDONTWRITEBYTECODE=1', '--env=LANG=C.UTF-8',
                            '--entrypoint=/usr/bin/python3', resolver_image, '/inputs/resolve_packages.py']
        if headless:
            resource_snapshot(group, evidence, 'before-resolver')
            try:
                resolver_result = bounded_run(
                    command, 1500, evidence, 'resolver-container',
                    8 * 1024**2, env=podman_env)
            finally:
                resource_snapshot(group, evidence, 'after-resolver')
            resolver_result.check_returncode()
        else:
            subprocess.run(command, check=True, timeout=1500)
        if headless:
            inspect_after = bounded_run(
                podman + ['image', 'inspect', resolver_image],
                30, evidence, 'image-inspect-after', env=podman_env)
            inspect_after.check_returncode()
            rows_after = unique_json_output(inspect_after.stdout)
            validate_image_inspect(
                rows_after, requirements['base']['child'],
                selected['child_digest'])
            if rows_after != rows_before:
                raise ValueError('Exact headless child changed during discovery')
            revalidate_storage_filesystem(
                private_storage, evidence, 'after-discovery')
            revalidate_private_host_state(
                private_storage, evidence, 'after-discovery')
        result_path = run_output / 'evidence/result.json'
        if headless:
            result_bytes = _read_bounded_regular(
                result_path, MAX_EVIDENCE_BYTES)
            result = unique_json_output(result_bytes)
            validate_headless_host_bindings(result, requirements, trust)
        else:
            result_bytes = result_path.read_bytes()
            result = json.loads(result_bytes)
        validate_discovery_result(args.profile, result)
        if headless:
            output.mkdir(mode=0o700)
            retained_packages = copy_exact_candidate_rpms(
                run_output / 'rpms', output / 'rpms', result['packages'])
            (output / 'evidence').mkdir(mode=0o700)
            retained_manifest = _write_exclusive_regular(
                output / 'evidence/result.json', result_bytes)
            if (retained_packages != {
                    'files': len(result['packages']),
                    'bytes': sum(row['bytes'] for row in result['packages'])}
                    or retained_manifest['sha256'] !=
                    hashlib.sha256(result_bytes).hexdigest()):
                raise ValueError('Retained candidate inventory changed')
        else:
            for row in result['packages']:
                name = row['filename']
                require((Path(name).name == name and name.endswith('.rpm')), "Validation failed: Path(name).name == name and name.endswith('.rpm')")
                package = run_output / 'rpms' / name
                require((not package.is_symlink() and digest(package) == row['sha256']), "Validation failed: not package.is_symlink() and digest(package) == row['sha256']")
        summary = {
            'passed': False,
            'base': result['base'] if headless else pin['image'],
            'source_commit': os.environ['GITHUB_SHA'],
            'profile': args.profile, 'requirements_sha256': bindings['build-requirements.json'],
            'repository_configuration_sha256': bindings['repos/fedora-build.repo'],
            'input_bindings_sha256': digest(bindings_path),
            'packages': len(result['packages']),
            'rpm_manifest_sha256': hashlib.sha256(result_bytes).hexdigest(),
            'os_qualified': False,
            'scope': 'Candidate signed build inputs, not installed or compiled',
        }
        if args.profile == 'container-runtime':
            summary.update({
                'installed_root_nevras': result['installed_root_nevras'],
                'downloaded_root_nevras': result['downloaded_root_nevras'],
                'offline_closure_verified': True,
                'scope': 'Candidate signed package closure; not installed, compiled or qualified',
            })
        elif headless:
            summary.update({
                'base_inventory_verified': True,
                'inherited_base_nevras': result['inherited_base_nevras'],
                'requested_root_nevras': result['requested_root_nevras'],
                'scope': ('Candidate signed GCC delta for the exact headless '
                          'child; not installed, compiled or qualified'),
            })
        candidate_passed = True
    except Exception as error:
        failure = error
    finally:
        guest_evidence = run_output / 'evidence'
        guest_copy = None
        if private_storage is not None:
            try:
                if podman is None or podman_env is None:
                    raise ValueError('Private Podman cleanup is unavailable')
                private_cleanup = cleanup_private_store(
                    podman, podman_env, container, evidence)
                cleanup_confirmed = True
                if (slirp_qualification is None
                        or slirp_processes_before is None):
                    raise ValueError(
                        'slirp4netns cleanup evidence is unavailable')
                slirp_processes_after = write_slirp4netns_processes(
                    slirp_qualification['identity'], evidence, 'after')
                if slirp_processes_after != slirp_processes_before:
                    raise ValueError('slirp4netns helper survived cleanup')
                network_helper_cleanup_confirmed = True
            except Exception as error:
                finalization_failures.append(
                    'private-store-cleanup: ' + type(error).__name__ + ': '
                    + str(error))
        try:
            if (headless and private_storage is not None
                    and cleanup_confirmed is not True):
                raise ValueError(
                    'Guest evidence retention requires confirmed container '
                    'and image absence')
            if guest_evidence.is_dir() or guest_evidence.is_symlink():
                guest_copy = copy_bounded_evidence(
                    guest_evidence, evidence / 'guest')
                evidence_retained = True
            elif headless:
                raise ValueError('Guest evidence directory was not produced')
        except Exception as error:
            finalization_failures.append(
                'guest-evidence: ' + type(error).__name__ + ': ' + str(error))
        if private_storage is not None:
            try:
                binding = private_storage.get('host_containers_bind')
                if not isinstance(binding, dict):
                    raise ValueError('Private host-state bind was not established')
                private_release = release_private_host_state(
                    private_storage, evidence)
                host_state_restored = private_release.get('restored') is True
                host_state_normal_unmount = (
                    private_release.get('normal_unmount') is True)
            except Exception as error:
                finalization_failures.append(
                    'host-state-release: ' + type(error).__name__ + ': '
                    + str(error))
            try:
                if (cleanup_confirmed is not True
                        or host_state_restored is not True
                        or host_state_normal_unmount is not True):
                    raise ValueError(
                        'Cleanup marker requires an empty store and normal '
                        'host-state restoration')
                cleanup_marker = write_cleanup_marker(
                    root, evidence, private_storage,
                    os.environ['GITHUB_RUN_ID'],
                    os.environ['GITHUB_RUN_ATTEMPT'],
                    os.environ['GITHUB_SHA'])
                recovery_authorized = True
            except Exception as error:
                finalization_failures.append(
                    'cleanup-marker: ' + type(error).__name__ + ': '
                    + str(error))
            try:
                private_teardown = teardown_storage(
                    private_storage, evidence, recovery_authorized)
                storage_teardown_confirmed = (
                    private_teardown.get('teardown_confirmed') is True
                    and private_teardown.get('normal_unmount') is True
                    and host_state_restored is True
                    and host_state_normal_unmount is True)
            except Exception as error:
                finalization_failures.append(
                    'storage-teardown: ' + type(error).__name__ + ': '
                    + str(error))
        elif legacy_runroot is not None:
            try:
                if podman is None:
                    raise ValueError('Legacy Podman cleanup is unavailable')
                container_absent = remove_legacy_discovery_container(podman)
                cleanup_package_runroot(legacy_runroot, container_absent)
            except Exception as error:
                finalization_failures.append(
                    'runroot-cleanup: ' + type(error).__name__ + ': '
                    + str(error))
        final = {}
        for name in (*names, 'memory.peak', 'memory.current',
                     'memory.swap.current', 'memory.events', 'cpu.stat'):
            try:
                final[name] = (group / name).read_text().strip()
            except Exception as error:
                finalization_failures.append(
                    'resource-' + name + ': ' + type(error).__name__ + ': '
                    + str(error))
        try:
            (evidence / 'cgroup-final.json').write_text(
                json.dumps(final, indent=2) + '\n')
        except Exception as error:
            finalization_failures.append(
                'resource-evidence: ' + type(error).__name__ + ': '
                + str(error))
        if headless:
            backing = (private_storage['backing'] if private_storage is not None
                       else root / '.cache/headless-base-storage.ext4')
            backing_absent = not backing.exists() and not backing.is_symlink()
            passed, gate_failures = headless_final_gate(
                candidate_passed, final, limits,
                cleanup_confirmed and recovery_authorized,
                host_state_restored, host_state_normal_unmount,
                storage_teardown_confirmed, backing_absent,
                evidence_retained, network_helper_cleanup_confirmed)
            if finalization_failures:
                passed = False
                gate_failures.append('finalization')
            if summary is None:
                summary = {
                    'passed': False,
                    'source_commit': os.environ.get('GITHUB_SHA'),
                    'profile': args.profile,
                    'os_qualified': False,
                    'scope': ('Candidate signed GCC delta discovery; no '
                              'installation, compilation or qualification'),
                }
            summary.update({
                'passed': passed,
                'candidate_completed': candidate_passed,
                'guest_evidence': guest_copy,
                'private_store_cleanup_confirmed': cleanup_confirmed,
                'host_state_restored': host_state_restored,
                'host_state_normal_unmount': host_state_normal_unmount,
                'cleanup_marker_written': recovery_authorized,
                'storage_teardown_confirmed': storage_teardown_confirmed,
                'private_storage_removed': backing_absent,
                'network_helper_cleanup_confirmed':
                    network_helper_cleanup_confirmed,
                'resource_final': final,
                'final_gate_failures': gate_failures,
                'finalization_failures': finalization_failures,
            })
            if failure is not None:
                summary['failure'] = (type(failure).__name__ + ': '
                                      + str(failure))
            try:
                (evidence / 'headless-private-storage-cleanup.json').write_text(
                    json.dumps({
                        'podman': private_cleanup,
                        'host_state': private_release,
                        'marker': cleanup_marker,
                        'storage': private_teardown,
                        'backing_absent': backing_absent,
                    }, indent=2) + '\n')
                (evidence / 'result.json').write_text(
                    json.dumps(summary, indent=2) + '\n')
            except Exception as error:
                finalization_failures.append(
                    'final-evidence: ' + type(error).__name__ + ': '
                    + str(error))
        else:
            passed, resource_failures = headless_final_gate(
                candidate_passed, final, limits, True, True, True,
                True, True, evidence_retained, True)
            if finalization_failures:
                passed = False
                resource_failures.append('finalization')
            diagnostics = {
                'candidate_completed': candidate_passed,
                'guest_evidence': guest_copy,
                'resource_final': final,
                'final_gate_failures': resource_failures,
                'finalization_failures': finalization_failures,
            }
            if failure is not None:
                diagnostics['failure'] = (type(failure).__name__ + ': '
                                          + str(failure))
            try:
                (evidence / 'finalization.json').write_text(
                    json.dumps(diagnostics, indent=2) + '\n')
            except Exception as error:
                finalization_failures.append(
                    'final-evidence: ' + type(error).__name__ + ': '
                    + str(error))
                passed = False
                if 'finalization' not in resource_failures:
                    resource_failures.append('finalization')
            if summary is not None:
                try:
                    summary = finalize_legacy_summary(
                        args.profile, summary, passed)
                    (evidence / 'result.json').write_text(
                        json.dumps(summary, indent=2) + '\n')
                except Exception as error:
                    finalization_failures.append(
                        'result-evidence: ' + type(error).__name__ + ': '
                        + str(error))
                    passed = False
            if not passed:
                finalization_failures.extend(resource_failures)
    if failure is not None:
        raise failure
    if finalization_failures:
        raise ValueError('Fedora package discovery finalization failed: '
                         + '; '.join(finalization_failures))
    if headless and (summary is None or summary.get('passed') is not True):
        raise ValueError(
            'Headless package discovery did not pass its final resource gate')


if __name__ == '__main__':
    if sys.argv[1:] == ['--post-unit-cleanup']:
        sys.path.insert(0, str(Path.cwd()))
        from image.headless.verify_base import post_unit_cleanup
        post_unit_cleanup(Path('.cache/fedora-package-evidence'))
    elif not sys.argv[1:]:
        main()
    else:
        main()
