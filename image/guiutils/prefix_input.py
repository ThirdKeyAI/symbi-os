"""Consume the exact two-file Hyprland dialog development prefix."""
import hashlib
from pathlib import Path, PurePosixPath
import shutil
import stat
import tarfile
import tempfile
import zipfile

from image.toolchain.reuse import digest, exact_hash, unique_json


FILES = {
    'bin/hyprland-dialog': 0o755,
    'share/licenses/hyprland-guiutils/LICENSE': 0o644,
}


def require_manifest(manifest, lock, pins, base, rpm_hash, compositor_hash,
                     portal_hash):
    try:
        if (type(lock['schema']) is not int or lock['schema'] != 1
                or lock['status'] != 'selected'
                or any(lock[name] is not False for name in (
                    'qualified', 'product_installation'))
                or not exact_hash(lock['tested_commit'], 40)
                or not exact_hash(lock['manifest_sha256'])
                or manifest != lock['manifest']
                or type(manifest['schema']) is not int or manifest['schema'] != 1
                or manifest['compiled'] is not True
                or any(manifest[name] is not False for name in (
                    'os_qualified', 'selected_base_qualified'))
                or manifest['source_commit'] != lock['tested_commit']
                or manifest['base'] != base or manifest['source_inputs'] != pins
                or manifest['rpm_lock_sha256'] != rpm_hash
                or manifest['reused_compositor_manifest_sha256'] != compositor_hash
                or manifest['reused_portal_manifest_sha256'] != portal_hash
                or not exact_hash(manifest['compile_report_sha256'])
                or not exact_hash(manifest['help_sha256'])
                or not exact_hash(manifest['payload_sha256'])
                or type(manifest['payload_bytes']) is not int
                or not 0 < manifest['payload_bytes'] <= 32 * 1024**2):
            raise ValueError('Hyprland dialog source/build bindings changed')
        artifact = lock['artifact']
        if (set(artifact) != {'id', 'name', 'bytes', 'sha256'}
                or type(artifact['id']) is not int or artifact['id'] <= 0
                or artifact['name'] != 'guiutils-development-prefix'
                or type(artifact['bytes']) is not int
                or not 0 < artifact['bytes'] <= 33 * 1024**2
                or not exact_hash(artifact['sha256'])):
            raise ValueError('Invalid Hyprland dialog artifact identity')
        files = manifest['files']
        if not isinstance(files, dict) or set(files) != set(FILES):
            raise ValueError('Hyprland dialog prefix must contain exactly two files')
        for name, mode in FILES.items():
            row = files[name]
            if (set(row) != {'sha256', 'bytes', 'mode'}
                    or not exact_hash(row['sha256'])
                    or type(row['bytes']) is not int
                    or not 0 < row['bytes'] <= 16 * 1024**2
                    or type(row['mode']) is not int or row['mode'] != mode):
                raise ValueError('Invalid Hyprland dialog file identity')
        license_row = files['share/licenses/hyprland-guiutils/LICENSE']
        license_source = pins['component']['reviewed_files']['LICENSE']
        if (license_row['sha256'] != license_source['sha256']
                or license_row['bytes'] != license_source['bytes']):
            raise ValueError('Hyprland dialog license differs from reviewed source')
    except (KeyError, TypeError, AttributeError) as error:
        raise ValueError('Malformed Hyprland dialog prefix binding') from error
    return manifest


def unpack_prefix(archive, lock, pins, base, rpm_hash, compositor_hash,
                  portal_hash, destination):
    manifest = require_manifest(
        lock['manifest'], lock, pins, base, rpm_hash, compositor_hash,
        portal_hash)
    if (archive.is_symlink() or not archive.is_file()
            or archive.resolve() != archive
            or archive.stat().st_size != lock['artifact']['bytes']
            or digest(archive) != lock['artifact']['sha256']):
        raise ValueError('Hyprland dialog artifact changed')
    if (destination.exists() or destination.is_symlink()
            or not destination.parent.is_dir()
            or destination.parent.resolve() != destination.parent):
        raise ValueError('Use a new dialog destination below a regular parent')
    created = False
    try:
        with tempfile.TemporaryDirectory(
                prefix='guiutils-input-', dir=destination.parent) as temporary:
            payload = Path(temporary) / 'guiutils-prefix.tar.gz'
            with zipfile.ZipFile(archive) as bundle:
                rows = bundle.infolist()
                if (len(rows) != 2 or {row.filename for row in rows} != {
                        'manifest.json', 'guiutils-prefix.tar.gz'}):
                    raise ValueError('Unexpected or duplicate dialog ZIP member')
                for row in rows:
                    maximum = (256 * 1024 if row.filename == 'manifest.json'
                               else manifest['payload_bytes'])
                    if (row.flag_bits & 1
                            or stat.S_IFMT(row.external_attr >> 16) not in (
                                0, stat.S_IFREG)
                            or row.compress_type not in (
                                zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED)
                            or not 0 < row.file_size <= maximum):
                        raise ValueError('Unsafe or oversized dialog ZIP member')
                raw = bundle.read('manifest.json')
                if (hashlib.sha256(raw).hexdigest() != lock['manifest_sha256']
                        or unique_json(raw) != manifest):
                    raise ValueError('Dialog manifest differs from reviewed bytes')
                if (bundle.getinfo('guiutils-prefix.tar.gz').file_size
                        != manifest['payload_bytes']):
                    raise ValueError('Dialog payload length changed')
                with bundle.open('guiutils-prefix.tar.gz') as source, payload.open('xb') as target:
                    shutil.copyfileobj(source, target, length=64 * 1024)
            if digest(payload) != manifest['payload_sha256']:
                raise ValueError('Dialog payload hash changed')

            files = {'guiutils/' + name: row
                     for name, row in manifest['files'].items()}
            directories = {'guiutils'}
            for name in files:
                directories.update(
                    str(parent) for parent in PurePosixPath(name).parents
                    if str(parent) != '.')
            with tarfile.open(payload, 'r:gz') as bundle:
                entries = {}
                for member in bundle:
                    name = member.name.rstrip('/')
                    path = PurePosixPath(name)
                    if (not name or path.is_absolute() or '..' in path.parts
                            or path.as_posix() != name or '\\' in name
                            or name in entries or len(entries) >= 16):
                        raise ValueError('Unsafe or duplicate dialog archive path')
                    if member.isdir():
                        if (name not in directories or member.mode != 0o755
                                or member.size != 0):
                            raise ValueError('Unreviewed dialog directory')
                    else:
                        row = files.get(name)
                        if (row is None or not member.isfile()
                                or member.mode != row['mode']
                                or member.size != row['bytes']):
                            raise ValueError('Dialog file type, mode or size changed')
                    entries[name] = member
                if set(entries) != set(files) | directories:
                    raise ValueError('Incomplete Hyprland dialog prefix')
                destination.mkdir(mode=0o700)
                created = True
                for name in sorted(directories, key=lambda item: (item.count('/'), item)):
                    (destination / name).mkdir(mode=0o755)
                for name, row in files.items():
                    target = destination / name
                    with bundle.extractfile(entries[name]) as source, target.open('xb') as output:
                        shutil.copyfileobj(source, output, length=64 * 1024)
                    target.chmod(row['mode'])
                    if digest(target) != row['sha256']:
                        raise ValueError('Installed Hyprland dialog bytes changed')
        return manifest
    except BaseException:
        if created:
            shutil.rmtree(destination)
        raise


def load_prefix(root, base):
    """Return current exact consumer arguments and their source bindings."""
    from image.guiutils.inputs import load_inputs, regular_bytes

    root = Path(root).resolve()
    pins, _, bindings = load_inputs(root)

    def load(relative):
        raw = regular_bytes(root, relative)
        bindings[relative] = hashlib.sha256(raw).hexdigest()
        return unique_json(raw)

    rpm_hash = bindings['image/portal/build-rpms.lock.json']
    compositor = load('image/hyprland/development-prefix.lock.json')
    portal = load('image/portal/development-prefix.lock.json')
    lock = load('image/guiutils/development-prefix.lock.json')
    if lock.get('status') != 'selected' or 'manifest' not in lock:
        raise ValueError('No Hyprland dialog development prefix is selected')
    args = (
        lock, pins, base, rpm_hash, compositor['manifest_sha256'],
        portal['manifest_sha256'])
    require_manifest(lock['manifest'], *args)
    return args, bindings
