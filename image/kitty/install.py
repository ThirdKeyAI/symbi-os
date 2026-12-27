"""Stage the authenticated Kitty bundle for one experimental generic image."""
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import subprocess
import tarfile

from image.desktop.files import copy_regular
from image.kitty.bundle import inspect_archive, require_signature


ARCHIVE_NAME = 'kitty-0.51.0-x86_64.txz'
SIGNATURE_NAME = ARCHIVE_NAME + '.sig'
EXPECTED_EXCLUDED_NEVRAS = {
    'kitty-0.48.2-1.fc45.x86_64',
    'kitty-kitten-0.48.2-1.fc45.x86_64',
    'kitty-shell-integration-0.48.2-1.fc45.noarch',
    'kitty-terminfo-0.48.2-1.fc45.noarch',
}


def _digest(path):
    with path.open('rb') as source:
        return hashlib.file_digest(source, 'sha256').hexdigest()


def _unique_json(path, maximum=4 * 1024**2):
    if (path.is_symlink() or not path.is_file() or path.resolve() != path
            or not 0 < path.stat().st_size <= maximum):
        raise ValueError('Expected a direct bounded JSON input: '+str(path))

    def unique(pairs):
        value = {}
        for key, item in pairs:
            if key in value:
                raise ValueError('Duplicate Kitty input key: '+key)
            value[key] = item
        return value

    try:
        value = json.loads(path.read_bytes(), object_pairs_hook=unique,
                           parse_constant=lambda item: (_ for _ in ()).throw(
                               ValueError('Non-finite Kitty input value: '+item)))
    except (json.JSONDecodeError, UnicodeDecodeError) as error:
        raise ValueError('Malformed Kitty JSON input') from error
    if not isinstance(value, dict):
        raise ValueError('Kitty JSON input is not an object')
    return value


def _bound_file(root, identity, maximum=4 * 1024**2):
    if (not isinstance(identity, dict) or set(identity) != {'path', 'bytes', 'sha256'}
            or type(identity['bytes']) is not int or not 0 < identity['bytes'] <= maximum
            or not isinstance(identity['sha256'], str)
            or re.fullmatch(r'[0-9a-f]{64}', identity['sha256']) is None):
        raise ValueError('Malformed Kitty file identity')
    relative = PurePosixPath(identity['path']) if isinstance(identity['path'], str) else None
    if (relative is None or relative.is_absolute() or relative.as_posix() != identity['path']
            or '..' in relative.parts):
        raise ValueError('Unsafe Kitty repository path')
    path = root/relative
    if (path.is_symlink() or not path.is_file() or path.resolve() != path
            or path.stat().st_size != identity['bytes'] or _digest(path) != identity['sha256']):
        raise ValueError('Kitty retained input changed: '+identity['path'])
    return path


def require_selection(root):
    """Bind the experimental selection to the corrected retained inspection."""
    root = Path(root).resolve()
    selection = _unique_json(root/'image/kitty/selection.json')
    if (set(selection) != {'schema', 'status', 'development_image_included',
                           'security_qualified', 'os_qualified', 'release_qualified',
                           'version', 'architecture', 'bundle_inputs',
                           'retained_inspection', 'installation', 'excluded_fedora_nevras'}
            or selection.get('schema') != 1
            or selection.get('status') != 'highly-experimental-generic-image'
            or selection.get('development_image_included') is not True
            or any(selection.get(name) is not False for name in
                   ('security_qualified', 'os_qualified', 'release_qualified'))
            or selection.get('version') != '0.51.0'
            or selection.get('architecture') != 'x86_64'
            or set(selection.get('excluded_fedora_nevras', ())) != EXPECTED_EXCLUDED_NEVRAS
            or len(selection.get('excluded_fedora_nevras', ())) != 4):
        raise ValueError('Unexpected Kitty experimental selection')

    inputs_path = _bound_file(root, selection['bundle_inputs'])
    pins = _unique_json(inputs_path)
    assets = pins.get('assets')
    if (pins.get('schema') != 1 or pins.get('selected') is not False
            or pins.get('security_qualified') is not False
            or pins.get('version') != selection['version']
            or pins.get('publisher_fingerprint') != '3CE1780F78DD88DF45194FD706BC317B515ACE7C'
            or not isinstance(assets, list) or len(assets) != 2
            or [row.get('name') for row in assets] != [ARCHIVE_NAME, SIGNATURE_NAME]
            or assets[0] != {
                'name': ARCHIVE_NAME, 'id': 763989527,
                'url': 'https://github.com/kovidgoyal/kitty/releases/download/v0.51.0/'+ARCHIVE_NAME,
                'bytes': 47103100,
                'sha256': 'c285daaf1b699997614939c8d1cd92dd8b99302ff12f18efcc3f69382aa72b1d'}
            or assets[1] != {
                'name': SIGNATURE_NAME, 'id': 763993726,
                'url': 'https://github.com/kovidgoyal/kitty/releases/download/v0.51.0/'+SIGNATURE_NAME,
                'bytes': 566,
                'sha256': '9131a2df2f75ed8860d2f0479eee4b68f8df4b913fbeb336d8a1cca71c353624'}):
        raise ValueError('Kitty bundle pin changed')
    key = root/pins['public_key']['file']
    if (pins['public_key'].get('sha256') != '46b6b81f4cf237010916cf3324140fe0ed5a1da98eb73051578f01be6237c8bf'
            or key.is_symlink() or not key.is_file() or key.resolve() != key
            or _digest(key) != pins['public_key']['sha256']):
        raise ValueError('Kitty publisher key changed')

    retained = selection['retained_inspection']
    if (not isinstance(retained, dict)
            or set(retained) != {'run_id', 'source_commit', 'result', 'inventory'}
            or retained.get('run_id') != 45849459625
            or retained.get('source_commit') != 'b25ef5cac1e3932d7f6f87266815ff0ef2f641f8'):
        raise ValueError('Unexpected Kitty retained inspection')
    result_path = _bound_file(root, retained['result'])
    inventory_path = _bound_file(
        root, {name: retained['inventory'][name]
               for name in ('path', 'bytes', 'sha256')})
    result, inventory = _unique_json(result_path), _unique_json(inventory_path)
    expected_inventory = retained['inventory']
    if (result.get('passed') is not True or result.get('selected') is not False
            or result.get('security_qualified') is not False
            or result.get('os_qualified') is not False
            or result.get('source_commit') != retained['source_commit']
            or result.get('downloads') != assets
            or result.get('inputs_sha256') != selection['bundle_inputs']['sha256']
            or result.get('public_key_sha256') != pins['public_key']['sha256']
            or result.get('publisher') != pins['publisher_fingerprint']
            or result.get('signature_controls') != {
                'valid_bundle': True, 'missing_key_rejected': True,
                'altered_bundle_rejected': True}
            or result.get('members') != expected_inventory['members']
            or result.get('regular_bytes') != expected_inventory['regular_bytes']
            or result.get('inventory_sha256') != expected_inventory['sha256']
            or result.get('candidate_executed') is not False
            or result.get('archive_extracted') is not False
            or result.get('private_downloads_removed') is not True
            or len(inventory) != expected_inventory['members']
            or sum(row.get('bytes', 0) for row in inventory.values()) != expected_inventory['regular_bytes']):
        raise ValueError('Retained Kitty inspection no longer supports this selection')

    install = selection['installation']
    if (not isinstance(install, dict)
            or set(install) != {'prefix', 'isolated_roots', 'global_members', 'desktop_file',
                                'kitty_launcher', 'kitten_launcher', 'license'}
            or install.get('prefix') != '/usr/lib/symbi/kitty/0.51.0'
            or install.get('isolated_roots') != ['bin', 'lib']
            or install.get('global_members') != {
                'share/icons/hicolor/256x256/apps/kitty.png':
                    '/usr/share/icons/hicolor/256x256/apps/kitty.png',
                'share/terminfo/x/xterm-kitty': '/usr/share/terminfo/x/xterm-kitty'}):
        raise ValueError('Unexpected Kitty installation surface')
    for name in ('desktop_file', 'kitty_launcher', 'kitten_launcher', 'license'):
        _bound_file(root, install[name], 128 * 1024)

    package_lock = _unique_json(root/'image/desktop_packages/desktop-tools.lock.json')
    selected_nevras = {row.get('nevra') for row in package_lock.get('selected_packages', ())}
    excluded_nevras = {row.get('nevra') for row in package_lock.get('excluded_packages', ())}
    if EXPECTED_EXCLUDED_NEVRAS & selected_nevras or not EXPECTED_EXCLUDED_NEVRAS <= excluded_nevras:
        raise ValueError('Rejected Fedora Kitty packages entered the image selection')
    return selection, pins, inventory, key


def verify_publisher(archive, signature, key, fingerprint, home, runner=subprocess.run):
    home.mkdir(mode=0o700)
    command = ['/usr/bin/gpgv', '--homedir', str(home), '--status-fd=1',
               '--keyring', str(key), str(signature), str(archive)]
    result = runner(command, stdin=subprocess.DEVNULL, capture_output=True, text=True,
                    timeout=60, env={'PATH': '/usr/bin:/bin', 'LANG': 'C.UTF-8'})
    if (not isinstance(result.stdout, str) or not isinstance(result.stderr, str)
            or len(result.stdout.encode()) + len(result.stderr.encode()) > 65536):
        raise ValueError('Kitty signature verifier output exceeded its bound')
    require_signature(result.returncode, result.stdout, fingerprint)
    return {'command': command[:6] + ['<signature>', '<archive>'],
            'exit_code': result.returncode, 'publisher': fingerprint}


def _member_shape(item):
    row = {'mode': item.mode, 'uid': item.uid, 'gid': item.gid}
    if item.isfile():
        row.update(kind='regular', bytes=item.size)
    elif item.isdir():
        row.update(kind='directory')
    elif item.issym():
        row.update(kind='symlink', link=item.linkname)
    else:
        raise ValueError('Unexpected Kitty archive member kind')
    return row


def extract_reviewed_tree(archive_path, inventory, target, selected_names):
    """Manually reproduce a reviewed subset without invoking tar extraction."""
    selected_names = set(selected_names)
    if not selected_names or not selected_names <= set(inventory):
        raise ValueError('Kitty extraction selection differs from the retained inventory')
    target = Path(target)
    if os.path.lexists(target):
        raise ValueError('Kitty extraction target already exists')
    target.parent.mkdir(parents=True, exist_ok=True)
    if target.parent.is_symlink() or not target.parent.is_dir() or target.parent.resolve() != target.parent:
        raise ValueError('Kitty extraction parent is linked or unavailable')
    target.mkdir(mode=0o755)
    seen = set()
    try:
        for name in sorted(selected_names, key=lambda value: (value.count('/'), value)):
            if inventory[name]['kind'] == 'directory':
                path = target/name
                path.mkdir(mode=0o755)
        with tarfile.open(archive_path, 'r|*') as archive:
            for item in archive:
                name = item.name.removeprefix('./')
                if name in ('', '.') and item.isdir():
                    continue
                if name not in inventory or name in seen:
                    raise ValueError('Kitty archive member set changed during extraction')
                seen.add(name)
                expected = inventory[name]
                actual = _member_shape(item)
                if expected['kind'] == 'regular':
                    structural = {key: expected[key] for key in ('mode', 'uid', 'gid', 'kind', 'bytes')}
                elif expected['kind'] == 'symlink':
                    structural = {key: expected[key] for key in ('mode', 'uid', 'gid', 'kind', 'link')}
                else:
                    structural = {key: expected[key] for key in ('mode', 'uid', 'gid', 'kind')}
                if actual != structural:
                    raise ValueError('Kitty archive member metadata changed: '+name)
                if name not in selected_names or expected['kind'] != 'regular':
                    continue
                destination = target/name
                if os.path.lexists(destination):
                    raise ValueError('Kitty extraction path collision: '+name)
                source = archive.extractfile(item)
                if source is None:
                    raise ValueError('Kitty regular member has no bytes: '+name)
                size = 0
                checksum = hashlib.sha256()
                with source, destination.open('xb') as output:
                    while block := source.read(1024**2):
                        size += len(block)
                        if size > expected['bytes']:
                            raise ValueError('Kitty member exceeded retained length: '+name)
                        checksum.update(block)
                        output.write(block)
                    output.flush()
                    os.fsync(output.fileno())
                    os.posix_fadvise(output.fileno(), 0, 0, os.POSIX_FADV_DONTNEED)
                if size != expected['bytes'] or checksum.hexdigest() != expected['sha256']:
                    raise ValueError('Kitty extracted bytes changed: '+name)
                destination.chmod(expected['mode'])
        if seen != set(inventory):
            raise ValueError('Kitty archive member set changed during extraction')
        for name in sorted(selected_names):
            expected = inventory[name]
            if expected['kind'] != 'symlink':
                continue
            destination = target/name
            if os.path.lexists(destination):
                raise ValueError('Kitty extraction link collision: '+name)
            resolved = target/expected['target']
            if resolved.is_symlink() or not resolved.is_file() or resolved.resolve() != resolved:
                raise ValueError('Kitty reviewed link target is not a regular extracted file')
            destination.symlink_to(expected['link'])
        return {'members': len(selected_names),
                'regular_bytes': sum(inventory[name].get('bytes', 0) for name in selected_names),
                'links': sorted(name for name in selected_names
                                if inventory[name]['kind'] == 'symlink')}
    except Exception:
        shutil.rmtree(target, ignore_errors=True)
        raise


def prepare_kitty_payload(root, archive, signature, storage, payload):
    root, archive, signature = Path(root).resolve(), Path(archive), Path(signature)
    selection, pins, inventory, key = require_selection(root)
    asset_by_name = {row['name']: row for row in pins['assets']}
    for path, expected in ((archive, asset_by_name[ARCHIVE_NAME]),
                           (signature, asset_by_name[SIGNATURE_NAME])):
        if (path.is_symlink() or not path.is_file() or path.resolve() != path
                or path.stat().st_size != expected['bytes'] or _digest(path) != expected['sha256']):
            raise ValueError('Downloaded Kitty asset differs from its exact pin')
    verification = verify_publisher(archive, signature, key,
                                    pins['publisher_fingerprint'], storage/'kitty-gpg-home')
    observed = inspect_archive(archive)
    if observed != inventory:
        raise ValueError('Authenticated Kitty archive differs from the retained full inventory')
    install = selection['installation']
    selected_names = {name for name in inventory
                      if name in install['isolated_roots']
                      or any(name.startswith(root_name+'/') for root_name in install['isolated_roots'])}
    for name in install['global_members']:
        selected_names.add(name)
        parent = PurePosixPath(name).parent
        while parent.as_posix() != '.':
            if parent.as_posix() in inventory:
                selected_names.add(parent.as_posix())
            parent = parent.parent
    staging = storage/'kitty-tree'
    archive_before = (archive.stat().st_dev, archive.stat().st_ino, archive.stat().st_size,
                      archive.stat().st_mtime_ns, _digest(archive))
    extraction = extract_reviewed_tree(archive, inventory, staging, selected_names)
    archive_after = (archive.stat().st_dev, archive.stat().st_ino, archive.stat().st_size,
                     archive.stat().st_mtime_ns, _digest(archive))
    if archive_before != archive_after:
        shutil.rmtree(staging, ignore_errors=True)
        raise ValueError('Kitty archive changed while it was inspected and extracted')

    prefix = payload/install['prefix'].removeprefix('/')
    if os.path.lexists(prefix):
        shutil.rmtree(staging, ignore_errors=True)
        raise ValueError('Kitty versioned installation path overlaps the image payload')
    exposed = [payload/name.removeprefix('/') for name in install['global_members'].values()]
    exposed += [payload/'usr/share/applications/kitty.desktop', payload/'usr/bin/kitty',
                payload/'usr/bin/kitten', payload/'usr/share/licenses/kitty-0.51.0/LICENSE']
    if any(os.path.lexists(path) for path in exposed):
        shutil.rmtree(staging, ignore_errors=True)
        raise ValueError('Kitty global installation path overlaps the image payload')
    prefix.mkdir(parents=True)
    created = []
    try:
        for root_name in install['isolated_roots']:
            os.replace(staging/root_name, prefix/root_name)
        for source_name, destination_name in install['global_members'].items():
            destination = payload/destination_name.removeprefix('/')
            copy_regular(staging/source_name, destination); created.append(destination)
        for source_name, destination, executable in (
                (install['desktop_file']['path'], payload/'usr/share/applications/kitty.desktop', False),
                (install['kitty_launcher']['path'], payload/'usr/bin/kitty', True),
                (install['kitten_launcher']['path'], payload/'usr/bin/kitten', True),
                (install['license']['path'], payload/'usr/share/licenses/kitty-0.51.0/LICENSE', False)):
            copy_regular(root/source_name, destination, executable); created.append(destination)
    except Exception:
        for path in reversed(created):
            path.unlink(missing_ok=True)
        shutil.rmtree(prefix, ignore_errors=True)
        raise
    finally:
        shutil.rmtree(staging, ignore_errors=True)
    return {
        'selected': True,
        'development_image_included': True,
        'security_qualified': False,
        'os_qualified': False,
        'release_qualified': False,
        'version': selection['version'],
        'prefix': install['prefix'],
        'publisher_signature_verified': True,
        'publisher': pins['publisher_fingerprint'],
        'full_inventory_verified': True,
        'inventory_members': len(inventory),
        'inventory_regular_bytes': sum(row.get('bytes', 0) for row in inventory.values()),
        'extraction': extraction,
        'global_uri_handler_installed': False,
        'automatic_update_checks_disabled': True,
        'self_update_launcher_blocked': True,
        'fedora_kitty_nevras_excluded': sorted(EXPECTED_EXCLUDED_NEVRAS),
        'verification': verification,
        'scope': ('Publisher-authenticated experimental binary installation only; bundled '
                  'dependency, corresponding-source, graphical, OS and release acceptance remain open'),
    }
