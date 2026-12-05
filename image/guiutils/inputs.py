"""Validate the exact Hyprland dialog source and retained build parents."""
import hashlib
from pathlib import Path, PurePosixPath
import re

try:
    from image.toolchain.reuse import unique_json
except ModuleNotFoundError:  # Copied standalone into the offline compiler input mount.
    from reuse import unique_json


REUSED = {
    'image/portal/source-inputs.json',
    'image/portal/development-prefix.lock.json',
    'image/portal/build-rpms.lock.json',
    'image/hyprland/development-prefix.lock.json',
}
REVIEWED = {
    'VERSION', 'CMakeLists.txt', 'LICENSE',
    'utils/dialog/CMakeLists.txt', 'utils/dialog/src/main.cpp',
}


def regular_bytes(root, relative, limit=2 * 1024 * 1024):
    relative = PurePosixPath(relative)
    if (relative.is_absolute() or '..' in relative.parts or not relative.parts
            or relative.parts[:2] not in (('image', 'guiutils'), ('image', 'portal'),
                                           ('image', 'hyprland'))):
        raise ValueError('Unexpected Hyprland dialog input path')
    path = root / relative
    if (path.is_symlink() or not path.is_file() or path.resolve() != path
            or not 0 < path.stat().st_size <= limit):
        raise ValueError('Hyprland dialog input must be a bounded regular file')
    return path.read_bytes()


def git_blob(raw):
    return hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()


def require_source_selection(pins, flake):
    try:
        component = pins['component']
        locked = flake['nodes'][component['lock_node']]['locked']
        if (type(pins['schema']) is not int or pins['schema'] != 1
                or pins['qualified'] is not False
                or component['name'] != 'hyprland-guiutils'
                or component['repository'] != 'https://github.com/hyprwm/hyprland-guiutils.git'
                or component['version'] != '0.2.2' or component['license'] != 'BSD-3-Clause'
                or not re.fullmatch(r'[0-9a-f]{40}', component['revision'])
                or any(locked.get(name) != value for name, value in {
                    'type': 'github', 'owner': 'hyprwm', 'repo': 'hyprland-guiutils',
                    'rev': component['revision'],
                }.items())
                or set(component['reviewed_files']) != REVIEWED
                or set(pins['reused_input_bindings']) != REUSED):
            raise ValueError('Hyprland dialog source selection changed')
    except (KeyError, TypeError, AttributeError) as error:
        raise ValueError('Incomplete Hyprland dialog source selection') from error
    return component


def require_source_tree(root, component, revision):
    if (root.is_symlink() or not root.is_dir() or root.resolve() != root
            or revision != component['revision']):
        raise ValueError('Hyprland dialog checkout differs from selected revision')
    for name, descriptor in component['reviewed_files'].items():
        relative = PurePosixPath(name)
        path = root / relative
        if (relative.is_absolute() or '..' in relative.parts or relative.as_posix() != name
                or path.is_symlink() or not path.is_file() or path.resolve() != path
                or path.stat().st_size != descriptor['bytes']):
            raise ValueError('Hyprland dialog checkout review input changed')
        if hashlib.sha256(path.read_bytes()).hexdigest() != descriptor['sha256']:
            raise ValueError('Hyprland dialog checkout bytes changed')


def load_inputs(root):
    root = Path(root).resolve()
    pins_raw = regular_bytes(root, 'image/guiutils/source-inputs.json')
    pins = unique_json(pins_raw)
    flake = pins['hyprland_flake_lock']
    if flake['path'] != 'image/portal/reviewed/Hyprland-flake.lock':
        raise ValueError('Unexpected compositor source lock path')
    flake_raw = regular_bytes(root, flake['path'])
    if (hashlib.sha256(flake_raw).hexdigest() != flake['sha256']
            or git_blob(flake_raw) != flake['git_blob']):
        raise ValueError('Reviewed compositor source lock changed')
    component = require_source_selection(pins, unique_json(flake_raw))
    bindings = {'image/guiutils/source-inputs.json': hashlib.sha256(pins_raw).hexdigest(),
                flake['path']: flake['sha256']}
    for name, descriptor in component['reviewed_files'].items():
        if descriptor['path'] != 'image/guiutils/reviewed/hyprland-guiutils/' + name:
            raise ValueError('Unexpected reviewed Hyprland dialog path')
        raw = regular_bytes(root, descriptor['path'], 128 * 1024)
        if (len(raw) != descriptor['bytes']
                or hashlib.sha256(raw).hexdigest() != descriptor['sha256']
                or git_blob(raw) != descriptor['git_blob']):
            raise ValueError('Reviewed Hyprland dialog source blob changed')
        bindings[descriptor['path']] = descriptor['sha256']
    for relative, expected in pins['reused_input_bindings'].items():
        raw = regular_bytes(root, relative)
        if hashlib.sha256(raw).hexdigest() != expected:
            raise ValueError('Retained Hyprland dialog parent changed: ' + relative)
        bindings[relative] = expected
    return pins, component, bindings
