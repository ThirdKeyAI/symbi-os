"""Copy bounded public evidence without trusting producer-created paths.

The caller must select the public source path, an absent destination beneath a
trusted parent, explicit byte/count/depth ceilings, and the retained modes.  The
producer tree may be hostile: every component is opened relative to a held
directory with ``O_NOFOLLOW``; links, special files, hard-linked files,
cross-filesystem entries, identity changes, and limit overruns are rejected.
Only bytes read from held regular-file descriptors are written.  A failed copy,
including a late parent-path recheck or durability failure, removes the exact
destination inode created by this call and never follows a replacement.

``missing_ok`` is for failure evidence whose producer may not have reached the
selected stage.  Callers must leave it false for evidence required by a passed
stage.  Destination parents are trusted, root-owned locations; callers must not
place retained output in a producer-writable directory.
"""
import hashlib
import os
from pathlib import Path, PurePosixPath
import re
import stat


_DIRECTORY_FLAGS = (
    os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW
)
_READ_FLAGS = os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC | os.O_NOFOLLOW
_WRITE_FLAGS = (
    os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | os.O_NOFOLLOW
)
_CHUNK_BYTES = 1024 * 1024


def _identity(info):
    return (
        info.st_dev,
        info.st_ino,
        info.st_mode,
        info.st_uid,
        info.st_gid,
        info.st_nlink,
        info.st_size,
        info.st_mtime_ns,
        info.st_ctime_ns,
    )


def _path_identity(info):
    """Identity fields that cannot change from ordinary child creation."""
    return (
        info.st_dev,
        info.st_ino,
        info.st_mode,
        info.st_uid,
        info.st_gid,
    )


def _safe_absolute(path, label):
    path = Path(path)
    if (not path.is_absolute() or path == Path(path.anchor)
            or any(part in ("", ".", "..") for part in path.parts[1:])):
        raise ValueError(label + " path is malformed")
    return path


def _open_directory(path):
    """Open every component relative to a held parent, never through a link."""
    path = Path(path)
    if not path.is_absolute() or any(
            part in ("", ".", "..") for part in path.parts[1:]):
        raise ValueError("Evidence directory path is malformed")
    descriptor = os.open(path.anchor, _DIRECTORY_FLAGS)
    try:
        for component in path.parts[1:]:
            child = os.open(
                component, _DIRECTORY_FLAGS, dir_fd=descriptor)
            opened = os.fstat(child)
            if not stat.S_ISDIR(opened.st_mode):
                os.close(child)
                raise ValueError("Evidence path contains a nondirectory")
            os.close(descriptor)
            descriptor = child
        return descriptor
    except BaseException:
        os.close(descriptor)
        raise


def _recheck_directory_path(path, expected):
    descriptor = _open_directory(path)
    try:
        if _path_identity(os.fstat(descriptor)) != expected:
            raise ValueError("Evidence directory path changed while retaining")
    finally:
        os.close(descriptor)


def _named_stat(directory, name):
    return os.stat(name, dir_fd=directory, follow_symlinks=False)


def _names(directory, ceiling):
    names = []
    with os.scandir(directory) as entries:
        for entry in entries:
            if (entry.name in ("", ".", "..") or "/" in entry.name
                    or "\x00" in entry.name):
                raise ValueError("Evidence contains an unsafe name")
            names.append(entry.name)
            if len(names) > ceiling:
                raise ValueError("Evidence directory exceeds its entry ceiling")
    if len(set(names)) != len(names):
        raise ValueError("Evidence contains duplicate names")
    return sorted(names)


def _write_all(descriptor, content):
    view = memoryview(content)
    while view:
        written = os.write(descriptor, view)
        if written <= 0:
            raise OSError("Evidence retention write made no progress")
        view = view[written:]


def _hash_open_file(descriptor, maximum):
    os.lseek(descriptor, 0, os.SEEK_SET)
    digest = hashlib.sha256()
    total = 0
    while True:
        chunk = os.read(descriptor, min(_CHUNK_BYTES, maximum + 1 - total))
        if not chunk:
            break
        digest.update(chunk)
        total += len(chunk)
        if total > maximum:
            raise ValueError("Retained evidence exceeds its byte ceiling")
    return digest.hexdigest(), total


def _remove_tree(directory, ceiling):
    for name in _names(directory, ceiling):
        observed = _named_stat(directory, name)
        if stat.S_ISDIR(observed.st_mode):
            child = os.open(name, _DIRECTORY_FLAGS, dir_fd=directory)
            try:
                _remove_tree(child, ceiling)
            finally:
                os.close(child)
            os.rmdir(name, dir_fd=directory)
        else:
            os.unlink(name, dir_fd=directory)


def _cleanup_created_destination(
        parent, name, expected, ceiling):
    """Remove only the exact top-level destination created by this call."""
    if expected is None:
        raise ValueError("Retained evidence destination identity is missing")
    try:
        observed = _named_stat(parent, name)
    except FileNotFoundError:
        return
    if _path_identity(observed) != expected:
        raise ValueError(
            "Retained evidence destination changed before failure cleanup")
    if stat.S_ISDIR(observed.st_mode):
        directory = os.open(name, _DIRECTORY_FLAGS, dir_fd=parent)
        try:
            if _path_identity(os.fstat(directory)) != expected:
                raise ValueError(
                    "Retained evidence destination changed before failure cleanup")
            _remove_tree(directory, ceiling)
            if _path_identity(_named_stat(parent, name)) != expected:
                raise ValueError(
                    "Retained evidence destination changed before failure cleanup")
        finally:
            os.close(directory)
        os.rmdir(name, dir_fd=parent)
    elif stat.S_ISREG(observed.st_mode):
        os.unlink(name, dir_fd=parent)
    else:
        raise ValueError(
            "Retained evidence destination changed before failure cleanup")
    os.fsync(parent)


def _validate_limits(limits):
    for name in (
            "max_files", "max_directories", "max_depth", "max_file_bytes",
            "max_total_bytes"):
        value = limits[name]
        if type(value) is not int or value <= 0:
            raise ValueError("Evidence retention limits are invalid")
    for name in ("file_mode", "directory_mode"):
        value = limits[name]
        if (type(value) is not int or value <= 0 or value > 0o777
                or value & 0o022):
            raise ValueError("Evidence retention mode is unsafe")
    if limits["max_file_bytes"] > limits["max_total_bytes"]:
        raise ValueError("Per-file evidence ceiling exceeds total ceiling")


def _validate_selection(excluded, allowed, expected, limits):
    if (not isinstance(excluded, (tuple, list, set, frozenset))
            or any(not isinstance(name, str)
                   or re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", name) is None
                   for name in excluded)
            or len(set(excluded)) != len(excluded)):
        raise ValueError("Evidence exclusion policy is invalid")
    excluded = frozenset(excluded)
    if allowed is None:
        validated_allowed = None
    else:
        if not isinstance(allowed, (tuple, list, set, frozenset)):
            raise ValueError("Evidence public-path policy is invalid")
        validated_allowed = frozenset(allowed)
        for relative in validated_allowed:
            path = PurePosixPath(relative) if isinstance(relative, str) else None
            if (path is None or path.is_absolute() or not path.parts
                    or any(part in ("", ".", "..") for part in path.parts)
                    or path.parts[0] in excluded):
                raise ValueError("Evidence public-path policy is invalid")
    if expected is None:
        return excluded, validated_allowed, None
    if not isinstance(expected, dict):
        raise ValueError("Evidence retained-byte bindings are invalid")
    validated = {}
    total = 0
    for relative, binding in expected.items():
        path = PurePosixPath(relative) if isinstance(relative, str) else None
        if (path is None or path.is_absolute()
                or not path.parts
                or any(part in ("", ".", "..") for part in path.parts)
                or path.parts[0] in excluded
                or (validated_allowed is not None
                    and relative not in validated_allowed)
                or not isinstance(binding, dict)
                or set(binding) != {"bytes", "sha256"}
                or type(binding["bytes"]) is not int
                or not 0 <= binding["bytes"] <= limits["max_file_bytes"]
                or not isinstance(binding["sha256"], str)
                or re.fullmatch(r"[a-f0-9]{64}", binding["sha256"]) is None):
            raise ValueError("Evidence retained-byte bindings are invalid")
        total += binding["bytes"]
        validated[relative] = dict(binding)
    if total > limits["max_total_bytes"]:
        raise ValueError("Evidence retained-byte bindings exceed their bound")
    return excluded, validated_allowed, validated


def _residue(info):
    kind = ("regular" if stat.S_ISREG(info.st_mode) else
            "socket" if stat.S_ISSOCK(info.st_mode) else
            "directory" if stat.S_ISDIR(info.st_mode) else "unexpected")
    return {
        "type": kind,
        "device": info.st_dev,
        "inode": info.st_ino,
        "mode": stat.S_IMODE(info.st_mode),
        "uid": info.st_uid,
        "gid": info.st_gid,
        "links": info.st_nlink,
        "bytes": info.st_size,
    }


def retain_bounded_path(
        source, destination, *, max_files, max_directories, max_depth,
        max_file_bytes, max_total_bytes, file_mode=0o600,
        directory_mode=0o700, missing_ok=False, exclude_top_level=(),
        allowed_files=None, expected_files=None):
    """Copy one file or tree through held no-follow descriptors.

    The source may be producer controlled, but the destination parent must be
    trusted and absent at entry. Producer modes are never inherited. The caller
    supplies exact public modes and ceilings. ``missing_ok`` is appropriate
    only before the caller's producing stage has passed. A directory caller may
    provide fixed top-level exclusions, an allowed public-file set, and exact
    byte/hash bindings. Excluded inode metadata is rechecked and returned; any
    path outside an allowlist or any binding difference fails before commit.
    """
    source = _safe_absolute(source, "Evidence source")
    destination = _safe_absolute(destination, "Evidence destination")
    if source == destination:
        raise ValueError("Evidence source and destination alias")
    limits = {
        "max_files": max_files,
        "max_directories": max_directories,
        "max_depth": max_depth,
        "max_file_bytes": max_file_bytes,
        "max_total_bytes": max_total_bytes,
        "file_mode": file_mode,
        "directory_mode": directory_mode,
    }
    _validate_limits(limits)
    excluded, allowed, expected = _validate_selection(
        exclude_top_level, allowed_files, expected_files, limits)
    if type(missing_ok) is not bool:
        raise ValueError("Evidence missing-file policy is invalid")

    source_parent = _open_directory(source.parent)
    destination_parent = None
    try:
        source_parent_identity = _path_identity(os.fstat(source_parent))
        try:
            source_observed = _named_stat(source_parent, source.name)
        except FileNotFoundError:
            if missing_ok:
                return None
            raise
        if stat.S_ISDIR(source_observed.st_mode):
            if destination.is_relative_to(source):
                raise ValueError("Evidence destination is inside its source")
        elif not stat.S_ISREG(source_observed.st_mode):
            raise ValueError("Evidence source is a link or special file")

        destination_parent = _open_directory(destination.parent)
        destination_parent_identity = _path_identity(
            os.fstat(destination_parent))
        try:
            _named_stat(destination_parent, destination.name)
        except FileNotFoundError:
            pass
        else:
            raise ValueError("Evidence destination must start absent")

        counts = {"directories": 0, "files": 0, "bytes": 0}
        copied_files = {}
        excluded_entries = {}
        source_device = source_observed.st_dev

        def copy_file(source_directory, source_name, observed,
                      target_directory, target_name, relative):
            if (not stat.S_ISREG(observed.st_mode) or observed.st_nlink != 1
                    or observed.st_dev != source_device):
                raise ValueError("Evidence contains a link or special file")
            if observed.st_size > limits["max_file_bytes"]:
                raise ValueError("Evidence file exceeds its byte ceiling")
            if counts["files"] + 1 > limits["max_files"]:
                raise ValueError("Evidence exceeds its file-count ceiling")
            if counts["bytes"] + observed.st_size > limits["max_total_bytes"]:
                raise ValueError("Evidence exceeds its total-byte ceiling")
            source_file = os.open(
                source_name, _READ_FLAGS, dir_fd=source_directory)
            target_file = None
            target_created = False
            try:
                before = os.fstat(source_file)
                if (_identity(before) != _identity(observed)
                        or not stat.S_ISREG(before.st_mode)
                        or before.st_nlink != 1):
                    raise ValueError("Evidence file changed while opening")
                target_file = os.open(
                    target_name, _WRITE_FLAGS, limits["file_mode"],
                    dir_fd=target_directory)
                target_created = True
                os.fchmod(target_file, limits["file_mode"])
                source_digest = hashlib.sha256()
                copied = 0
                while True:
                    remaining = before.st_size - copied
                    chunk = os.read(
                        source_file, min(_CHUNK_BYTES, remaining + 1))
                    if not chunk:
                        break
                    copied += len(chunk)
                    if (copied > before.st_size
                            or copied > limits["max_file_bytes"]
                            or counts["bytes"] + copied
                            > limits["max_total_bytes"]):
                        raise ValueError("Evidence file grew while copying")
                    source_digest.update(chunk)
                    _write_all(target_file, chunk)
                after = os.fstat(source_file)
                named_after = _named_stat(source_directory, source_name)
                if (copied != before.st_size
                        or _identity(after) != _identity(before)
                        or _identity(named_after) != _identity(before)):
                    raise ValueError("Evidence file changed while copying")
                os.fsync(target_file)
                target_info = os.fstat(target_file)
                target_named = _named_stat(target_directory, target_name)
                retained_digest, retained_bytes = _hash_open_file(
                    target_file, limits["max_file_bytes"])
                if (not stat.S_ISREG(target_info.st_mode)
                        or target_info.st_nlink != 1
                        or stat.S_IMODE(target_info.st_mode)
                        != limits["file_mode"]
                        or target_info.st_size != copied
                        or _identity(target_named) != _identity(target_info)
                        or retained_bytes != copied
                        or retained_digest != source_digest.hexdigest()):
                    raise ValueError("Retained evidence bytes or mode changed")
                counts["files"] += 1
                counts["bytes"] += copied
                copied_files[relative] = {
                    "bytes": copied,
                    "sha256": retained_digest,
                }
                return _path_identity(target_info)
            except BaseException:
                if target_file is not None:
                    os.close(target_file)
                    target_file = None
                if target_created:
                    os.unlink(target_name, dir_fd=target_directory)
                raise
            finally:
                if target_file is not None:
                    os.close(target_file)
                os.close(source_file)

        def copy_directory(source_directory, source_parent_directory,
                           source_name, observed, target_directory,
                           target_parent_directory, target_name, depth,
                           prefix):
            if depth > limits["max_depth"]:
                raise ValueError("Evidence exceeds its depth ceiling")
            opened = os.fstat(source_directory)
            if (_identity(opened) != _identity(observed)
                    or not stat.S_ISDIR(opened.st_mode)
                    or opened.st_dev != source_device):
                raise ValueError("Evidence directory changed while opening")
            entries = _names(
                source_directory,
                limits["max_files"] + limits["max_directories"],
            )
            retained_names = []
            for name in entries:
                child_observed = _named_stat(source_directory, name)
                relative = name if not prefix else prefix + "/" + name
                if depth == 1 and name in excluded:
                    excluded_entries[name] = {
                        "identity": _identity(child_observed),
                        "metadata": _residue(child_observed),
                    }
                    continue
                if allowed is not None:
                    if stat.S_ISDIR(child_observed.st_mode):
                        prefix_value = relative + "/"
                        if not any(item.startswith(prefix_value)
                                   for item in allowed):
                            raise ValueError(
                                "Evidence contains an unexpected directory")
                    elif relative not in allowed:
                        raise ValueError(
                            "Evidence contains an unexpected public file")
                if child_observed.st_dev != source_device:
                    raise ValueError("Evidence crosses its source filesystem")
                if stat.S_ISDIR(child_observed.st_mode):
                    if counts["directories"] + 1 > limits["max_directories"]:
                        raise ValueError(
                            "Evidence exceeds its directory-count ceiling")
                    source_child = os.open(
                        name, _DIRECTORY_FLAGS, dir_fd=source_directory)
                    target_child = None
                    target_created = False
                    try:
                        if (_identity(os.fstat(source_child)) !=
                                _identity(child_observed)):
                            raise ValueError(
                                "Evidence directory changed while opening")
                        os.mkdir(
                            name, mode=limits["directory_mode"],
                            dir_fd=target_directory)
                        target_created = True
                        target_child = os.open(
                            name, _DIRECTORY_FLAGS, dir_fd=target_directory)
                        os.fchmod(target_child, limits["directory_mode"])
                        target_opened = os.fstat(target_child)
                        if (not stat.S_ISDIR(target_opened.st_mode)
                                or stat.S_IMODE(target_opened.st_mode)
                                != limits["directory_mode"]
                                or _identity(_named_stat(
                                    target_directory, name))
                                != _identity(target_opened)):
                            raise ValueError(
                                "Retained evidence directory changed")
                        counts["directories"] += 1
                        copy_directory(
                            source_child, source_directory, name,
                            child_observed, target_child, target_directory,
                            name, depth + 1, relative)
                        os.fsync(target_child)
                    except BaseException:
                        if target_child is not None:
                            _remove_tree(
                                target_child,
                                limits["max_files"]
                                + limits["max_directories"],
                            )
                            os.close(target_child)
                            target_child = None
                        if target_created:
                            os.rmdir(name, dir_fd=target_directory)
                        raise
                    finally:
                        if target_child is not None:
                            os.close(target_child)
                        os.close(source_child)
                    retained_names.append(name)
                elif stat.S_ISREG(child_observed.st_mode):
                    copy_file(
                        source_directory, name, child_observed,
                        target_directory, name, relative)
                    retained_names.append(name)
                else:
                    raise ValueError("Evidence contains a link or special file")
            if (_identity(os.fstat(source_directory)) != _identity(opened)
                    or _identity(_named_stat(
                        source_parent_directory, source_name))
                    != _identity(opened)
                    or _names(
                        source_directory,
                        limits["max_files"] + limits["max_directories"],
                    ) != entries):
                raise ValueError("Evidence directory changed while copying")
            if depth == 1:
                for name, retained in excluded_entries.items():
                    if (_identity(_named_stat(source_directory, name))
                            != retained["identity"]):
                        raise ValueError(
                            "Excluded evidence changed while retaining")
            target_info = os.fstat(target_directory)
            if (not stat.S_ISDIR(target_info.st_mode)
                    or stat.S_IMODE(target_info.st_mode)
                    != limits["directory_mode"]
                    or _identity(_named_stat(
                        target_parent_directory, target_name))
                    != _identity(target_info)
                    or _names(
                        target_directory,
                        limits["max_files"] + limits["max_directories"],
                    ) != retained_names):
                raise ValueError("Retained evidence directory changed")
            return _path_identity(target_info)

        destination_identity = None
        if stat.S_ISREG(source_observed.st_mode):
            if excluded or allowed is not None or expected is not None:
                raise ValueError(
                    "Evidence selection requires a directory source")
            destination_identity = copy_file(
                source_parent, source.name, source_observed,
                destination_parent, destination.name, source.name)
        else:
            if source_observed.st_dev != source_device:
                raise ValueError("Evidence source device changed")
            source_directory = os.open(
                source.name, _DIRECTORY_FLAGS, dir_fd=source_parent)
            target_directory = None
            target_created = False
            try:
                if (_identity(os.fstat(source_directory)) !=
                        _identity(source_observed)):
                    raise ValueError("Evidence source changed while opening")
                os.mkdir(
                    destination.name, mode=limits["directory_mode"],
                    dir_fd=destination_parent)
                target_created = True
                target_directory = os.open(
                    destination.name, _DIRECTORY_FLAGS,
                    dir_fd=destination_parent)
                os.fchmod(target_directory, limits["directory_mode"])
                target_opened = os.fstat(target_directory)
                if (not stat.S_ISDIR(target_opened.st_mode)
                        or stat.S_IMODE(target_opened.st_mode)
                        != limits["directory_mode"]
                        or _identity(_named_stat(
                            destination_parent, destination.name))
                        != _identity(target_opened)):
                    raise ValueError("Retained evidence directory changed")
                counts["directories"] = 1
                destination_identity = copy_directory(
                    source_directory, source_parent, source.name,
                    source_observed, target_directory, destination_parent,
                    destination.name, 1, "")
                if expected is not None and copied_files != expected:
                    raise ValueError(
                        "Retained evidence differs from validated bytes")
                os.fsync(target_directory)
            except BaseException:
                if target_directory is not None:
                    _remove_tree(
                        target_directory,
                        limits["max_files"] + limits["max_directories"],
                    )
                    os.close(target_directory)
                    target_directory = None
                if target_created:
                    os.rmdir(destination.name, dir_fd=destination_parent)
                raise
            finally:
                if target_directory is not None:
                    os.close(target_directory)
                os.close(source_directory)

        try:
            _recheck_directory_path(source.parent, source_parent_identity)
            _recheck_directory_path(
                destination.parent, destination_parent_identity)
            os.fsync(destination_parent)
        except BaseException as error:
            try:
                _cleanup_created_destination(
                    destination_parent, destination.name,
                    destination_identity,
                    limits["max_files"] + limits["max_directories"],
                )
            except BaseException as cleanup_error:
                error.add_note(
                    "Exact retained destination cleanup also failed: "
                    + type(cleanup_error).__name__ + ": "
                    + str(cleanup_error))
            raise
        if excluded:
            counts["excluded"] = {
                name: value["metadata"]
                for name, value in excluded_entries.items()
            }
            counts["retained_files"] = copied_files
        return counts
    finally:
        if destination_parent is not None:
            os.close(destination_parent)
        os.close(source_parent)
