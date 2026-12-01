"""Consume selected RPMs and produce bounded offline SELinux build candidates.

The selected package ZIP is authenticated before any member is read.  Build
passes remain candidates until a separately reviewed output lock selects a
retained hosted observation.
"""
import argparse
import copy
import ctypes
import errno
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import secrets
import selectors
import shlex
import shutil
import signal
import stat
import subprocess
import time
import zipfile

from image.atomic.selinux import artifact
from image.atomic.selinux import install as selinux_install
from image.atomic.selinux.policy import validate_sesearch_evidence
from image.headless import selinux_package_inputs as package_inputs


PRODUCER_RESULT_PATH = "evidence/result.json"
EXECUTION_CONTRACT_PATH = Path(
    "image/headless/selinux-artifact-build.json")
EXECUTION_PROFILE = "headless-selinux-artifact-execution"
BUILD_PROFILE = "headless-selinux-offline-build-candidate"
BUILDER_RECEIPT_PROFILE = "headless-selinux-builder-receipt"
PASS_RECEIPT_PROFILE = "headless-selinux-pass-host-receipt"
BUILD_SCOPE = (
    "Two independent offline build observations with exact payload and expanded "
    "policy comparison; no selected output, image, OS or release qualification"
)
DISCOVERY_BUILD_SCOPE = (
    "Dormant offline SELinux build contract awaiting fresh signed RPM "
    "discovery and separate review; no build dispatch, selected output, image, "
    "OS or release qualification")
MAX_RESULT_BYTES = 1024 * 1024
MAX_ARCHIVE_BYTES = 2 * 1024**3
MAX_COMMAND_BYTES = 64 * 1024
MAX_HOST_OUTPUT_BYTES = 4 * 1024**2
MAX_HOST_EXECUTABLE_BYTES = 128 * 1024**2
MAX_PRIVATE_STORAGE_BYTES = 8 * 1024**3
MIN_PRIVATE_STORAGE_BYTES = 4 * 1024**3
HOST_TOTAL_TIMEOUT = 1800
HOST_CLEANUP_RESERVE = 360
COPY_BYTES = 1024 * 1024
HEX64 = re.compile(r"[a-f0-9]{64}")
PASS_NAMES = ("pass-a", "pass-b")
HOST_COMMAND_FAILURE_STAGES = frozenset({
    "engine-identity", "image-inventory", "base-inspect",
    "builder-exists", "builder-build", "builder-inspect",
    "pass-create", "pass-inspect", "pass-start", "pass-remove",
    "restore-container", "restore-image",
})
HOST_COMMAND_FAILURE_CODES = frozenset({
    "nonzero-exit", "timeout", "stdout-limit", "stderr-limit",
    "process-group-survived",
})
HOST_BUILDER_FAILURE_SUBSTAGES = frozenset({
    "engine", "copy", "rpm-signature", "rpm-install", "finalize",
    "unclassified",
})
_RENAME_NOREPLACE = 1
BUILDER_REPOSITORY = "localhost/symbi-os/headless-selinux-builder"
SEMANTIC_TOOL_PATHS = {
    "chmod": "/usr/bin/chmod",
    "cp": "/usr/bin/cp",
    "install": "/usr/bin/install",
    "python3": "/usr/bin/python3",
    "rpm": "/usr/bin/rpm",
    "semodule": "/usr/sbin/semodule",
    "sesearch": "/usr/bin/sesearch",
}
SEMANTIC_BOUNDARY = {
    "sources": [
        {"path": "/etc/selinux", "target": "etc/selinux"},
        {"path": "/var/lib/selinux", "target": "var/lib/selinux"},
    ],
    "private_root": ".expanded-policy",
    "store_path": ".expanded-policy/var/lib/selinux",
    "module_priority": "400",
    "policy_glob": "etc/selinux/targeted/policy/policy.*",
    "max_directories": 512,
    "max_files": 4096,
    "max_bytes": 256 * 1024**2,
}
FINAL_IMAGE_REQUIRED_EXECUTABLES = (
    "/usr/bin/bootc",
    "/usr/bin/dnf5",
    "/usr/bin/python3",
    "/usr/bin/rpm",
    "/usr/sbin/sshd",
    "/usr/bin/ssh-keygen",
    "/usr/sbin/semodule",
    "/usr/bin/sesearch",
    "/usr/sbin/matchpathcon",
)
FINAL_IMAGE_REMOVE_TOOL = "/usr/bin/dnf5"
FINAL_IMAGE_RPM_QUERY = (
    "/usr/bin/rpm", "-qa", "--qf", "%{NAME}\\t%{NEVRA}\\n",
)
FINAL_IMAGE_RPM_TOOL = "/usr/bin/rpm"
FINAL_IMAGE_RUNTIME_PROBES = (
    ("/usr/bin/bootc", "--version"),
    ("/usr/bin/dnf5", "--version"),
    ("/usr/bin/python3", "-I", "-S", "-c",
     "import sys; print(sys.implementation.name)"),
    ("/usr/bin/rpm", "--version"),
    ("/usr/sbin/sshd", "-V"),
)
FINAL_IMAGE_EMPTY_REPOS = "/run/symbi-empty-repos"
RPM_PACKAGE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9+_.~-]{0,255}")


def _require(condition, message):
    if not condition:
        raise ValueError(message)


class HostCommandFailure(RuntimeError):
    """Carry one redacted, strictly validated host-command failure record."""

    def __init__(self, record):
        super().__init__("offline host command failed")
        self.record = validate_host_command_failure(record)


def _identity(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid,
            info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _identity_record(info):
    return {
        "device": info.st_dev,
        "inode": info.st_ino,
        "mode": info.st_mode,
        "uid": info.st_uid,
        "gid": info.st_gid,
        "links": info.st_nlink,
        "bytes": info.st_size,
        "mtime_ns": info.st_mtime_ns,
        "ctime_ns": info.st_ctime_ns,
    }


def _absolute(path):
    path = Path(path)
    _require(path.is_absolute(), "SELinux artifact path must be absolute")
    return path


def _open_directory(path):
    """Open every component without following links and return the held fd."""
    path = _absolute(path)
    descriptor = os.open(
        "/", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW)
    try:
        for component in path.parts[1:]:
            _require(component not in ("", ".", "..") and "/" not in component,
                     "SELinux artifact path component is unsafe")
            child = os.open(
                component,
                os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW,
                dir_fd=descriptor)
            observed = os.stat(
                component, dir_fd=descriptor, follow_symlinks=False)
            opened = os.fstat(child)
            if (not stat.S_ISDIR(opened.st_mode)
                    or _identity(opened) != _identity(observed)):
                os.close(child)
                raise ValueError("SELinux artifact directory changed while opening")
            os.close(descriptor)
            descriptor = child
        return descriptor
    except Exception:
        os.close(descriptor)
        raise


def _open_regular(path, maximum):
    path = _absolute(path)
    parent = _open_directory(path.parent)
    try:
        observed = os.stat(path.name, dir_fd=parent, follow_symlinks=False)
        descriptor = os.open(
            path.name,
            os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC | os.O_NOFOLLOW,
            dir_fd=parent)
        opened = os.fstat(descriptor)
        if (_identity(opened) != _identity(observed)
                or not stat.S_ISREG(opened.st_mode) or opened.st_nlink != 1
                or not 0 < opened.st_size <= maximum):
            os.close(descriptor)
            raise ValueError("SELinux artifact input is not one bounded regular file")
        return descriptor, opened
    finally:
        os.close(parent)


def _hash_descriptor(descriptor, maximum):
    before = os.fstat(descriptor)
    _require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
             and 0 < before.st_size <= maximum,
             "SELinux artifact descriptor is not a bounded regular file")
    digest = hashlib.sha256()
    count = 0
    os.lseek(descriptor, 0, os.SEEK_SET)
    while True:
        chunk = os.read(descriptor, min(COPY_BYTES, maximum + 1 - count))
        if not chunk:
            break
        count += len(chunk)
        _require(count <= maximum and count <= before.st_size,
                 "SELinux artifact input grew while hashing")
        digest.update(chunk)
    after = os.fstat(descriptor)
    _require(count == before.st_size and _identity(after) == _identity(before),
             "SELinux artifact input changed while hashing")
    return digest.hexdigest(), count, before


def hash_direct_file(path, maximum=MAX_ARCHIVE_BYTES):
    descriptor, _ = _open_regular(path, maximum)
    try:
        return _hash_descriptor(descriptor, maximum)[0]
    finally:
        os.close(descriptor)


def _runtime_executable_identity(path):
    """Bind one executable path entry and its bounded regular-file target."""
    path = _absolute(path)
    descriptor = None
    try:
        direct = path.lstat()
        _require(stat.S_ISREG(direct.st_mode) or stat.S_ISLNK(direct.st_mode),
                 "required runtime executable is not a file or symlink")
        resolved = path.resolve(strict=True)
        executable_root = path.parent.parent.resolve(strict=True)
        _require(resolved.is_relative_to(executable_root),
                 "required runtime executable escaped its executable root")
        target = resolved.lstat()
        _require(stat.S_ISREG(target.st_mode) and target.st_nlink >= 1
                 and 0 < target.st_size <= MAX_HOST_EXECUTABLE_BYTES
                 and target.st_mode & 0o111,
                 "required runtime executable target is not bounded and executable")
        descriptor = os.open(
            resolved, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC
            | os.O_NOFOLLOW)
        opened = os.fstat(descriptor)
        _require(_identity(opened) == _identity(target),
                 "required runtime executable changed while opening")
        digest = hashlib.sha256()
        count = 0
        while True:
            chunk = os.read(
                descriptor,
                min(COPY_BYTES, MAX_HOST_EXECUTABLE_BYTES + 1 - count))
            if not chunk:
                break
            count += len(chunk)
            _require(count <= MAX_HOST_EXECUTABLE_BYTES
                     and count <= opened.st_size,
                     "required runtime executable grew while hashing")
            digest.update(chunk)
        _require(count == opened.st_size
                 and _identity(os.fstat(descriptor)) == _identity(opened)
                 and _identity(path.lstat()) == _identity(direct)
                 and path.resolve(strict=True) == resolved
                 and _identity(resolved.lstat()) == _identity(target),
                 "required runtime executable changed while hashing")
        return {
            "path": str(path),
            "direct": _identity_record(direct),
            "resolved": str(resolved),
            "target": _identity_record(opened),
            "sha256": digest.hexdigest(),
        }
    except (OSError, RuntimeError) as error:
        raise ValueError(
            "required runtime executable could not be inspected") from error
    finally:
        if descriptor is not None:
            os.close(descriptor)


def _runtime_executable_identities(paths=None):
    if paths is None:
        paths = FINAL_IMAGE_REQUIRED_EXECUTABLES
    _require(isinstance(paths, tuple) and paths
             and len(paths) == len(set(paths)),
             "required runtime executable set is invalid")
    return [_runtime_executable_identity(path) for path in paths]


def _hash_tree_file(path, expected_bytes):
    """Hash a direct tree member, including an allowed empty regular file."""
    path = _absolute(path)
    parent = _open_directory(path.parent)
    descriptor = None
    try:
        observed = os.stat(path.name, dir_fd=parent, follow_symlinks=False)
        descriptor = os.open(
            path.name, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC
            | os.O_NOFOLLOW, dir_fd=parent)
        opened = os.fstat(descriptor)
        _require(_identity(opened) == _identity(observed)
                 and stat.S_ISREG(opened.st_mode) and opened.st_nlink == 1
                 and opened.st_size == expected_bytes,
                 "expanded-policy source file changed while opening")
        with os.fdopen(os.dup(descriptor), "rb") as stream:
            value = hashlib.file_digest(stream, "sha256").hexdigest()
        _require(_identity(os.fstat(descriptor)) == _identity(opened),
                 "expanded-policy source file changed while hashing")
        return value
    finally:
        if descriptor is not None:
            os.close(descriptor)
        os.close(parent)


def validate_selected_artifact_metadata(metadata, lock):
    """Bind GitHub artifact availability to the reviewed producer and bytes."""
    selected = lock["artifacts"]["candidate"]
    run = lock["run"]
    repository = lock["repository"]
    workflow = metadata.get("workflow_run") if isinstance(metadata, dict) else None
    if (not isinstance(metadata, dict) or not isinstance(workflow, dict)
            or metadata.get("id") != selected["id"]
            or metadata.get("name") != selected["name"]
            or metadata.get("size_in_bytes") != selected["bytes"]
            or metadata.get("digest") != "sha256:" + selected["sha256"]
            or metadata.get("expired") is not False
            or workflow.get("id") != run["id"]
            or workflow.get("head_sha") != run["head_sha"]
            or workflow.get("repository_id") != repository["id"]
            or workflow.get("head_repository_id") != repository["id"]):
        raise ValueError("headless SELinux artifact metadata is not selected")
    return metadata


def validate_selected_run_metadata(metadata, lock):
    """Require the live producer API record to repeat the reviewed run."""
    repository = metadata.get("repository") if isinstance(metadata, dict) else None
    head_repository = (
        metadata.get("head_repository") if isinstance(metadata, dict) else None)
    run = lock["run"]
    workflow = lock["workflow"]
    selected_repository = lock["repository"]
    if (not isinstance(repository, dict) or not isinstance(head_repository, dict)
            or metadata.get("id") != run["id"]
            or metadata.get("run_attempt") != run["attempt"]
            or metadata.get("event") != run["event"]
            or metadata.get("head_sha") != run["head_sha"]
            or metadata.get("head_branch") != run["head_branch"]
            or metadata.get("status") != run["status"]
            or metadata.get("conclusion") != run["conclusion"]
            or metadata.get("workflow_id") != workflow["id"]
            or metadata.get("path") != workflow["path"]
            or repository.get("id") != selected_repository["id"]
            or repository.get("full_name") != selected_repository["full_name"]
            or head_repository.get("id") != selected_repository["id"]
            or head_repository.get("full_name")
            != selected_repository["full_name"]):
        raise ValueError("headless SELinux producer run metadata is not selected")
    return metadata


def _safe_member(name):
    path = PurePosixPath(name)
    return (isinstance(name, str) and name and "\\" not in name
            and not path.is_absolute() and path.as_posix() == name
            and all(component not in ("", ".", "..") for component in path.parts))


def _zip_rows(bundle, packages):
    expected = {PRODUCER_RESULT_PATH: None}
    for row in packages:
        name = "rpms/" + row["filename"]
        _require(name not in expected, "selected RPM archive names collide")
        expected[name] = row
    rows = bundle.infolist()
    _require(0 < len(rows) == len(expected) <= package_inputs.MAX_PACKAGES + 1
             and len({row.filename for row in rows}) == len(rows)
             and {row.filename for row in rows} == set(expected),
             "selected RPM ZIP has unexpected, duplicate or missing members")
    result = {}
    total = 0
    for row in rows:
        binding = expected[row.filename]
        file_type = stat.S_IFMT(row.external_attr >> 16)
        maximum = MAX_RESULT_BYTES if binding is None else binding["bytes"]
        _require(_safe_member(row.filename) and not row.is_dir()
                 and not row.flag_bits & 1
                 and file_type in (0, stat.S_IFREG)
                 and row.compress_type in (
                     zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED)
                 and type(row.file_size) is int
                 and 0 < row.file_size <= maximum
                 and (binding is None or row.file_size == binding["bytes"])
                 and type(row.compress_size) is int and row.compress_size >= 0,
                 "selected RPM ZIP contains an unsafe or oversized member")
        total += row.file_size
        _require(total <= package_inputs.MAX_ARCHIVE_BYTES + MAX_RESULT_BYTES,
                 "selected RPM ZIP exceeds its expanded byte ceiling")
        result[row.filename] = row
    return result


def _read_zip_member(bundle, row, maximum, expected_sha256=None, output=None):
    digest = hashlib.sha256()
    count = 0
    with bundle.open(row, "r") as source:
        while True:
            chunk = source.read(min(COPY_BYTES, maximum + 1 - count))
            if not chunk:
                break
            count += len(chunk)
            _require(count <= maximum and count <= row.file_size,
                     "selected RPM member exceeded its byte ceiling")
            digest.update(chunk)
            if output is not None:
                view = memoryview(chunk)
                while view:
                    written = os.write(output, view)
                    _require(written > 0,
                             "selected RPM materialization made no progress")
                    view = view[written:]
    value = digest.hexdigest()
    _require(count == row.file_size
             and (expected_sha256 is None or value == expected_sha256),
             "selected RPM member differs from its reviewed identity")
    return value, count


def _new_directory(parent, name):
    _require(name not in ("", ".", "..") and "/" not in name,
             "SELinux artifact destination name is unsafe")
    try:
        os.stat(name, dir_fd=parent, follow_symlinks=False)
    except FileNotFoundError:
        pass
    else:
        raise ValueError("SELinux artifact destination must start absent")
    os.mkdir(name, mode=0o700, dir_fd=parent)
    descriptor = None
    try:
        observed = os.stat(name, dir_fd=parent, follow_symlinks=False)
        descriptor = os.open(
            name,
            os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW,
            dir_fd=parent)
        opened = os.fstat(descriptor)
        _require(_identity(opened) == _identity(observed)
                 and stat.S_ISDIR(opened.st_mode),
                 "SELinux artifact destination is not a directory")
        return descriptor
    except BaseException:
        if descriptor is not None:
            try:
                os.close(descriptor)
            finally:
                os.rmdir(name, dir_fd=parent)
        else:
            os.rmdir(name, dir_fd=parent)
        raise


def _rename_noreplace(source_fd, source_name, destination_fd, destination_name):
    """Atomically publish one fully verified directory without replacement."""
    _require(all(isinstance(name, str) and name not in ("", ".", "..")
                 and "/" not in name and "\\" not in name
                 for name in (source_name, destination_name)),
             "SELinux artifact publish name is unsafe")
    try:
        renameat2 = ctypes.CDLL(None, use_errno=True).renameat2
    except AttributeError as error:
        raise ValueError("atomic no-replace publication is unavailable") from error
    renameat2.argtypes = (
        ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p,
        ctypes.c_uint,
    )
    renameat2.restype = ctypes.c_int
    if renameat2(
            source_fd, os.fsencode(source_name), destination_fd,
            os.fsencode(destination_name), _RENAME_NOREPLACE) != 0:
        number = ctypes.get_errno()
        if number == errno.EEXIST:
            raise FileExistsError(number, "SELinux artifact destination exists",
                                  destination_name)
        raise OSError(number, "atomic SELinux artifact publication failed",
                      destination_name)


def _remove_stage(parent, name, target, rpm_target):
    """Remove only the exact private tree created by this invocation."""
    if rpm_target is not None:
        for member in _names(rpm_target):
            observed = os.stat(member, dir_fd=rpm_target, follow_symlinks=False)
            _require(stat.S_ISREG(observed.st_mode) and observed.st_nlink == 1,
                     "failed SELinux artifact stage contains an unsafe member")
            os.unlink(member, dir_fd=rpm_target)
        os.close(rpm_target)
        rpm_target = None
        os.rmdir("rpms", dir_fd=target)
    if target is not None:
        for member in _names(target):
            observed = os.stat(member, dir_fd=target, follow_symlinks=False)
            _require(stat.S_ISREG(observed.st_mode) and observed.st_nlink == 1,
                     "failed SELinux artifact stage contains an unsafe root member")
            os.unlink(member, dir_fd=target)
        os.close(target)
        target = None
        os.rmdir(name, dir_fd=parent)
        os.fsync(parent)
    return target, rpm_target


def _write_member(bundle, row, binding, directory, name):
    descriptor = os.open(
        name,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | os.O_NOFOLLOW,
        0o400, dir_fd=directory)
    try:
        digest, count = _read_zip_member(
            bundle, row, binding["bytes"], binding["sha256"], descriptor)
        os.fsync(descriptor)
        info = os.fstat(descriptor)
        _require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1
                 and stat.S_IMODE(info.st_mode) == 0o400
                 and info.st_size == count,
                 "materialized RPM file controls changed")
        return {"bytes": count, "sha256": digest}
    finally:
        os.close(descriptor)


def _read_regular_at(directory, name, maximum, mode=0o400, *, capture=True):
    observed = os.stat(name, dir_fd=directory, follow_symlinks=False)
    descriptor = os.open(
        name, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC | os.O_NOFOLLOW,
        dir_fd=directory)
    try:
        opened = os.fstat(descriptor)
        _require(_identity(opened) == _identity(observed)
                 and stat.S_ISREG(opened.st_mode) and opened.st_nlink == 1
                 and stat.S_IMODE(opened.st_mode) == mode
                 and 0 < opened.st_size <= maximum,
                 "materialized SELinux input file controls changed")
        digest = hashlib.sha256()
        _require(not capture or maximum <= MAX_RESULT_BYTES,
                 "captured SELinux input exceeds its memory ceiling")
        chunks = [] if capture else None
        count = 0
        while True:
            chunk = os.read(descriptor, min(COPY_BYTES, maximum + 1 - count))
            if not chunk:
                break
            count += len(chunk)
            _require(count <= maximum and count <= opened.st_size,
                     "materialized SELinux input grew while reading")
            digest.update(chunk)
            if chunks is not None:
                chunks.append(chunk)
        _require(count == opened.st_size
                 and _identity(os.fstat(descriptor)) == _identity(opened),
                 "materialized SELinux input changed while reading")
        return (b"".join(chunks) if chunks is not None else None,
                digest.hexdigest())
    finally:
        os.close(descriptor)


def _names(directory):
    with os.scandir(directory) as entries:
        result = sorted(entry.name for entry in entries)
    _require(len(result) == len(set(result)),
             "SELinux artifact directory contains duplicate names")
    return result


def materialize_verified_bundle(archive_path, binding, packages,
                                result_sha256, destination, result_validator):
    """Publish one exact package tree from a held, authenticated ZIP fd."""
    _require(isinstance(binding, dict) and set(binding) == {"bytes", "sha256"}
             and type(binding["bytes"]) is int
             and 0 < binding["bytes"] <= MAX_ARCHIVE_BYTES
             and isinstance(binding["sha256"], str)
             and HEX64.fullmatch(binding["sha256"])
             and isinstance(packages, list)
             and 0 < len(packages) <= package_inputs.MAX_PACKAGES
             and isinstance(result_sha256, str)
             and HEX64.fullmatch(result_sha256),
             "selected RPM bundle binding is invalid")
    archive, opened = _open_regular(archive_path, MAX_ARCHIVE_BYTES)
    destination = _absolute(destination)
    parent = _open_directory(destination.parent)
    target = None
    rpm_target = None
    stage_name = None
    published = False
    renamed = False
    record = None
    try:
        archive_hash, archive_bytes, archive_identity = _hash_descriptor(
            archive, MAX_ARCHIVE_BYTES)
        _require(archive_bytes == binding["bytes"]
                 and archive_hash == binding["sha256"]
                 and _identity(archive_identity) == _identity(opened),
                 "selected RPM ZIP differs from reviewed bytes")
        os.lseek(archive, 0, os.SEEK_SET)
        with os.fdopen(os.dup(archive), "rb") as stream, \
                zipfile.ZipFile(stream, "r") as bundle:
            rows = _zip_rows(bundle, packages)
            producer_row = rows[PRODUCER_RESULT_PATH]
            with bundle.open(producer_row) as source:
                producer_raw = source.read(MAX_RESULT_BYTES + 1)
            _require(len(producer_raw) == producer_row.file_size
                     and hashlib.sha256(producer_raw).hexdigest()
                     == result_sha256,
                     "selected RPM producer result differs")
            result_validator(producer_raw)

            try:
                os.stat(destination.name, dir_fd=parent, follow_symlinks=False)
            except FileNotFoundError:
                pass
            else:
                raise ValueError("SELinux artifact destination must start absent")
            for _ in range(8):
                candidate = ".headless-selinux-intake-" + secrets.token_hex(16)
                try:
                    target = _new_directory(parent, candidate)
                except FileExistsError:
                    continue
                stage_name = candidate
                break
            _require(target is not None and stage_name is not None,
                     "cannot create isolated SELinux artifact stage")
            rpm_target = _new_directory(target, "rpms")
            for package in packages:
                _write_member(
                    bundle, rows["rpms/" + package["filename"]], package,
                    rpm_target, package["filename"])
            result_target = os.open(
                "producer-result.json",
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC
                | os.O_NOFOLLOW, 0o400, dir_fd=target)
            try:
                view = memoryview(producer_raw)
                while view:
                    written = os.write(result_target, view)
                    _require(written > 0,
                             "producer result materialization made no progress")
                    view = view[written:]
                os.fsync(result_target)
            finally:
                os.close(result_target)
            os.fsync(rpm_target)
            os.fsync(target)
        _require(_identity(os.fstat(archive)) == _identity(opened),
                 "selected RPM ZIP changed during materialization")
        staged = os.stat(stage_name, dir_fd=parent, follow_symlinks=False)
        _require(_identity(staged) == _identity(os.fstat(target)),
                 "SELinux artifact stage identity changed")
        _rename_noreplace(
            parent, stage_name, parent, destination.name)
        renamed = True
        os.fsync(parent)
        record = validate_materialized_bundle(
            destination, packages, result_sha256)
        published = True
    finally:
        if not published and target is not None and stage_name is not None:
            target, rpm_target = _remove_stage(
                parent, destination.name if renamed else stage_name,
                target, rpm_target)
        if rpm_target is not None:
            os.close(rpm_target)
        if target is not None:
            os.close(target)
        os.close(parent)
        os.close(archive)
    return record


def validate_materialized_bundle(destination, packages, result_sha256, *,
                                 file_mode=0o400):
    destination = _absolute(destination)
    root = _open_directory(destination)
    rpm_directory = None
    try:
        _require(_names(root) == ["producer-result.json", "rpms"],
                 "materialized SELinux input inventory changed")
        result_raw, result_hash = _read_regular_at(
            root, "producer-result.json", MAX_RESULT_BYTES, mode=file_mode)
        _require(result_hash == result_sha256,
                 "materialized producer result changed")
        rpm_directory = os.open(
            "rpms", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC
            | os.O_NOFOLLOW, dir_fd=root)
        expected_names = sorted(row["filename"] for row in packages)
        _require(_names(rpm_directory) == expected_names,
                 "materialized RPM inventory changed")
        total = 0
        identities = []
        for row in packages:
            raw, value = _read_regular_at(
                rpm_directory, row["filename"], row["bytes"], mode=file_mode,
                capture=False)
            _require(raw is None and value == row["sha256"],
                     "materialized RPM bytes changed")
            total += row["bytes"]
            identities.append({
                "filename": row["filename"], "bytes": row["bytes"],
                "sha256": value,
            })
        return {
            "schema": 1,
            "package_count": len(packages),
            "package_bytes": total,
            "producer_result_sha256": result_hash,
            "packages": identities,
        }
    finally:
        if rpm_directory is not None:
            os.close(rpm_directory)
        os.close(root)


def _validate_producer_result(raw, lock, root):
    from image.hyprland import package_inventory
    result = artifact.unique_json(raw)
    package_inventory.validate_discovery_result("headless-selinux", result)
    requirements, trust = package_inputs._current_inputs(root, lock)
    package_inventory.validate_headless_host_bindings(
        result, requirements, trust)
    _require(result["packages"] == lock["packages"]
             and result["base"] == lock["base"]
             and result["key"] == lock["key"]
             and result["requested_root_nevras"]
             == lock["requested_root_nevras"]
             and result["inherited_base_nevras"]
             == lock["inherited_base_nevras"],
             "selected producer result differs from the reviewed lock")
    return result


def consume_selected_archive(root, archive_path, run_metadata,
                             artifact_metadata, destination):
    root = Path(root).resolve(strict=True)
    lock = package_inputs.load_lock(root)
    validate_selected_run_metadata(run_metadata, lock)
    validate_selected_artifact_metadata(artifact_metadata, lock)
    selected = lock["artifacts"]["candidate"]
    record = materialize_verified_bundle(
        _absolute(archive_path),
        {"bytes": selected["bytes"], "sha256": selected["sha256"]},
        lock["packages"], lock["bindings"]["rpm_manifest_sha256"],
        _absolute(destination),
        lambda raw: _validate_producer_result(raw, lock, root))
    return {
        **record,
        "selection_lock_sha256": package_inputs.REVIEWED_LOCK_SHA256,
        "run": copy.deepcopy(lock["run"]),
        "artifact": copy.deepcopy(selected),
    }


def validate_selected_intake(root, destination, *, file_mode=0o400):
    """Revalidate every materialized byte immediately before builder use."""
    root = Path(root).resolve(strict=True)
    destination = _absolute(destination)
    lock = package_inputs.load_lock(root)
    record = validate_materialized_bundle(
        destination, lock["packages"],
        lock["bindings"]["rpm_manifest_sha256"], file_mode=file_mode)
    descriptor = _open_directory(destination)
    try:
        raw, value = _read_regular_at(
            descriptor, "producer-result.json", MAX_RESULT_BYTES,
            mode=file_mode)
    finally:
        os.close(descriptor)
    _require(value == lock["bindings"]["rpm_manifest_sha256"],
             "materialized producer result binding changed")
    _validate_producer_result(raw, lock, root)
    return record


def _copy_regular_at(source, source_name, target, target_name, binding,
                     *, target_mode=0o444):
    observed = os.stat(source_name, dir_fd=source, follow_symlinks=False)
    descriptor = os.open(
        source_name, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC
        | os.O_NOFOLLOW, dir_fd=source)
    output = None
    try:
        opened = os.fstat(descriptor)
        _require(_identity(opened) == _identity(observed)
                 and stat.S_ISREG(opened.st_mode) and opened.st_nlink == 1
                 and stat.S_IMODE(opened.st_mode) == 0o400
                 and opened.st_size == binding["bytes"],
                 "selected intake snapshot source changed")
        output = os.open(
            target_name,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC
            | os.O_NOFOLLOW, target_mode, dir_fd=target)
        digest = hashlib.sha256()
        count = 0
        while True:
            chunk = os.read(
                descriptor, min(COPY_BYTES, binding["bytes"] + 1 - count))
            if not chunk:
                break
            count += len(chunk)
            _require(count <= binding["bytes"],
                     "selected intake snapshot source grew")
            digest.update(chunk)
            view = memoryview(chunk)
            while view:
                written = os.write(output, view)
                _require(written > 0,
                         "selected intake snapshot write made no progress")
                view = view[written:]
        os.fchmod(output, target_mode)
        os.fsync(output)
        target_info = os.fstat(output)
        _require(count == binding["bytes"]
                 and digest.hexdigest() == binding["sha256"]
                 and _identity(os.fstat(descriptor)) == _identity(opened)
                 and stat.S_ISREG(target_info.st_mode)
                 and target_info.st_nlink == 1
                 and target_info.st_size == count
                 and stat.S_IMODE(target_info.st_mode) == target_mode,
                 "selected intake snapshot bytes changed")
    finally:
        if output is not None:
            os.close(output)
        os.close(descriptor)


def snapshot_selected_intake(root, intake, destination):
    """Atomically publish one read-only UID-10001-readable engine generation."""
    root = Path(root).resolve(strict=True)
    intake = _absolute(intake)
    destination = _absolute(destination)
    lock = package_inputs.load_lock(root)
    validate_selected_intake(root, intake)
    parent = _open_directory(destination.parent)
    target = source = source_rpms = target_rpms = None
    stage_name = None
    published = False
    renamed = False
    record = None
    try:
        for _ in range(8):
            candidate = ".headless-selinux-snapshot-" + secrets.token_hex(16)
            try:
                target = _new_directory(parent, candidate)
            except FileExistsError:
                continue
            stage_name = candidate
            break
        _require(target is not None and stage_name is not None,
                 "cannot create isolated SELinux intake snapshot")
        target_rpms = _new_directory(target, "rpms")
        source = _open_directory(intake)
        source_before = os.fstat(source)
        _require(_names(source) == ["producer-result.json", "rpms"],
                 "selected intake snapshot inventory changed")
        observed_rpms = os.stat(
            "rpms", dir_fd=source, follow_symlinks=False)
        source_rpms = os.open(
            "rpms", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC
            | os.O_NOFOLLOW, dir_fd=source)
        _require(_identity(os.fstat(source_rpms)) == _identity(observed_rpms),
                 "selected intake RPM generation changed")
        _require(_names(source_rpms)
                 == sorted(row["filename"] for row in lock["packages"]),
                 "selected intake RPM snapshot inventory changed")
        result_raw, result_hash = _read_regular_at(
            source, "producer-result.json", MAX_RESULT_BYTES)
        _require(result_hash == lock["bindings"]["rpm_manifest_sha256"],
                 "selected intake producer result changed")
        result_output = os.open(
            "producer-result.json",
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC
            | os.O_NOFOLLOW, 0o444, dir_fd=target)
        try:
            view = memoryview(result_raw)
            while view:
                written = os.write(result_output, view)
                _require(written > 0,
                         "selected intake result snapshot made no progress")
                view = view[written:]
            os.fchmod(result_output, 0o444)
            os.fsync(result_output)
            result_info = os.fstat(result_output)
            _require(stat.S_ISREG(result_info.st_mode)
                     and result_info.st_nlink == 1
                     and result_info.st_size == len(result_raw)
                     and stat.S_IMODE(result_info.st_mode) == 0o444,
                     "selected intake result snapshot controls changed")
        finally:
            os.close(result_output)
        for row in lock["packages"]:
            _copy_regular_at(
                source_rpms, row["filename"], target_rpms, row["filename"],
                row)
        _require(_names(source_rpms)
                 == sorted(row["filename"] for row in lock["packages"])
                 and _identity(os.fstat(source)) == _identity(source_before)
                 and _identity(os.fstat(source_rpms))
                 == _identity(observed_rpms),
                 "selected intake changed during snapshot")
        os.fchmod(target_rpms, 0o555)
        os.fchmod(target, 0o555)
        os.fsync(target_rpms)
        os.fsync(target)
        _require(stat.S_IMODE(os.fstat(target_rpms).st_mode) == 0o555
                 and stat.S_IMODE(os.fstat(target).st_mode) == 0o555,
                 "selected intake snapshot directory mode changed")
        stage_path = destination.parent / stage_name
        validate_selected_intake(root, stage_path, file_mode=0o444)
        _rename_noreplace(parent, stage_name, parent, destination.name)
        renamed = True
        os.fsync(parent)
        record = validate_selected_intake(
            root, destination, file_mode=0o444)
        published = True
    finally:
        if not published and target is not None and stage_name is not None:
            if target_rpms is not None:
                os.fchmod(target, 0o700)
                os.fchmod(target_rpms, 0o700)
                for member in _names(target_rpms):
                    os.unlink(member, dir_fd=target_rpms)
                os.close(target_rpms)
                target_rpms = None
                os.rmdir("rpms", dir_fd=target)
            os.fchmod(target, 0o700)
            for member in _names(target):
                observed = os.stat(member, dir_fd=target,
                                   follow_symlinks=False)
                _require(stat.S_ISREG(observed.st_mode)
                         and observed.st_nlink == 1,
                         "failed intake snapshot contains an unsafe member")
                os.unlink(member, dir_fd=target)
            os.close(target)
            target = None
            os.rmdir(destination.name if renamed else stage_name,
                     dir_fd=parent)
            os.fsync(parent)
        for descriptor in (target_rpms, source_rpms, target, source, parent):
            if descriptor is not None:
                os.close(descriptor)
    return record


def _build_only_names(lock, requirements):
    inherited = {
        value.rsplit("-", 2)[0]
        for value in requirements["inherited_removal_nevras"]
    }
    _require(all(name and any(
                 value.startswith(name + "-")
                 for value in requirements["inherited_removal_nevras"])
                 for name in inherited),
             "inherited build-package identity is invalid")
    return sorted({row["name"] for row in lock["packages"]} | inherited)


def load_execution_contract(root):
    """Bind the executor and semantic collector without changing RPM selection."""
    root = Path(root).resolve(strict=True)
    path = root / EXECUTION_CONTRACT_PATH
    descriptor, opened = _open_regular(path, MAX_RESULT_BYTES)
    try:
        raw_chunks = []
        count = 0
        while True:
            chunk = os.read(descriptor, min(COPY_BYTES, MAX_RESULT_BYTES + 1 - count))
            if not chunk:
                break
            count += len(chunk)
            _require(count <= MAX_RESULT_BYTES,
                     "SELinux execution contract is oversized")
            raw_chunks.append(chunk)
        _require(count == opened.st_size
                 and _identity(os.fstat(descriptor)) == _identity(opened),
                 "SELinux execution contract changed while reading")
    finally:
        os.close(descriptor)
    raw = b"".join(raw_chunks)
    contract = artifact.unique_json(raw)
    if (isinstance(contract, dict)
            and contract.get("state") == "pending-discovery"):
        validate_execution_discovery_contract(root, contract, raw=raw)
        raise ValueError(
            "headless SELinux execution is pending discovery and review")
    lock = package_inputs.load_lock(root)
    selection = package_inputs.build_selection(lock, root=root)
    requirements, _ = package_inputs._current_inputs(root, lock)
    _require(raw == artifact.canonical_bytes(contract)
             and set(contract) == {
                 "schema", "profile", "scope", "base", "inputs", "build",
                 "semantic", "outputs", "claims"}
             and contract.get("schema") == 1
             and contract.get("profile") == EXECUTION_PROFILE
             and contract.get("scope") == BUILD_SCOPE
             and contract.get("base") == selection["base"]
             and contract.get("build") == selection["build"]
             and contract.get("semantic") == SEMANTIC_BOUNDARY,
             "headless SELinux execution contract changed")
    inputs = contract["inputs"]
    _require(isinstance(inputs, dict) and set(inputs) == {
                 "selection_sha256", "rpm_lock", "requirements", "sources"}
             and inputs["selection_sha256"] == hashlib.sha256(
                 artifact.canonical_bytes(selection)).hexdigest()
             and inputs["rpm_lock"] == {
                 "path": str(package_inputs.LOCK_PATH),
                 "sha256": package_inputs.REVIEWED_LOCK_SHA256,
             }
             and inputs["requirements"] == lock["bindings"]["requirements"]
             and isinstance(inputs["sources"], list)
             and 0 < len(inputs["sources"]) <= 16,
             "headless SELinux execution input bindings changed")
    seen = set()
    for row in inputs["sources"]:
        _require(isinstance(row, dict) and set(row) == {"path", "sha256"}
                 and isinstance(row["path"], str)
                 and row["path"] not in seen
                 and isinstance(row["sha256"], str)
                 and HEX64.fullmatch(row["sha256"]),
                 "headless SELinux execution source binding is invalid")
        relative = Path(row["path"])
        _require(not relative.is_absolute() and ".." not in relative.parts
                 and hash_direct_file(root / relative, 4 * 1024**2)
                 == row["sha256"],
                 "headless SELinux execution source bytes changed")
        seen.add(row["path"])
    _require(seen == {
                 "image/headless/selinux_artifact_build.py",
                 "image/headless/selinux_package_inputs.py",
                 "image/atomic/selinux/install.py",
             }, "headless SELinux execution source inventory changed")
    expected_nevras = sorted(
        [row["nevra"] for row in lock["packages"]]
        + requirements["inherited_removal_nevras"])
    expected_names = _build_only_names(lock, requirements)
    _require(contract["outputs"] == {
                 "artifact_names": sorted(artifact.ARTIFACTS),
                 "artifact_modes": {
                     name: format(value[0], "04o")
                     for name, value in artifact.ARTIFACTS.items()},
                 "build_only_nevras": expected_nevras,
                 "build_only_names": expected_names,
                 "primary_forbidden_paths":
                     requirements["primary_forbidden_paths"],
             }
             and contract["claims"] == {
                 "build_executed": False,
                 "artifacts_produced": False,
                 "selected": False,
                 "consumable": False,
                 "os_qualified": False,
                 "release_qualified": False,
             }, "headless SELinux execution output boundary changed")
    return copy.deepcopy(contract)


def validate_execution_discovery_contract(root, contract, *, raw=None):
    """Validate the dormant execution state without deriving a selection."""
    root = Path(root).resolve(strict=True)
    if raw is None:
        path = root / EXECUTION_CONTRACT_PATH
        descriptor, opened = _open_regular(path, MAX_RESULT_BYTES)
        try:
            chunks = []
            count = 0
            while True:
                chunk = os.read(
                    descriptor,
                    min(COPY_BYTES, MAX_RESULT_BYTES + 1 - count))
                if not chunk:
                    break
                count += len(chunk)
                _require(count <= MAX_RESULT_BYTES,
                         "SELinux execution contract is oversized")
                chunks.append(chunk)
            _require(count == opened.st_size
                     and _identity(os.fstat(descriptor)) == _identity(opened),
                     "SELinux execution contract changed while reading")
        finally:
            os.close(descriptor)
        raw = b"".join(chunks)
        contract = artifact.unique_json(raw)
    discovery = package_inputs.load_discovery_contract(root)
    _require(raw == artifact.canonical_bytes(contract)
             and set(contract) == {
                 "schema", "profile", "state", "scope", "inputs", "claims"}
             and contract.get("schema") == 2
             and contract.get("profile") == EXECUTION_PROFILE
             and contract.get("state") == "pending-discovery"
             and contract.get("scope") == DISCOVERY_BUILD_SCOPE,
             "headless SELinux execution discovery state changed")
    inputs = contract.get("inputs")
    _require(isinstance(inputs, dict) and set(inputs) == {
                 "selection_sha256", "rpm_lock", "requirements", "sources"}
             and inputs.get("selection_sha256") is None
             and inputs.get("rpm_lock") == {
                 "path": str(package_inputs.LOCK_PATH),
                 "sha256": package_inputs.DISCOVERY_LOCK_SHA256,
             }
             and inputs.get("requirements")
             == discovery["bindings"]["requirements"]
             and isinstance(inputs.get("sources"), list)
             and 0 < len(inputs["sources"]) <= 16,
             "headless SELinux discovery inputs contain a selection")
    seen = set()
    for row in inputs["sources"]:
        _require(isinstance(row, dict) and set(row) == {"path", "sha256"}
                 and isinstance(row.get("path"), str)
                 and row["path"] not in seen
                 and isinstance(row.get("sha256"), str)
                 and HEX64.fullmatch(row["sha256"]),
                 "headless SELinux discovery source binding is invalid")
        relative = Path(row["path"])
        _require(not relative.is_absolute() and ".." not in relative.parts
                 and hash_direct_file(root / relative, 4 * 1024**2)
                 == row["sha256"],
                 "headless SELinux discovery source bytes changed")
        seen.add(row["path"])
    _require(seen == {
                 "image/headless/selinux_artifact_build.py",
                 "image/headless/selinux_package_inputs.py",
                 "image/atomic/selinux/install.py",
             }, "headless SELinux discovery source inventory changed")
    claims = contract.get("claims")
    _require(isinstance(claims, dict) and claims == {
                 "build_executed": False,
                 "artifacts_produced": False,
                 "selected": False,
                 "consumable": False,
                 "os_qualified": False,
                 "release_qualified": False,
             }, "headless SELinux discovery contract made a claim")
    return copy.deepcopy(contract)


def load_execution_discovery_contract(root):
    """Load and validate only the live dormant execution contract."""
    return validate_execution_discovery_contract(root, None)


def builder_reference(selection):
    value = hashlib.sha256(artifact.canonical_bytes(selection)).hexdigest()
    return BUILDER_REPOSITORY + ":" + value


def builder_containerfile(selection, lock):
    """Render the disposable offline-only tool image from exact selected RPMs."""
    packages = lock["packages"]
    rpm_paths = ["/tmp/headless-selinux-rpms/" + row["filename"]
                 for row in packages]
    lines = [
        "FROM " + selection["base"]["child"],
        "USER 0:0",
        "COPY --chown=0:0 --chmod=0400 rpms/ /tmp/headless-selinux-rpms/",
        "RUN " + " ".join(shlex.quote(value) for value in [
            "/usr/bin/rpmkeys", "--checksig", "--", *rpm_paths]),
        "RUN " + " ".join(shlex.quote(value) for value in [
            "/usr/bin/rpm", "-Uvh", "--replacepkgs", "--", *rpm_paths]),
    ]
    observed = {
        **selection["tool_nevras"],
        **{row["name"]: row["nevra"] for row in packages},
    }
    checks = []
    for name, nevra in sorted(observed.items()):
        query = ("\"$(/usr/bin/rpm -q --qf '%{NEVRA}' -- "
                 + shlex.quote(name) + ")\"")
        checks.append("test " + query + " = " + shlex.quote(nevra))
    lines.append("RUN /usr/bin/bash -euo pipefail -c " + shlex.quote(
        " && ".join(checks)
        + " && /usr/bin/rm -rf -- /tmp/headless-selinux-rpms"))
    lines.extend([
        "HEALTHCHECK NONE",
        "USER 10001:10001",
        "WORKDIR /work",
        "LABEL org.symbi-os.profile=headless-selinux-build-only",
        "LABEL org.symbi-os.disposable=true",
    ])
    return ("\n".join(lines) + "\n").encode("utf-8")


def _engine_command(engine):
    if isinstance(engine, str):
        values = [engine]
    else:
        values = list(engine) if isinstance(engine, (list, tuple)) else []
    _require(values and all(isinstance(value, str) and value for value in values)
             and Path(values[0]).is_absolute(),
             "offline container engine command is invalid")
    return values


def _builder_command_args(root, intake, selection, engine):
    limits = selection["build"]["limits"]
    return [
        *engine, "build", "--pull=never", "--network=none",
        "--format=docker",
        "--no-cache",
        "--layers=false", "--cpus=1", "--memory=" + limits["memory.max"],
        "--memory-swap=" + limits["memory.max"],
        "--pids-limit=" + limits["pids.max"],
        "--tag=" + builder_reference(selection), "--file=-", str(intake),
    ]


def builder_command(root, intake, selection, *, engine="/usr/bin/podman"):
    """Return one pull-disabled, networkless, resource-bounded builder build."""
    root = Path(root).resolve(strict=True)
    intake = _absolute(intake)
    checked = artifact.validate_selection(selection, root=root)
    contract = load_execution_contract(root)
    _require(contract["inputs"]["selection_sha256"] == hashlib.sha256(
        artifact.canonical_bytes(checked)).hexdigest(),
        "offline builder selection is not execution-bound")
    _require(intake.is_dir(), "offline builder intake is unavailable")
    validate_selected_intake(root, intake, file_mode=0o444)
    return _builder_command_args(
        root, intake, checked, _engine_command(engine))


def _container_command_args(root, intake, output, selection, pass_name,
                            builder_image_id, execution_id, container_name,
                            engine):
    limits = selection["build"]["limits"]
    workdir = selection["build"]["working_directories"][
        PASS_NAMES.index(pass_name)]
    return [
        *engine, "create", "--name=" + container_name,
        "--pull=never", "--network=none", "--pid=private", "--ipc=private",
        "--uts=private", "--cpus=1", "--memory=" + limits["memory.max"],
        "--memory-swap=" + limits["memory.max"],
        "--pids-limit=" + limits["pids.max"],
        "--security-opt=no-new-privileges", "--security-opt=label=disable",
        "--cap-drop=ALL", "--user=10001:10001", "--read-only",
        "--read-only-tmpfs=false", "--log-driver=none", "--no-healthcheck",
        "--tmpfs=/tmp:rw,nosuid,nodev,noexec,size=16777216,mode=1777",
        "--volume=" + str(root) + ":/repository:ro",
        "--volume=" + str(intake) + ":/inputs/packages:ro",
        "--volume=" + str(root / "image/atomic/selinux") +
        ":/inputs/selinux:ro",
        "--volume=" + str(output) + ":" + workdir + ":rw",
        "--workdir=" + workdir,
        "--env=PYTHONPATH=/repository",
        "--env=SYMBI_BUILDER_IMAGE_ID=" + builder_image_id,
        "--env=SYMBI_BUILD_EXECUTION_ID=" + execution_id,
        "--entrypoint=/usr/bin/python3",
        builder_image_id,
        "-m", "image.headless.selinux_artifact_build",
        "--execute-pass", pass_name,
    ]


def container_command(root, intake, output, selection, pass_name,
                      builder_image_id, execution_id, container_name, *,
                      engine="/usr/bin/podman"):
    """Return one fresh, offline, bounded disposable builder invocation."""
    root = Path(root).resolve(strict=True)
    intake = _absolute(intake)
    output = _absolute(output)
    checked = artifact.validate_selection(selection, root=root)
    contract = load_execution_contract(root)
    _require(contract["inputs"]["selection_sha256"] == hashlib.sha256(
        artifact.canonical_bytes(checked)).hexdigest(),
        "offline build selection is not execution-bound")
    _require(pass_name in PASS_NAMES and intake.is_dir() and output.is_dir()
             and isinstance(builder_image_id, str)
             and builder_image_id.startswith("sha256:")
             and HEX64.fullmatch(builder_image_id[7:])
             and isinstance(execution_id, str)
             and HEX64.fullmatch(execution_id)
             and isinstance(container_name, str)
             and re.fullmatch(r"symbi-selinux-pass-[ab]-[a-f0-9]{16}",
                              container_name),
             "offline build paths or pass name are invalid")
    validate_selected_intake(root, intake, file_mode=0o444)
    limits = checked["build"]["limits"]
    _require(limits == artifact.EXPECTED_LIMITS,
             "offline build resource contract changed")
    return _container_command_args(
        root, intake, output, checked, pass_name, builder_image_id,
        execution_id, container_name, _engine_command(engine))


def _command_sequence(selection):
    commands = selection["build"]["commands"]
    return [
        *commands["stage_policy_sources"],
        commands["interpreter"],
        commands["entrypoint"], commands["bridge"], commands["policy"],
        *commands["normalize"],
    ]


class _HostProcessObservation:
    __slots__ = ("returncode", "stdout", "stderr", "failure_code")

    def __init__(self, returncode, stdout, stderr, failure_code):
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr
        self.failure_code = failure_code


def _subprocess_bounded(command, *, cwd, environment, timeout, maximum,
                        stdin_bytes=None, retain_failure=False):
    """Run one private process group with live per-stream byte ceilings."""
    _require(stdin_bytes is None or isinstance(stdin_bytes, bytes)
             and 0 < len(stdin_bytes) <= MAX_COMMAND_BYTES,
             "offline SELinux command stdin is invalid")
    process = subprocess.Popen(
        command, cwd=cwd,
        stdin=(subprocess.PIPE if stdin_bytes is not None
               else subprocess.DEVNULL), stdout=subprocess.PIPE,
        stderr=subprocess.PIPE, env=environment, start_new_session=True,
        close_fds=True)
    streams = {process.stdout: "stdout", process.stderr: "stderr"}
    content = {"stdout": bytearray(), "stderr": bytearray()}
    selector = selectors.DefaultSelector()
    deadline = time.monotonic() + timeout
    failure = None
    try:
        if stdin_bytes is not None:
            view = memoryview(stdin_bytes)
            while view:
                written = os.write(process.stdin.fileno(), view)
                _require(written > 0,
                         "offline SELinux command stdin made no progress")
                view = view[written:]
            process.stdin.close()
        for stream in streams:
            os.set_blocking(stream.fileno(), False)
            selector.register(stream, selectors.EVENT_READ)
        while selector.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                failure = "timeout"
                break
            for key, _ in selector.select(min(remaining, 0.25)):
                stream = key.fileobj
                try:
                    chunk = os.read(stream.fileno(), 65536)
                except BlockingIOError:
                    continue
                if not chunk:
                    selector.unregister(stream)
                    stream.close()
                    continue
                value = content[streams[stream]]
                if len(value) + len(chunk) > maximum:
                    remaining_bytes = maximum - len(value)
                    if remaining_bytes:
                        value.extend(chunk[:remaining_bytes])
                    failure = streams[stream] + "-limit"
                    break
                value.extend(chunk)
            if failure is not None:
                break
        if failure is not None and process.poll() is None:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        try:
            process.wait(timeout=5 if failure is not None else max(
                0.1, deadline - time.monotonic()))
        except subprocess.TimeoutExpired:
            failure = (
                "process-group-survived" if failure is not None else "timeout")
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            process.wait(timeout=5)
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        cleanup_deadline = time.monotonic() + 0.5
        while True:
            try:
                os.killpg(process.pid, 0)
            except ProcessLookupError:
                break
            if time.monotonic() >= cleanup_deadline:
                failure = "process-group-survived"
                break
            time.sleep(0.01)
    except BaseException:
        if process.poll() is None:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            process.wait(timeout=5)
        raise
    finally:
        selector.close()
        if process.stdin is not None and not process.stdin.closed:
            process.stdin.close()
        for stream in streams:
            if not stream.closed:
                stream.close()
    if failure is not None and retain_failure:
        return _HostProcessObservation(
            process.returncode, bytes(content["stdout"]),
            bytes(content["stderr"]), failure)
    _require(failure is None,
             "offline SELinux command exceeded its live resource bound")
    return subprocess.CompletedProcess(
        command, process.returncode, bytes(content["stdout"]),
        bytes(content["stderr"]))


def _run_bounded(runner, command, *, cwd, environment):
    if runner is subprocess.run:
        result = _subprocess_bounded(
            command, cwd=cwd, environment=environment, timeout=120,
            maximum=MAX_COMMAND_BYTES)
    else:
        result = runner(
            command, cwd=cwd, stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=120,
            check=False, env=environment)
    stdout = result.stdout if isinstance(result.stdout, bytes) else b""
    stderr = result.stderr if isinstance(result.stderr, bytes) else b""
    _require(type(result.returncode) is int and result.returncode == 0
             and len(stdout) <= MAX_COMMAND_BYTES
             and len(stderr) <= MAX_COMMAND_BYTES,
             "offline SELinux build command failed or exceeded output bounds")
    return {
        "command": list(command), "exit_code": result.returncode,
        "stdout_sha256": hashlib.sha256(stdout).hexdigest(),
        "stderr_sha256": hashlib.sha256(stderr).hexdigest(),
    }


def _bounded_policy_query(policy, mode, source, target, klass,
                          permission=None, *, runner=subprocess.run):
    command = ["/usr/bin/sesearch", mode]
    if source is not None:
        command.extend(["-s", source])
    if target is not None:
        command.extend(["-t", target])
    command.extend(["-c", klass])
    if permission is not None:
        command.extend(["-p", permission])
    command.append(str(policy))
    environment = {
        "LANG": "C.UTF-8", "PATH": "/usr/sbin:/usr/bin:/sbin:/bin"}
    if runner is subprocess.run:
        result = _subprocess_bounded(
            command, cwd=None, environment=environment, timeout=120,
            maximum=selinux_install.QUERY_MAX_BYTES)
    else:
        result = runner(
            command, cwd=None, stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=120,
            check=False, env=environment)
    stdout = result.stdout if isinstance(result.stdout, bytes) else b""
    stderr = result.stderr if isinstance(result.stderr, bytes) else b""
    _require(result.returncode == 0
             and len(stdout) <= selinux_install.QUERY_MAX_BYTES
             and len(stderr) <= selinux_install.QUERY_MAX_BYTES,
             "expanded-policy query failed or exceeded its live byte ceiling")
    raw = stdout.decode("utf-8", "strict")
    _require(all(" " <= character <= "~" or character == "\n"
                 for character in raw),
             "expanded-policy query output is not bounded ASCII")
    return [" ".join(line.split()) for line in raw.splitlines()
            if line.strip() and not line.lstrip().startswith("#")]


def _bounded_expanded_evidence(policy, *, runner=subprocess.run):
    query = lambda mode, source, target, klass, permission=None: (  # noqa: E731
        _bounded_policy_query(
            policy, mode, source, target, klass, permission, runner=runner))
    transition_inventory = selinux_install.install_transition_inventory(
        query("-T", "symbi_atomic_update_t", None, "process"))
    required = {
        "controller_interpreter_execute":
            selinux_install.contains_queried_permission(
                query("-A", "symbi_atomic_update_t",
                      "symbi_atomic_python_exec_t", "file", "execute"),
                "file", "execute"),
        "controller_interpreter_execute_no_trans":
            selinux_install.contains_queried_permission(
                query("-A", "symbi_atomic_update_t",
                      "symbi_atomic_python_exec_t", "file",
                      "execute_no_trans"),
                "file", "execute_no_trans"),
        "init_entrypoint": selinux_install.contains_queried_permission(
            query("-A", "symbi_atomic_update_t",
                  "symbi_atomic_update_exec_t", "file", "entrypoint"),
            "file", "entrypoint"),
        "init_transition": selinux_install.contains_queried_permission(
            query("-A", "init_t", "symbi_atomic_update_t", "process",
                  "transition"), "process", "transition"),
        "bridge_entrypoint": selinux_install.contains_queried_permission(
            query("-A", "install_t", "symbi_bootc_transition_exec_t", "file",
                  "entrypoint"), "file", "entrypoint"),
        "bridge_transition": selinux_install.contains_queried_permission(
            query("-A", "symbi_atomic_update_t", "install_t", "process",
                  "transition"), "process", "transition"),
        "bridge_type_transition": (
            transition_inventory == selinux_install.INSTALL_TRANSITION_INVENTORY),
        "install_sigchld": selinux_install.contains_queried_permission(
            query("-A", "install_t", "symbi_atomic_update_t", "process",
                  "sigchld"), "process", "sigchld"),
    }
    forbidden_permissions = (
        "noatsecure", "setexec", "setcurrent", "dyntransition", "siginh",
        "rlimitinh", "sigkill")
    forbidden = {
        "controller_generic_bin_execute": bool(
            query("-A", "symbi_atomic_update_t", "bin_t", "file", "execute")
            or query("-A", "symbi_atomic_update_t", "bin_t", "file",
                     "execute_no_trans")),
        "shared_install_type_transition": any(
            rule == "type_transition symbi_atomic_update_t "
            "install_exec_t:process install_t;"
            for rule in transition_inventory["rules"]),
        "generic_install_transition": bool(query(
            "-A", "unconfined_service_t", "install_t", "process",
            "transition")),
        "controller_forbidden_process_permissions": any(
            selinux_install.controller_has_forbidden_process_permission(
                query("-A", "symbi_atomic_update_t", None, "process",
                      permission), permission)
            for permission in forbidden_permissions),
        "controller_policy_load": bool(query(
            "-A", "symbi_atomic_update_t", None, "security", "load_policy")),
        "controller_enforcing_change": bool(query(
            "-A", "symbi_atomic_update_t", None, "security", "setenforce")),
    }
    return validate_sesearch_evidence({
        "schema": 2, "policy": selinux_install.POLICY_NAME,
        "install_transition_inventory": transition_inventory,
        "required": required, "forbidden": forbidden,
    })


def _tree_identity(root):
    root = Path(root)
    result = {}
    directories = 0
    files = 0
    total = 0
    for current, directory_names, file_names in os.walk(root, followlinks=False):
        directory_names.sort()
        file_names.sort()
        current_path = Path(current)
        directories += 1
        _require(directories <= SEMANTIC_BOUNDARY["max_directories"],
                 "expanded-policy source has too many directories")
        for name in [*directory_names, *file_names]:
            path = current_path / name
            relative = path.relative_to(root).as_posix()
            info = path.lstat()
            if stat.S_ISDIR(info.st_mode):
                result[relative] = {"kind": "directory", "mode":
                                    format(stat.S_IMODE(info.st_mode), "04o")}
                continue
            files += 1
            _require(files <= SEMANTIC_BOUNDARY["max_files"],
                     "expanded-policy source has too many files")
            if stat.S_ISLNK(info.st_mode):
                target = os.readlink(path)
                _require(target and not Path(target).is_absolute()
                         and ".." not in Path(target).parts,
                         "expanded-policy source contains an unsafe link")
                result[relative] = {"kind": "symlink", "target": target}
                continue
            _require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1,
                     "expanded-policy source contains a special or linked file")
            total += info.st_size
            _require(total <= SEMANTIC_BOUNDARY["max_bytes"],
                     "expanded-policy source exceeds its byte ceiling")
            result[relative] = {
                "kind": "regular", "bytes": info.st_size,
                "sha256": _hash_tree_file(path.absolute(), info.st_size),
                "mode": format(stat.S_IMODE(info.st_mode), "04o"),
            }
    _require(result and files > 0,
             "expanded-policy source inventory is empty")
    return result


def derive_expanded_policy(output, *, runner=subprocess.run, collector=None):
    """Install one module into a private base-policy copy and query that image."""
    output = Path(output).absolute()
    semantic_root = output / SEMANTIC_BOUNDARY["private_root"]
    _require(not semantic_root.exists() and not semantic_root.is_symlink(),
             "expanded-policy private root must start absent")
    sources = [(Path(row["path"]), Path(row["target"]))
               for row in SEMANTIC_BOUNDARY["sources"]]
    _require(all(source.is_absolute() and not target.is_absolute()
                 and ".." not in target.parts
                 for source, target in sources),
             "expanded-policy source mapping is unsafe")
    source_identities = {
        str(source): _tree_identity(source) for source, _ in sources}
    directories = sum(
        1 + sum(row["kind"] == "directory" for row in identity.values())
        for identity in source_identities.values())
    files = sum(
        sum(row["kind"] != "directory" for row in identity.values())
        for identity in source_identities.values())
    total = sum(
        sum(row.get("bytes", 0) for row in identity.values())
        for identity in source_identities.values())
    _require(directories <= SEMANTIC_BOUNDARY["max_directories"]
             and files <= SEMANTIC_BOUNDARY["max_files"]
             and total <= SEMANTIC_BOUNDARY["max_bytes"],
             "expanded-policy source inventory exceeds its aggregate ceiling")
    semantic_root.mkdir(mode=0o700)
    environment = copy.deepcopy(artifact.EXPECTED_ENVIRONMENT)
    observations = []
    try:
        for source, relative in sources:
            parent = semantic_root / relative.parent
            parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            target = semantic_root / relative
            observations.append(_run_bounded(
                runner,
                ["/usr/bin/cp", "-R", "--no-dereference", "--preserve=mode",
                 "--", str(source), str(target)],
                cwd=output, environment=environment))
            _require(_tree_identity(target) == source_identities[str(source)],
                     "expanded-policy base copy changed")
        observations.append(_run_bounded(
            runner,
            ["/usr/sbin/semodule", "-p", str(semantic_root), "-n", "-X",
             SEMANTIC_BOUNDARY["module_priority"], "-S",
             str(output / SEMANTIC_BOUNDARY["store_path"]), "-i",
             str(output / "symbi_atomic_update.pp")],
            cwd=output, environment=environment))
        policy_files = sorted(semantic_root.glob(
            SEMANTIC_BOUNDARY["policy_glob"]))
        _require(len(policy_files) == 1 and not policy_files[0].is_symlink()
                 and policy_files[0].is_file(),
                 "expanded-policy image is ambiguous")
        evidence = (_bounded_expanded_evidence(
            policy_files[0], runner=runner) if collector is None
                    else collector(policy_files[0]))
        return validate_sesearch_evidence(evidence), observations
    finally:
        shutil.rmtree(semantic_root)


def _publish_payload(work, output):
    """Retain only the four validated artifacts from one private build tree."""
    work = Path(work).absolute()
    output = Path(output).absolute()
    candidate = output / ".payload-candidate"
    candidate.mkdir(mode=0o700)
    source = _open_directory(work)
    target = _open_directory(candidate)
    try:
        for name in sorted(artifact.ARTIFACTS):
            _rename_noreplace(source, name, target, name)
        os.fsync(target)
    finally:
        os.close(target)
        os.close(source)
    identities = artifact.artifact_identities(candidate)
    shutil.rmtree(work)
    output_descriptor = _open_directory(output)
    candidate_descriptor = _open_directory(candidate)
    try:
        for name in sorted(artifact.ARTIFACTS):
            _rename_noreplace(
                candidate_descriptor, name, output_descriptor, name)
        os.fsync(output_descriptor)
        os.rmdir(candidate.name, dir_fd=output_descriptor)
        os.fsync(output_descriptor)
    finally:
        os.close(candidate_descriptor)
        os.close(output_descriptor)
    _require(artifact.artifact_identities(output) == identities,
             "published SELinux payload identity changed")
    return identities


def _query_nevra(command, *, runner=subprocess.run):
    environment = {"LANG": "C.UTF-8", "LC_ALL": "C.UTF-8",
                   "PATH": "/usr/sbin:/usr/bin:/sbin:/bin"}
    if runner is subprocess.run:
        result = _subprocess_bounded(
            command, cwd=None, environment=environment, timeout=30,
            maximum=4096)
    else:
        result = runner(
            command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, timeout=30, check=False, env=environment)
    stdout = result.stdout if isinstance(result.stdout, bytes) else b""
    stderr = result.stderr if isinstance(result.stderr, bytes) else b""
    _require(result.returncode == 0 and not stderr
             and 0 < len(stdout) <= 4096,
             "offline builder tool identity query failed")
    value = stdout.decode("ascii", "strict").strip()
    _require(value and len(value) <= 256 and not any(
        character.isspace() for character in value),
        "offline builder tool identity is invalid")
    return value


def observe_tool_nevras(selection, *, runner=subprocess.run):
    observed = {}
    for name, expected in sorted(selection["tool_nevras"].items()):
        value = _query_nevra(
            ["/usr/bin/rpm", "-q", "--qf", "%{NEVRA}\\n", "--", name],
            runner=runner)
        _require(value == expected,
                 "offline builder package identity changed: " + name)
        observed[name] = value
    for name, path in sorted(SEMANTIC_TOOL_PATHS.items()):
        observed[name] = _query_nevra(
            ["/usr/bin/rpm", "-qf", "--qf", "%{NEVRA}\\n", "--", path],
            runner=runner)
    return observed


def pass_report(pass_name, execution_id, builder_image_id, artifacts, policy,
                selection, tool_nevras):
    _require(pass_name in PASS_NAMES and isinstance(execution_id, str)
             and HEX64.fullmatch(execution_id)
             and isinstance(builder_image_id, str)
             and builder_image_id.startswith("sha256:")
             and HEX64.fullmatch(builder_image_id[7:]),
             "offline build pass identity is invalid")
    checked_policy = validate_sesearch_evidence(policy)
    return {
        "schema": 1,
        "profile": BUILD_PROFILE,
        "pass": pass_name,
        "execution_id": execution_id,
        "builder_image_id": builder_image_id,
        "selection_sha256": hashlib.sha256(
            artifact.canonical_bytes(selection)).hexdigest(),
        "artifacts": copy.deepcopy(artifacts),
        "expanded_policy": checked_policy,
        "tool_nevras": copy.deepcopy(tool_nevras),
        "execution": {
            "uid": 10001, "gid": 10001, "network": "none",
            "limits": copy.deepcopy(artifact.EXPECTED_LIMITS),
        },
        "claims": {
            "build_executed": True,
            "artifacts_produced": True,
            "selected": False,
            "consumable": False,
            "os_qualified": False,
            "release_qualified": False,
        },
    }


def execute_build_pass(root, output, selection, pass_name, *, runner=subprocess.run,
                       policy_deriver=None, euid=None, egid=None,
                       cgroup=None, execution_id=None, builder_image_id=None,
                       tool_observer=None, network_verified=False):
    """Execute only the exact bound commands in an already prepared builder."""
    root = Path(root).resolve(strict=True)
    output = Path(output).absolute()
    checked = artifact.validate_selection(selection, root=root)
    uid = os.geteuid() if euid is None else euid
    gid = os.getegid() if egid is None else egid
    observed_limits = cgroup
    _require(pass_name in PASS_NAMES and uid == checked["build"]["uid"] == 10001
             and gid == checked["build"]["gid"] == 10001
             and observed_limits == checked["build"]["limits"]
             == artifact.EXPECTED_LIMITS
             and network_verified is True
             and isinstance(execution_id, str) and HEX64.fullmatch(execution_id)
             and isinstance(builder_image_id, str)
             and builder_image_id.startswith("sha256:")
             and HEX64.fullmatch(builder_image_id[7:]),
             "offline SELinux build execution boundary changed")
    directory = _open_directory(output)
    try:
        _require(not _names(directory),
                 "offline SELinux build output must start empty")
    finally:
        os.close(directory)
    work = output / ".build-work"
    work.mkdir(mode=0o700)
    observations = []
    tools = (observe_tool_nevras(checked, runner=runner)
             if tool_observer is None else tool_observer(checked))
    _require(isinstance(tools, dict)
             and set(checked["tool_nevras"]).issubset(tools)
             and set(SEMANTIC_TOOL_PATHS).issubset(tools)
             and all(isinstance(value, str) and value
                     and len(value) <= 256
                     and not any(character.isspace() for character in value)
                     for value in tools.values())
             and all(tools[name] == value
                     for name, value in checked["tool_nevras"].items()),
             "offline builder tool observations are incomplete")
    for command in _command_sequence(checked):
        observations.append(_run_bounded(
            runner, command, cwd=work,
            environment=copy.deepcopy(artifact.EXPECTED_ENVIRONMENT)))
    if policy_deriver is None:
        policy, semantic_commands = derive_expanded_policy(
            work, runner=runner)
    else:
        policy, semantic_commands = policy_deriver(work)
    observations.extend(semantic_commands)
    identities = _publish_payload(work, output)
    report = pass_report(
        pass_name, execution_id, builder_image_id, identities, policy,
        checked, tools)
    report["commands"] = observations
    return report


def _validate_command_observations(rows, selection, pass_name):
    build_commands = _command_sequence(selection)
    _require(isinstance(rows, list) and len(rows) == len(build_commands) + 3,
             "offline build command observation count changed")
    for row in rows:
        _require(isinstance(row, dict) and set(row) == {
                     "command", "exit_code", "stdout_sha256", "stderr_sha256"}
                 and isinstance(row["command"], list) and row["command"]
                 and all(isinstance(value, str) and value
                         for value in row["command"])
                 and row["exit_code"] == 0
                 and HEX64.fullmatch(row["stdout_sha256"])
                 and HEX64.fullmatch(row["stderr_sha256"]),
                 "offline build command observation is invalid")
    _require([row["command"] for row in rows[:len(build_commands)]]
             == build_commands,
             "offline build command sequence changed")
    semantic_rows = rows[len(build_commands):]
    work = Path(selection["build"]["working_directories"][
        PASS_NAMES.index(pass_name)]) / "payload/.build-work"
    expected_semantic = []
    for source in SEMANTIC_BOUNDARY["sources"]:
        expected_semantic.append([
            "/usr/bin/cp", "-R", "--no-dereference", "--preserve=mode",
            "--", source["path"],
            str(work / SEMANTIC_BOUNDARY["private_root"] / source["target"]),
        ])
    semantic_root = work / SEMANTIC_BOUNDARY["private_root"]
    expected_semantic.append([
        "/usr/sbin/semodule", "-p", str(semantic_root), "-n", "-X",
        SEMANTIC_BOUNDARY["module_priority"], "-S",
        str(work / SEMANTIC_BOUNDARY["store_path"]), "-i",
        str(work / "symbi_atomic_update.pp"),
    ])
    _require([row["command"] for row in semantic_rows] == expected_semantic,
             "offline semantic command sequence changed")
    return copy.deepcopy(rows)


def _artifact_identities_at(directory):
    """Hash the exact payload inventory through one held directory fd."""
    directory_before = os.fstat(directory)
    _require(stat.S_ISDIR(directory_before.st_mode)
             and _names(directory) == sorted(artifact.ARTIFACTS),
             "offline build payload inventory changed")
    identities = {}
    for name, (mode, maximum, elf) in sorted(artifact.ARTIFACTS.items()):
        observed = os.stat(name, dir_fd=directory, follow_symlinks=False)
        descriptor = os.open(
            name, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC | os.O_NOFOLLOW,
            dir_fd=directory)
        try:
            opened = os.fstat(descriptor)
            _require(_identity(opened) == _identity(observed)
                     and stat.S_ISREG(opened.st_mode)
                     and opened.st_nlink == 1
                     and stat.S_IMODE(opened.st_mode) == mode
                     and 0 < opened.st_size <= maximum,
                     "offline build payload file controls changed")
            prefix = os.pread(descriptor, 4, 0)
            _require(not elf or prefix == b"\x7fELF",
                     "offline build launcher is not an ELF artifact")
            digest, count, hashed = _hash_descriptor(descriptor, maximum)
            _require(_identity(hashed) == _identity(opened)
                     and count == opened.st_size,
                     "offline build payload changed while hashing")
            identities[name] = {
                "bytes": count, "sha256": digest,
                "mode": format(mode, "04o"),
            }
        finally:
            os.close(descriptor)
    _require(len({row["sha256"] for row in identities.values()})
             == len(artifact.ARTIFACTS)
             and _names(directory) == sorted(artifact.ARTIFACTS)
             and _identity(os.fstat(directory)) == _identity(directory_before),
             "offline build payload changed during validation")
    return identities


def _validate_artifact_identities(identities):
    _require(isinstance(identities, dict)
             and set(identities) == set(artifact.ARTIFACTS),
             "offline build artifact inventory changed")
    checked = {}
    for name, (mode, maximum, _elf) in artifact.ARTIFACTS.items():
        row = identities[name]
        _require(isinstance(row, dict)
                 and set(row) == {"bytes", "sha256", "mode"}
                 and type(row["bytes"]) is int
                 and 0 < row["bytes"] <= maximum
                 and isinstance(row["sha256"], str)
                 and HEX64.fullmatch(row["sha256"])
                 and row["sha256"] != "0" * 64
                 and row["mode"] == format(mode, "04o"),
                 "offline build artifact identity changed")
        checked[name] = copy.deepcopy(row)
    _require(len({row["sha256"] for row in checked.values()}) == len(checked),
             "offline build artifact identities are ambiguous")
    return checked


def _validate_pass_report(report, selection, expected_name, identities):
    """Validate a retained pass report without trusting its enclosing archive."""
    required = {
        "schema", "profile", "pass", "execution_id", "builder_image_id",
        "selection_sha256", "artifacts", "expanded_policy", "tool_nevras",
        "execution", "claims", "commands",
    }
    identities = _validate_artifact_identities(identities)
    _require(isinstance(report, dict) and set(report) == required
             and report.get("schema") == 1
             and report.get("profile") == BUILD_PROFILE
             and report.get("pass") == expected_name
             and isinstance(report.get("execution_id"), str)
             and HEX64.fullmatch(report["execution_id"])
             and isinstance(report.get("builder_image_id"), str)
             and report["builder_image_id"].startswith("sha256:")
             and HEX64.fullmatch(report["builder_image_id"][7:])
             and report.get("selection_sha256") == hashlib.sha256(
                 artifact.canonical_bytes(selection)).hexdigest()
             and report.get("artifacts") == identities
             and isinstance(report.get("tool_nevras"), dict)
             and set(selection["tool_nevras"]).issubset(
                 report["tool_nevras"])
             and set(SEMANTIC_TOOL_PATHS).issubset(report["tool_nevras"])
             and all(report["tool_nevras"].get(name) == value
                     for name, value in selection["tool_nevras"].items())
             and report.get("execution") == {
                 "uid": 10001, "gid": 10001, "network": "none",
                 "limits": artifact.EXPECTED_LIMITS,
             }
             and report.get("claims") == {
                 "build_executed": True, "artifacts_produced": True,
                 "selected": False, "consumable": False,
                 "os_qualified": False, "release_qualified": False,
             }, "offline build pass report changed")
    _validate_command_observations(report["commands"], selection, expected_name)
    validate_sesearch_evidence(report["expanded_policy"])
    return copy.deepcopy(report)


def _load_pass(root, directory, selection, expected_name):
    directory = Path(directory).absolute()
    descriptor = _open_directory(directory)
    payload = None
    try:
        directory_before = os.fstat(descriptor)
        _require(_names(descriptor) == ["pass-result.json", "payload"],
                 "offline build pass inventory changed")
        raw, _ = _read_regular_at(
            descriptor, "pass-result.json", MAX_RESULT_BYTES, mode=0o644)
        report = artifact.unique_json(raw)
        _require(raw == artifact.canonical_bytes(report),
                 "offline build pass report is not canonical")
        payload_observed = os.stat(
            "payload", dir_fd=descriptor, follow_symlinks=False)
        payload = os.open(
            "payload", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC
            | os.O_NOFOLLOW, dir_fd=descriptor)
        _require(_identity(os.fstat(payload)) == _identity(payload_observed)
                 and stat.S_IMODE(payload_observed.st_mode) == 0o555,
                 "offline build payload directory changed while opening")
        identities = _artifact_identities_at(payload)
        _require(_names(descriptor) == ["pass-result.json", "payload"]
                 and _identity(os.fstat(descriptor))
                 == _identity(directory_before),
                 "offline build pass changed during validation")
    finally:
        if payload is not None:
            os.close(payload)
        os.close(descriptor)
    return _validate_pass_report(
        report, selection, expected_name, identities), identities


def _host_command_record(command, result):
    stdout = result.stdout if isinstance(result.stdout, bytes) else None
    stderr = result.stderr if isinstance(result.stderr, bytes) else None
    _require(type(result.returncode) is int and stdout is not None
             and stderr is not None and len(stdout) <= MAX_HOST_OUTPUT_BYTES
             and len(stderr) <= MAX_HOST_OUTPUT_BYTES,
             "offline host command observation is invalid")
    return {
        "command": list(command), "exit_code": result.returncode,
        "stdout_bytes": len(stdout), "stderr_bytes": len(stderr),
        "stdout_sha256": hashlib.sha256(stdout).hexdigest(),
        "stderr_sha256": hashlib.sha256(stderr).hexdigest(),
    }


def _digest_record(raw, maximum, label, *, allow_empty=True):
    _require(isinstance(raw, bytes)
             and (allow_empty or raw)
             and len(raw) <= maximum,
             "offline host " + label + " bytes are invalid")
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def _builder_progress_prefix(raw, instructions):
    """Recognize only an exact, ordered prefix of Podman's build steps."""
    if not isinstance(raw, bytes):
        return None
    total = len(instructions)
    markers = {
        ("STEP %d/%d: " % (number, total)).encode("ascii") + instruction:
        number
        for number, instruction in enumerate(instructions, 1)
    }
    observed = []
    for line in raw.splitlines():
        if not line.startswith(b"STEP "):
            continue
        number = markers.get(line)
        if number is None:
            return None
        observed.append(number)
    if not observed:
        return ()
    if observed != list(range(1, observed[-1] + 1)):
        return None
    return tuple(observed)


def _builder_failure_substage(containerfile, stdout, stderr):
    """Reduce transient Podman progress to one fixed non-secret stage."""
    if not all(isinstance(value, bytes)
               for value in (containerfile, stdout, stderr)):
        return "unclassified"
    instructions = containerfile.rstrip(b"\n").splitlines()
    if (len(instructions) != 11
            or not instructions[0].startswith(b"FROM ")
            or instructions[1] != b"USER 0:0"
            or instructions[2] != (
                b"COPY --chown=0:0 --chmod=0400 rpms/ "
                b"/tmp/headless-selinux-rpms/")
            or not instructions[3].startswith(
                b"RUN /usr/bin/rpmkeys --checksig -- ")
            or not instructions[4].startswith(
                b"RUN /usr/bin/rpm -Uvh --replacepkgs -- ")
            or not instructions[5].startswith(
                b"RUN /usr/bin/bash -euo pipefail -c ")
            or instructions[6:] != [
                b"HEALTHCHECK NONE",
                b"USER 10001:10001",
                b"WORKDIR /work",
                b"LABEL org.symbi-os.profile=headless-selinux-build-only",
                b"LABEL org.symbi-os.disposable=true",
            ]):
        return "unclassified"
    prefixes = [
        _builder_progress_prefix(raw, instructions)
        for raw in (stdout, stderr)
    ]
    if any(prefix is None for prefix in prefixes):
        return "unclassified"
    observed = [prefix for prefix in prefixes if prefix]
    if not observed:
        return "engine"
    if len(observed) != 1:
        return "unclassified"
    last = observed[0][-1]
    return {
        3: "copy",
        4: "rpm-signature",
        5: "rpm-install",
        6: "finalize",
    }.get(last, "engine")


def validate_host_command_failure(record):
    """Validate the only persistent form of a failed offline host command."""
    _require(isinstance(record, dict) and set(record) == {
                 "schema", "stage", "failure_code", "exit_code",
                 "builder_substage", "command_sha256", "stdin", "stdout",
                 "stderr",
             }
             and type(record["schema"]) is int and record["schema"] == 2
             and type(record["stage"]) is str
             and record["stage"] in HOST_COMMAND_FAILURE_STAGES
             and (record["builder_substage"] is None
                  or type(record["builder_substage"]) is str
                  and record["builder_substage"]
                  in HOST_BUILDER_FAILURE_SUBSTAGES)
             and type(record["failure_code"]) is str
             and record["failure_code"] in HOST_COMMAND_FAILURE_CODES
             and (record["exit_code"] is None
                  or type(record["exit_code"]) is int)
             and type(record["command_sha256"]) is str
             and HEX64.fullmatch(record["command_sha256"]),
             "offline host command failure record changed")
    if (record["stage"] == "builder-build"
            and record["failure_code"] == "nonzero-exit"):
        _require(record["builder_substage"]
                 in HOST_BUILDER_FAILURE_SUBSTAGES,
                 "offline builder failure substage is missing")
    else:
        _require(record["builder_substage"] is None,
                 "offline host failure claimed a builder substage")
    stdin = record["stdin"]
    _require(stdin is None or isinstance(stdin, dict)
             and set(stdin) == {"bytes", "sha256"}
             and type(stdin["bytes"]) is int
             and 0 < stdin["bytes"] <= MAX_COMMAND_BYTES
             and type(stdin["sha256"]) is str
             and HEX64.fullmatch(stdin["sha256"]),
             "offline host command failure stdin record changed")
    for name in ("stdout", "stderr"):
        stream = record[name]
        _require(isinstance(stream, dict)
                 and set(stream) == {"bytes", "sha256"}
                 and type(stream["bytes"]) is int
                 and 0 <= stream["bytes"] <= MAX_HOST_OUTPUT_BYTES
                 and type(stream["sha256"]) is str
                 and HEX64.fullmatch(stream["sha256"]),
                 "offline host command failure stream record changed")
    if record["failure_code"] == "nonzero-exit":
        _require(type(record["exit_code"]) is int
                 and record["exit_code"] != 0,
                 "offline host nonzero-exit record changed")
    if record["failure_code"] == "stdout-limit":
        _require(record["stdout"]["bytes"] == MAX_HOST_OUTPUT_BYTES,
                 "offline host stdout-limit record changed")
    if record["failure_code"] == "stderr-limit":
        _require(record["stderr"]["bytes"] == MAX_HOST_OUTPUT_BYTES,
                 "offline host stderr-limit record changed")
    return copy.deepcopy(record)


def _host_command_failure(stage, command, stdin_bytes, result, failure_code):
    _require(type(stage) is str and stage in HOST_COMMAND_FAILURE_STAGES
             and isinstance(command, (list, tuple)) and command
             and all(type(value) is str and value for value in command)
             and failure_code in HOST_COMMAND_FAILURE_CODES,
             "offline host command failure input changed")
    stdout = result.stdout if isinstance(result.stdout, bytes) else None
    stderr = result.stderr if isinstance(result.stderr, bytes) else None
    _require(stdout is not None and stderr is not None,
             "offline host command failure streams are invalid")
    record = {
        "schema": 2, "stage": stage,
        "builder_substage": (
            _builder_failure_substage(stdin_bytes, stdout, stderr)
            if stage == "builder-build" and failure_code == "nonzero-exit"
            else None),
        "failure_code": failure_code,
        "exit_code": (result.returncode
                      if type(result.returncode) is int else None),
        "command_sha256": hashlib.sha256(
            artifact.canonical_bytes(list(command))).hexdigest(),
        "stdin": (None if stdin_bytes is None else _digest_record(
            stdin_bytes, MAX_COMMAND_BYTES, "stdin", allow_empty=False)),
        "stdout": _digest_record(
            stdout, MAX_HOST_OUTPUT_BYTES, "stdout"),
        "stderr": _digest_record(
            stderr, MAX_HOST_OUTPUT_BYTES, "stderr"),
    }
    return validate_host_command_failure(record)


def _validate_host_command_record(record, *, success=True):
    _require(isinstance(record, dict) and set(record) == {
                 "command", "exit_code", "stdout_bytes", "stderr_bytes",
                 "stdout_sha256", "stderr_sha256"}
             and isinstance(record["command"], list) and record["command"]
             and all(isinstance(value, str) and value
                     for value in record["command"])
             and type(record["exit_code"]) is int
             and (not success or record["exit_code"] == 0)
             and all(type(record[name]) is int
                     and 0 <= record[name] <= MAX_HOST_OUTPUT_BYTES
                     for name in ("stdout_bytes", "stderr_bytes"))
             and HEX64.fullmatch(record["stdout_sha256"])
             and HEX64.fullmatch(record["stderr_sha256"]),
             "offline host command record changed")
    return copy.deepcopy(record)


def _expect_host_command_record(record, command, *, exit_code=0):
    checked = _validate_host_command_record(record, success=False)
    _require(checked["command"] == list(command)
             and checked["exit_code"] == exit_code,
             "offline host command record is not bound to expected argv")
    return checked


def _require_deadline(deadline, *, reserve=0):
    remaining = deadline - time.monotonic() - reserve
    _require(remaining >= 0,
             "offline host execution exhausted its total deadline")
    return remaining


def _host_run(runner, command, *, stage, cwd, environment, deadline, ceiling,
              stdin_bytes=None, reserve=0, success=True):
    remaining = _require_deadline(deadline, reserve=reserve)
    _require(remaining >= 1, "offline host execution exhausted its deadline")
    timeout = min(ceiling, remaining)
    if runner is None:
        result = _subprocess_bounded(
            command, cwd=cwd, environment=environment, timeout=timeout,
            maximum=MAX_HOST_OUTPUT_BYTES, stdin_bytes=stdin_bytes,
            retain_failure=True)
    else:
        result = runner(
            list(command), cwd=cwd, environment=environment, timeout=timeout,
            maximum=MAX_HOST_OUTPUT_BYTES, stdin_bytes=stdin_bytes)
    bounded_failure = getattr(result, "failure_code", None)
    _require(bounded_failure is None
             or type(bounded_failure) is str
             and bounded_failure in HOST_COMMAND_FAILURE_CODES
             and bounded_failure != "nonzero-exit",
             "offline host bounded failure changed")
    if bounded_failure is not None or success and result.returncode != 0:
        failure_code = bounded_failure or "nonzero-exit"
        failure = _host_command_failure(
            stage, command, stdin_bytes, result, failure_code)
        del command, cwd, environment, stdin_bytes, result
        raise HostCommandFailure(failure) from None
    record = _host_command_record(command, result)
    return result, record


def _normal_image_id(value):
    _require(isinstance(value, str), "offline image identity is invalid")
    normalized = "sha256:" + value.removeprefix("sha256:")
    _require(re.fullmatch(r"sha256:[a-f0-9]{64}", normalized),
             "offline image identity is invalid")
    return normalized


def _normal_container_id(value):
    _require(isinstance(value, str), "offline container identity is invalid")
    normalized = value.strip().removeprefix("sha256:")
    _require(HEX64.fullmatch(normalized),
             "offline container identity is invalid")
    return normalized


def _line_id_inventory(raw, *, images):
    try:
        lines = raw.decode("ascii", "strict").splitlines()
    except UnicodeDecodeError as error:
        raise ValueError("offline engine inventory is not ASCII") from error
    _require(len(lines) <= 32 and len(lines) == len(set(lines)),
             "offline engine inventory is ambiguous")
    values = [(_normal_image_id(value) if images
               else _normal_container_id(value)) for value in lines]
    return sorted(values)


def _json_single(raw, label):
    value = artifact.unique_json(raw)
    _require(isinstance(value, list) and len(value) == 1
             and isinstance(value[0], dict),
             "offline " + label + " inspect output changed")
    return value[0]


def _private_storage_observation(path):
    path = _absolute(path)
    descriptor = _open_directory(path)
    try:
        info = os.fstat(descriptor)
        values = os.fstatvfs(descriptor)
    finally:
        os.close(descriptor)
    capacity = values.f_frsize * values.f_blocks
    free = values.f_frsize * values.f_bavail
    _require(os.path.ismount(path)
             and info.st_uid == os.geteuid()
             and info.st_gid == os.getegid()
             and stat.S_IMODE(info.st_mode) == 0o700
             and MIN_PRIVATE_STORAGE_BYTES <= capacity
             <= MAX_PRIVATE_STORAGE_BYTES
             and MIN_PRIVATE_STORAGE_BYTES <= free <= capacity,
             "offline private storage is not one bounded mounted filesystem")
    return {
        "path": str(path), "device": info.st_dev, "inode": info.st_ino,
        "mode": stat.S_IMODE(info.st_mode), "uid": info.st_uid,
        "gid": info.st_gid,
        "capacity_bytes": capacity, "free_bytes": free,
    }


def _validate_storage_observation(value, path):
    _require(isinstance(value, dict) and set(value) == {
                 "path", "device", "inode", "mode", "uid", "gid",
                 "capacity_bytes", "free_bytes"}
             and value["path"] == str(path)
             and all(type(value[name]) is int and value[name] >= 0
                     for name in ("device", "inode", "mode", "uid", "gid",
                                  "capacity_bytes", "free_bytes"))
             and value["mode"] == 0o700
             and value["uid"] == os.geteuid()
             and value["gid"] == os.getegid()
             and MIN_PRIVATE_STORAGE_BYTES <= value["capacity_bytes"]
             <= MAX_PRIVATE_STORAGE_BYTES
             and 0 <= value["free_bytes"] <= value["capacity_bytes"],
             "offline private storage observation changed")
    return copy.deepcopy(value)


def _directory_device(path):
    descriptor = _open_directory(_absolute(path))
    try:
        return os.fstat(descriptor).st_dev
    finally:
        os.close(descriptor)


def _require_capped_storage_paths(storage, workspace, observation):
    storage = _absolute(storage)
    workspace = _absolute(workspace)
    try:
        workspace.relative_to(storage)
    except ValueError as error:
        raise ValueError(
            "offline build workspace is outside private storage") from error
    _require(workspace == storage / "workspace",
             "offline build workspace is not the reserved private path")
    storage_descriptor = _open_directory(storage)
    try:
        storage_info = os.fstat(storage_descriptor)
        _require(
            (storage_info.st_dev, storage_info.st_ino,
             stat.S_IMODE(storage_info.st_mode), storage_info.st_uid,
             storage_info.st_gid)
            == tuple(observation[name] for name in (
                "device", "inode", "mode", "uid", "gid"))
            and storage_info.st_uid == os.geteuid()
            and storage_info.st_gid == os.getegid()
            and stat.S_IMODE(storage_info.st_mode) == 0o700,
            "offline private storage controls changed")
    finally:
        os.close(storage_descriptor)
    expected_device = observation["device"]
    for path, label in [
            (storage / "root", "root"), (storage / "run", "run"),
            (storage / "tmp", "tmp"), (workspace, "workspace")]:
        descriptor = _open_directory(path)
        try:
            info = os.fstat(descriptor)
            _require(info.st_dev == expected_device and not os.path.ismount(path),
                     "offline private " + label
                     + " directory escaped the bounded filesystem")
            if label == "workspace":
                _require(info.st_uid == os.geteuid()
                         and info.st_gid == os.getegid()
                         and stat.S_IMODE(info.st_mode) == 0o700,
                         "offline build workspace controls changed")
        finally:
            os.close(descriptor)


def _private_engine_paths(storage):
    storage = _absolute(storage)
    return {
        "graph_root": storage / "root",
        "run_root": storage / "run",
        "image_copy_tmp": storage / "tmp",
        "libpod_tmp": storage / "tmp/libpod",
        "static_dir": storage / "root/libpod",
        "volume_path": storage / "root/volumes",
        "home": storage / "home",
        "config_home": storage / "config",
        "data_home": storage / "data",
        "cache_home": storage / "cache",
        "xdg_runtime": storage / "xdg-runtime",
        "hooks": storage / "hooks",
        "auth": storage / "auth.json",
        "storage_config": storage / "storage.conf",
        "containers_conf": storage / "containers.conf",
        "default_mounts": storage / "mounts.conf",
    }


def _toml_string(value):
    return json.dumps(str(value), ensure_ascii=True)


def _private_config_bytes(storage):
    paths = _private_engine_paths(storage)
    storage_config = (
        "[storage]\n"
        "driver = \"overlay\"\n"
        "runroot = " + _toml_string(paths["run_root"]) + "\n"
        "graphroot = " + _toml_string(paths["graph_root"]) + "\n"
        "imagestore = \"\"\n"
        "transient_store = false\n\n"
        "[storage.options]\n"
        "additionalimagestores = []\n"
    ).encode("utf-8")
    containers_conf = (
        "[engine]\n"
        "events_logger = \"none\"\n"
        "image_copy_tmp_dir = "
        + _toml_string(paths["image_copy_tmp"]) + "\n"
        "static_dir = " + _toml_string(paths["static_dir"]) + "\n"
        "tmp_dir = " + _toml_string(paths["libpod_tmp"]) + "\n"
        "volume_path = " + _toml_string(paths["volume_path"]) + "\n"
    ).encode("utf-8")
    return {
        "auth": b'{"auths": {}}\n',
        "storage_config": storage_config,
        "containers_conf": containers_conf,
        "default_mounts": b"",
    }


def _directory_receipt(path, expected_device):
    descriptor = _open_directory(path)
    try:
        info = os.fstat(descriptor)
        _require(info.st_dev == expected_device
                 and info.st_uid == os.geteuid()
                 and info.st_gid == os.getegid()
                 and stat.S_IMODE(info.st_mode) == 0o700
                 and not os.path.ismount(path),
                 "offline private engine directory controls changed")
        return {
            "path": str(path), "device": info.st_dev, "inode": info.st_ino,
            "mode": stat.S_IMODE(info.st_mode), "uid": info.st_uid,
            "gid": info.st_gid,
        }
    finally:
        os.close(descriptor)


def _ensure_private_directory(storage_fd, storage, relative, expected_device):
    relative = Path(relative)
    _require(not relative.is_absolute() and relative.parts
             and all(value not in ("", ".", "..") and "/" not in value
                     for value in relative.parts),
             "offline private engine directory path is unsafe")
    descriptor = os.dup(storage_fd)
    walked = []
    try:
        for component in relative.parts:
            walked.append(component)
            try:
                os.mkdir(component, 0o700, dir_fd=descriptor)
                os.fsync(descriptor)
            except FileExistsError:
                pass
            observed = os.stat(
                component, dir_fd=descriptor, follow_symlinks=False)
            child = os.open(
                component,
                os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW,
                dir_fd=descriptor)
            opened = os.fstat(child)
            try:
                _require(_identity(opened) == _identity(observed)
                         and stat.S_ISDIR(opened.st_mode)
                         and opened.st_dev == expected_device
                         and opened.st_uid == os.geteuid()
                         and opened.st_gid == os.getegid()
                         and not os.path.ismount(storage.joinpath(*walked)),
                         "offline private engine directory escaped its store")
                os.fchmod(child, 0o700)
                controlled = os.fstat(child)
                _require(stat.S_IMODE(controlled.st_mode) == 0o700,
                         "offline private engine directory mode changed")
            except BaseException:
                os.close(child)
                raise
            os.close(descriptor)
            descriptor = child
        return descriptor
    except BaseException:
        os.close(descriptor)
        raise


def _private_file_receipt(path, raw, expected_device):
    path = _absolute(path)
    parent = _open_directory(path.parent)
    descriptor = None
    try:
        observed = os.stat(path.name, dir_fd=parent, follow_symlinks=False)
        descriptor = os.open(
            path.name, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC
            | os.O_NOFOLLOW, dir_fd=parent)
        opened = os.fstat(descriptor)
        _require(_identity(opened) == _identity(observed)
                 and stat.S_ISREG(opened.st_mode) and opened.st_nlink == 1
                 and opened.st_dev == expected_device
                 and opened.st_uid == os.geteuid()
                 and opened.st_gid == os.getegid()
                 and stat.S_IMODE(opened.st_mode) == 0o600
                 and opened.st_size == len(raw),
                 "offline private engine configuration controls changed")
        content = bytearray()
        while len(content) <= len(raw):
            chunk = os.read(descriptor, len(raw) + 1 - len(content))
            if not chunk:
                break
            content.extend(chunk)
        _require(bytes(content) == raw
                 and _identity(os.fstat(descriptor)) == _identity(opened),
                 "offline private engine configuration bytes changed")
        return {
            "path": str(path), "device": opened.st_dev,
            "inode": opened.st_ino, "mode": stat.S_IMODE(opened.st_mode),
            "uid": opened.st_uid, "gid": opened.st_gid,
            "links": opened.st_nlink, "bytes": opened.st_size,
            "sha256": hashlib.sha256(raw).hexdigest(),
        }
    finally:
        if descriptor is not None:
            os.close(descriptor)
        os.close(parent)


def _ensure_private_file(storage_fd, storage, name, raw, expected_device):
    _require(name not in ("", ".", "..") and "/" not in name
             and isinstance(raw, bytes) and len(raw) <= MAX_RESULT_BYTES,
             "offline private engine configuration is invalid")
    descriptor = None
    created = False
    try:
        try:
            descriptor = os.open(
                name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC
                | os.O_NOFOLLOW, 0o600, dir_fd=storage_fd)
            created = True
            view = memoryview(raw)
            while view:
                written = os.write(descriptor, view)
                _require(written > 0,
                         "offline private engine configuration made no progress")
                view = view[written:]
            os.fchmod(descriptor, 0o600)
            os.fsync(descriptor)
            os.fsync(storage_fd)
        except FileExistsError:
            pass
    except BaseException:
        if descriptor is not None:
            os.close(descriptor)
            descriptor = None
        if created:
            os.unlink(name, dir_fd=storage_fd)
            os.fsync(storage_fd)
        raise
    finally:
        if descriptor is not None:
            os.close(descriptor)
    return _private_file_receipt(storage / name, raw, expected_device)


def _prepare_private_engine(storage, observation, workspace):
    storage = _absolute(storage)
    workspace = _absolute(workspace)
    _require_capped_storage_paths(storage, workspace, observation)
    _require(len(os.fsencode(storage / "run")) <= 80,
             "offline private engine runroot path is too long")
    storage_fd = _open_directory(storage)
    directory_descriptors = []
    try:
        storage_info = os.fstat(storage_fd)
        _require(
            (storage_info.st_dev, storage_info.st_ino,
             stat.S_IMODE(storage_info.st_mode), storage_info.st_uid,
             storage_info.st_gid)
            == tuple(observation[name] for name in (
                "device", "inode", "mode", "uid", "gid")),
                 "offline private engine storage identity changed")
        relative_directories = {
            "graph_root": "root", "run_root": "run",
            "image_copy_tmp": "tmp", "libpod_tmp": "tmp/libpod",
            "static_dir": "root/libpod", "volume_path": "root/volumes",
            "home": "home", "config_home": "config",
            "data_home": "data", "cache_home": "cache",
            "xdg_runtime": "xdg-runtime", "hooks": "hooks",
        }
        for relative in relative_directories.values():
            directory_descriptors.append(_ensure_private_directory(
                storage_fd, storage, relative, observation["device"]))
        paths = _private_engine_paths(storage)
        for name in ("home", "config_home", "data_home", "cache_home",
                     "xdg_runtime", "hooks"):
            descriptor = _open_directory(paths[name])
            try:
                _require(not _names(descriptor),
                         "offline private engine isolation directory is not empty")
            finally:
                os.close(descriptor)
        files = {}
        for name, raw in _private_config_bytes(storage).items():
            files[name] = _ensure_private_file(
                storage_fd, storage, paths[name].name, raw,
                observation["device"])
        directories = {
            name: _directory_receipt(paths[name], observation["device"])
            for name in relative_directories
        }
        directories["workspace"] = _directory_receipt(
            workspace, observation["device"])
        _require(len({(row["device"], row["inode"])
                      for row in directories.values()}) == len(directories),
                 "offline private engine directory identities overlap")
        return {"directories": directories, "files": files}
    finally:
        for descriptor in directory_descriptors:
            os.close(descriptor)
        os.close(storage_fd)


def _revalidate_private_engine(setup, storage, observation, workspace):
    storage = _absolute(storage)
    workspace = _absolute(workspace)
    _require_capped_storage_paths(storage, workspace, observation)
    _require(isinstance(setup, dict) and set(setup) == {
                 "directories", "files"},
             "offline private engine setup receipt changed")
    paths = _private_engine_paths(storage)
    expected_directories = {
        name: paths[name] for name in (
            "graph_root", "run_root", "image_copy_tmp", "libpod_tmp",
            "static_dir", "volume_path", "home", "config_home",
            "data_home", "cache_home", "xdg_runtime", "hooks")
    }
    expected_directories["workspace"] = workspace
    _require(set(setup["directories"]) == set(expected_directories),
             "offline private engine directory receipt changed")
    for name, path in expected_directories.items():
        _require(_directory_receipt(path, observation["device"])
                 == setup["directories"][name],
                 "offline private engine directory identity changed")
    _require(len({(row["device"], row["inode"])
                  for row in setup["directories"].values()})
             == len(setup["directories"]),
             "offline private engine directory identities overlap")
    hooks = _open_directory(paths["hooks"])
    try:
        _require(not _names(hooks),
                 "offline private engine hooks directory is not empty")
    finally:
        os.close(hooks)
    expected_files = _private_config_bytes(storage)
    _require(set(setup["files"]) == set(expected_files),
             "offline private engine file receipt changed")
    for name, raw in expected_files.items():
        _require(_private_file_receipt(
            paths[name], raw, observation["device"]) == setup["files"][name],
            "offline private engine configuration identity changed")
    return copy.deepcopy(setup)


def _private_engine_args(storage, engine, runtime=None):
    storage = _absolute(storage)
    paths = _private_engine_paths(storage)
    command = _engine_command(engine)
    if runtime is not None:
        runtime = str(_absolute(runtime))
        command = [command[0], "--runtime=" + runtime, *command[1:]]
    return [
        *command, "--cgroup-manager=cgroupfs", "--events-backend=none",
        "--root", str(paths["graph_root"]),
        "--runroot", str(paths["run_root"]),
        "--tmpdir", str(paths["libpod_tmp"]),
        "--volumepath", str(paths["volume_path"]),
        "--hooks-dir", str(paths["hooks"]),
        "--default-mounts-file", str(paths["default_mounts"]),
    ]


def _private_engine(storage, engine, observation, workspace, runtime=None):
    storage = _absolute(storage)
    _require(_engine_command(engine) == ["/usr/bin/podman"],
             "offline private engine executable changed")
    _require_capped_storage_paths(storage, workspace, observation)
    _require(len(os.fsencode(storage / "run")) <= 80,
             "offline private engine runroot path is too long")
    return _private_engine_args(storage, engine, runtime=runtime)


def _host_environment(storage):
    paths = _private_engine_paths(storage)
    return {
        "HOME": str(paths["home"]),
        "XDG_CONFIG_HOME": str(paths["config_home"]),
        "XDG_DATA_HOME": str(paths["data_home"]),
        "XDG_CACHE_HOME": str(paths["cache_home"]),
        "XDG_RUNTIME_DIR": str(paths["xdg_runtime"]),
        "TMPDIR": str(paths["image_copy_tmp"]),
        "CONTAINERS_CONF": str(paths["containers_conf"]),
        "CONTAINERS_STORAGE_CONF": str(paths["storage_config"]),
        "REGISTRY_AUTH_FILE": str(paths["auth"]),
        "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8",
        "PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "TZ": "UTC",
    }


def _host_executable_identity(path):
    requested = _absolute(path)
    resolved = requested.resolve(strict=True)
    descriptor, opened = _open_regular(resolved, MAX_HOST_EXECUTABLE_BYTES)
    try:
        value, count, hashed = _hash_descriptor(
            descriptor, MAX_HOST_EXECUTABLE_BYTES)
        _require(_identity(hashed) == _identity(opened)
                 and stat.S_IMODE(opened.st_mode) & 0o111
                 and os.access(resolved, os.X_OK),
                 "offline host executable controls changed")
        return {
            "requested": str(requested), "path": str(resolved),
            "device": opened.st_dev, "inode": opened.st_ino,
            "mode": stat.S_IMODE(opened.st_mode), "uid": opened.st_uid,
            "gid": opened.st_gid, "links": opened.st_nlink,
            "bytes": count, "sha256": value,
        }
    finally:
        os.close(descriptor)


def _validate_engine_info(info, storage):
    paths = _private_engine_paths(storage)
    try:
        store = info["store"]
        host = info["host"]
        runtime = host["ociRuntime"]
        expected = {
            "graphRoot": paths["graph_root"],
            "runRoot": paths["run_root"],
            "imageCopyTmpDir": paths["image_copy_tmp"],
            "volumePath": paths["volume_path"],
            "configFile": paths["storage_config"],
        }
        image_store = store["imageStore"]
        container_store = store["containerStore"]
        _require(isinstance(info, dict) and isinstance(store, dict)
                 and isinstance(host, dict) and isinstance(runtime, dict)
                 and store.get("graphDriverName") == "overlay"
                 and store.get("transientStore") is False
                 and all(store.get(name) == str(path)
                         for name, path in expected.items())
                 and isinstance(image_store, dict)
                 and type(image_store.get("number")) is int
                 and image_store["number"] == 1
                 and ("path" not in image_store
                      or image_store["path"] == str(paths["graph_root"]))
                 and isinstance(container_store, dict)
                 and type(container_store.get("number")) is int
                 and container_store["number"] == 0
                 and host.get("eventLogger") == "none"
                 and host.get("serviceIsRemote") is False
                 and isinstance(runtime.get("path"), str)
                 and Path(runtime["path"]).is_absolute(),
                 "offline Podman info escaped the private engine contract")
        for name in ("additionalImageStores", "additionalimagestores"):
            _require(name not in store or store[name] == [],
                     "offline Podman info enabled an additional image store")
        return {
            "graph_driver": "overlay", "transient_store": False,
            **{name: str(path) for name, path in expected.items()},
            "container_count": 0, "image_count": 1,
            "event_logger": "none", "service_is_remote": False,
            "runtime_reported": copy.deepcopy(runtime),
        }
    except (KeyError, TypeError, AttributeError) as error:
        raise ValueError("malformed offline Podman info output") from error


def _engine_context(runner, storage, engine_base, setup, observation,
                    workspace, *, cwd, environment, deadline):
    _revalidate_private_engine(
        setup, storage, observation, workspace)
    unpinned = _private_engine(
        storage, engine_base, observation, workspace)
    info_result, info_record = _host_run(
        runner, [*unpinned, "info", "--format=json"],
        stage="engine-identity", cwd=cwd,
        environment=environment, deadline=deadline, ceiling=30,
        reserve=HOST_CLEANUP_RESERVE)
    info = artifact.unique_json(info_result.stdout)
    normalized = _validate_engine_info(info, storage)
    runtime = _host_executable_identity(
        normalized["runtime_reported"]["path"])
    version_result, version_record = _host_run(
        runner, [runtime["path"], "--version"], stage="engine-identity",
        cwd=cwd,
        environment=environment, deadline=deadline, ceiling=30,
        reserve=HOST_CLEANUP_RESERVE)
    _require(version_result.stdout or version_result.stderr,
             "offline OCI runtime version output is empty")
    _require(_host_executable_identity(runtime["requested"]) == runtime,
             "offline OCI runtime identity changed")
    _revalidate_private_engine(
        setup, storage, observation, workspace)
    pinned = _private_engine(
        storage, engine_base, observation, workspace,
        runtime=runtime["path"])
    return {
        "engine": pinned, "environment": copy.deepcopy(environment),
        "layout": copy.deepcopy(setup),
        "podman_info": {"record": info_record, "observation": normalized},
        "runtime": {**runtime, "version": version_record},
    }


def _validate_setup_receipt(setup, storage):
    paths = _private_engine_paths(storage)
    directory_names = {
        "graph_root", "run_root", "image_copy_tmp", "libpod_tmp",
        "static_dir", "volume_path", "home", "config_home", "data_home",
        "cache_home", "xdg_runtime", "hooks", "workspace",
    }
    _require(isinstance(setup, dict) and set(setup) == {
                 "directories", "files"}
             and isinstance(setup["directories"], dict)
             and set(setup["directories"]) == directory_names
             and isinstance(setup["files"], dict),
             "offline private engine layout receipt changed")
    for name, row in setup["directories"].items():
        _require(isinstance(row, dict),
                 "offline private engine directory receipt changed")
        expected_path = (storage / "workspace" if name == "workspace"
                         else paths[name])
        _require(set(row) == {
                     "path", "device", "inode", "mode", "uid", "gid"}
                 and Path(row["path"]).is_absolute()
                 and Path(row["path"]) == expected_path
                 and all(type(row[field]) is int and row[field] >= 0
                         for field in ("device", "inode", "uid", "gid"))
                 and row["mode"] == 0o700,
                 "offline private engine directory receipt changed")
        if name != "workspace":
            _require(row["path"] == str(paths[name]),
                     "offline private engine directory path changed")
    anchor = setup["directories"]["graph_root"]
    _require(all(
        row["device"] == anchor["device"]
        and row["uid"] == anchor["uid"] and row["gid"] == anchor["gid"]
        for row in setup["directories"].values()),
        "offline private engine directory ownership changed")
    _require(len({(row["device"], row["inode"])
                  for row in setup["directories"].values()})
             == len(setup["directories"]),
             "offline private engine directory identities overlap")
    expected_files = _private_config_bytes(storage)
    _require(set(setup["files"]) == set(expected_files),
             "offline private engine file receipt changed")
    for name, raw in expected_files.items():
        row = setup["files"][name]
        _require(isinstance(row, dict) and set(row) == {
                     "path", "device", "inode", "mode", "uid", "gid",
                     "links", "bytes", "sha256"}
                 and row["path"] == str(paths[name])
                 and all(type(row[field]) is int and row[field] >= 0
                         for field in ("device", "inode", "uid", "gid"))
                 and row["mode"] == 0o600
                 and type(row["links"]) is int and row["links"] == 1
                 and type(row["bytes"]) is int and row["bytes"] == len(raw)
                 and row["sha256"] == hashlib.sha256(raw).hexdigest(),
                 "offline private engine file receipt changed")
        _require(row["device"] == anchor["device"]
                 and row["uid"] == anchor["uid"]
                 and row["gid"] == anchor["gid"],
                 "offline private engine file ownership changed")
    return copy.deepcopy(setup)


def _validate_engine_context(value, storage, engine_base, workspace):
    _require(isinstance(value, dict) and set(value) == {
                 "engine", "environment", "layout", "podman_info", "runtime"}
             and value["environment"] == _host_environment(storage),
             "offline private engine context changed")
    setup = _validate_setup_receipt(value["layout"], storage)
    _require(setup["directories"]["workspace"]["path"] == str(workspace),
             "offline private engine workspace receipt changed")
    runtime = value["runtime"]
    identity_fields = {
        "requested", "path", "device", "inode", "mode", "uid", "gid",
        "links", "bytes", "sha256", "version",
    }
    _require(isinstance(runtime, dict) and set(runtime) == identity_fields
             and Path(runtime.get("requested", "")).is_absolute()
             and Path(runtime.get("path", "")).is_absolute()
             and all(type(runtime[name]) is int and runtime[name] >= 0
                     for name in ("device", "inode", "uid", "gid"))
             and type(runtime.get("mode")) is int
             and runtime["mode"] & 0o111
             and type(runtime.get("links")) is int
             and runtime["links"] == 1
             and type(runtime.get("bytes")) is int
             and 0 < runtime["bytes"] <= MAX_HOST_EXECUTABLE_BYTES
             and isinstance(runtime.get("sha256"), str)
             and HEX64.fullmatch(runtime["sha256"]),
             "offline OCI runtime receipt changed")
    _expect_host_command_record(
        runtime["version"], [runtime["path"], "--version"])
    _require(runtime["version"]["stdout_bytes"]
             + runtime["version"]["stderr_bytes"] > 0,
             "offline OCI runtime version output is empty")
    unpinned = _private_engine_args(storage, engine_base)
    pinned = _private_engine_args(
        storage, engine_base, runtime=runtime["path"])
    _require(value["engine"] == pinned,
             "offline pinned private engine argv changed")
    podman_info = value["podman_info"]
    _require(isinstance(podman_info, dict) and set(podman_info) == {
                 "record", "observation"},
             "offline Podman info receipt changed")
    _expect_host_command_record(
        podman_info["record"], [*unpinned, "info", "--format=json"])
    observation = podman_info["observation"]
    paths = _private_engine_paths(storage)
    expected_observation = {
        "graph_driver": "overlay", "transient_store": False,
        "graphRoot": str(paths["graph_root"]),
        "runRoot": str(paths["run_root"]),
        "imageCopyTmpDir": str(paths["image_copy_tmp"]),
        "volumePath": str(paths["volume_path"]),
        "configFile": str(paths["storage_config"]),
        "container_count": 0, "image_count": 1,
        "event_logger": "none", "service_is_remote": False,
    }
    _require(isinstance(observation, dict)
             and set(observation) == {
                 *expected_observation, "runtime_reported"}
             and all(observation[name] == expected
                     for name, expected in expected_observation.items())
             and isinstance(observation["runtime_reported"], dict)
             and observation["runtime_reported"].get("path")
             == runtime["requested"],
             "offline Podman info observation changed")
    return copy.deepcopy(value)


def _inventory_commands(engine):
    return [
        [*engine, "ps", "--all", "--external", "--quiet", "--no-trunc"],
        [*engine, "image", "ls", "--all", "--quiet", "--no-trunc"],
    ]


def _engine_inventory(runner, engine, *, cwd, environment, deadline,
                      reserve=0):
    commands = _inventory_commands(engine)
    containers_result, containers_record = _host_run(
        runner, commands[0], stage="image-inventory",
        cwd=cwd, environment=environment, deadline=deadline, ceiling=30,
        reserve=reserve)
    images_result, images_record = _host_run(
        runner, commands[1], stage="image-inventory",
        cwd=cwd, environment=environment, deadline=deadline, ceiling=30,
        reserve=reserve)
    return {
        "containers": _line_id_inventory(
            containers_result.stdout, images=False),
        "images": _line_id_inventory(images_result.stdout, images=True),
        "records": [containers_record, images_record],
    }


def _validate_base_inspect(row, reference):
    image_id = _normal_image_id(row.get("Id", row.get("ID", "")))
    digest = reference.split("@", 1)[1]
    repo_digests = row.get("RepoDigests", [])
    _require(isinstance(repo_digests, list)
             and all(isinstance(value, str) for value in repo_digests)
             and (reference in repo_digests or row.get("Digest") == digest),
             "offline private store does not contain the selected base")
    return image_id


def _validate_builder_inspect(row, reference, base_image_id):
    image_id = _normal_image_id(row.get("Id", row.get("ID", "")))
    config = row.get("Config")
    tags = row.get("RepoTags", [])
    _require(image_id != base_image_id and isinstance(config, dict)
             and isinstance(tags, list) and reference in tags
             and config.get("User") == "10001:10001"
             and isinstance(config.get("Labels"), dict)
             and config["Labels"].get("org.symbi-os.profile")
             == "headless-selinux-build-only"
             and config["Labels"].get("org.symbi-os.disposable") == "true"
             and "Healthcheck" not in config
             and row.get("Healthcheck") == {"Test": ["NONE"]},
             "offline disposable builder inspect changed")
    parent = row.get("Parent", "")
    _require(parent in ("", base_image_id, base_image_id.removeprefix("sha256:")),
             "offline disposable builder parent changed")
    return image_id


def _container_observation(row, *, container_id, container_name, pass_name,
                           builder_image_id, execution_id, root, intake,
                           output, finished):
    observed_id = _normal_container_id(row.get("Id", row.get("ID", "")))
    config = row.get("Config")
    host = row.get("HostConfig")
    state = row.get("State")
    mounts = row.get("Mounts")
    _require(isinstance(config, dict) and isinstance(host, dict)
             and isinstance(state, dict) and isinstance(mounts, list),
             "offline pass container inspect changed")
    expected_command = [
        "-m", "image.headless.selinux_artifact_build",
        "--execute-pass", pass_name]
    expected_process = {
        "path": "/usr/bin/python3",
        "args": expected_command,
        "entrypoint": ["/usr/bin/python3"],
        "command": expected_command,
    }
    security_options = host.get("SecurityOpt")
    _require(isinstance(security_options, list)
             and set(security_options) in (
                 {"no-new-privileges", "label=disable"},
                 {"no-new-privileges=true", "label=disable"})
             and len(security_options) == 2,
             "offline pass security options changed")
    cap_drop = host.get("CapDrop")
    _require(isinstance(cap_drop, list) and cap_drop
             and all(isinstance(value, str) and value
                     for value in cap_drop)
             and len(cap_drop) == len(set(cap_drop))
             and host.get("CapAdd") in (None, [])
             and "EffectiveCaps" in row
             and row["EffectiveCaps"] in (None, [])
             and "BoundingCaps" in row
             and row["BoundingCaps"] in (None, []),
             "offline pass capability controls changed")
    log_config = host.get("LogConfig")
    _require(isinstance(log_config, dict)
             and set(log_config) == {"Type", "Config", "Path", "Tag", "Size"}
             and log_config["Type"] == "none"
             and log_config["Config"] in (None, {})
             and log_config["Path"] == ""
             and log_config["Tag"] == ""
             and log_config["Size"] == "0B",
             "offline pass logging controls changed")
    tmpfs = host.get("Tmpfs")
    _require(isinstance(tmpfs, dict) and set(tmpfs) == {"/tmp"}
             and set(tmpfs["/tmp"].split(",")) == {
                 "rw", "nosuid", "nodev", "noexec", "size=16777216",
                 "mode=1777", "rprivate", "tmpcopyup"},
             "offline pass scratch mount changed")
    _require(config.get("Healthcheck") == {"Test": ["NONE"]}
             and "Health" not in state,
             "offline pass healthcheck controls changed")
    _require(observed_id == container_id
             and row.get("Name", "").removeprefix("/") == container_name
             and _normal_image_id(row.get("Image", "")) == builder_image_id
             and config.get("User") == "10001:10001"
             and config.get("WorkingDir") == "/work/" + pass_name
             and row.get("Path") == expected_process["path"]
             and row.get("Args") == expected_process["args"]
             and config.get("Entrypoint") == expected_process["entrypoint"]
             and config.get("Cmd") == expected_process["command"]
             and set(config.get("Env", [])) >= {
                 "PYTHONPATH=/repository",
                 "SYMBI_BUILDER_IMAGE_ID=" + builder_image_id,
                 "SYMBI_BUILD_EXECUTION_ID=" + execution_id,
             }
             and host.get("NetworkMode") == "none"
             and host.get("PidMode") == "private"
             and host.get("IpcMode") == "private"
             and host.get("UTSMode") == "private"
             and host.get("Privileged") is False
             and host.get("ReadonlyRootfs") is True
             and host.get("Memory") == 1073741824
             and host.get("MemorySwap") == 1073741824
             and host.get("PidsLimit") == 64,
             "offline pass container inspect changed")
    nano = host.get("NanoCpus", 0)
    quota = host.get("CpuQuota", 0)
    period = host.get("CpuPeriod", 0)
    _require(nano == 1000000000
             or nano in (0, None) and quota == 100000 and period == 100000,
             "offline pass CPU ceiling changed")
    expected_mounts = {
        ("bind", str(root), "/repository", False),
        ("bind", str(intake), "/inputs/packages", False),
        ("bind", str(root / "image/atomic/selinux"),
         "/inputs/selinux", False),
        ("bind", str(output), "/work/" + pass_name, True),
    }
    actual_mounts = set()
    bind_mount_count = 0
    scratch_mounts = []
    for value in mounts:
        _require(isinstance(value, dict),
                 "offline pass container mount entry changed")
        mount_type = value.get("Type")
        if value.get("Destination") == "/tmp" and mount_type == "tmpfs":
            _require(value.get("RW") is True,
                     "offline pass scratch mount is not writable")
            scratch_mounts.append(value)
            continue
        bind_mount_count += 1
        actual_mounts.add((
            mount_type, value.get("Source"), value.get("Destination"),
            value.get("RW")))
    _require(actual_mounts == expected_mounts and bind_mount_count == 4
             and len(scratch_mounts) <= 1,
             "offline pass container mounts changed")
    if finished:
        _require(state.get("Status") == "exited"
                 and state.get("ExitCode") == 0
                 and state.get("OOMKilled") is False,
                 "offline pass container did not exit cleanly")
    else:
        _require(state.get("Status") in ("created", "configured")
                 and state.get("OOMKilled") is False,
                 "offline pass container did not start in a created state")
    return {
        "container_id": container_id, "container_name": container_name,
        "builder_image_id": builder_image_id,
        "effective_process": copy.deepcopy(expected_process),
        "user": "10001:10001", "working_directory": "/work/" + pass_name,
        "network": "none", "read_only": True, "cpu_count": 1,
        "pid_namespace": "private", "ipc_namespace": "private",
        "uts_namespace": "private", "privileged": False,
        "capabilities": "none", "no_new_privileges": True,
        "selinux_labeling": "disabled", "log_driver": "none",
        "healthcheck": "disabled",
        "tmpfs_bytes": 16777216,
        "memory_bytes": 1073741824, "memory_swap_bytes": 1073741824,
        "pids_limit": 64, "oom_killed": False,
        "exit_code": 0 if finished else None,
    }


def _pass_result_digest(directory):
    descriptor = _open_directory(Path(directory).absolute())
    try:
        _, value = _read_regular_at(
            descriptor, "pass-result.json", MAX_RESULT_BYTES, mode=0o644,
            capture=False)
        return value
    finally:
        os.close(descriptor)


def _validate_builder_receipt(root, receipt, selection):
    required = {
        "schema", "profile", "selection_sha256", "base_reference",
        "base_image_id", "builder_reference", "builder_image_id",
        "containerfile_sha256", "base_inspect", "build", "builder_inspect",
        "builder_absent", "engine_base", "workspace", "selected_intake",
        "engine_context", "storage", "cleanup",
    }
    selection_hash = hashlib.sha256(
        artifact.canonical_bytes(selection)).hexdigest()
    _require(isinstance(receipt, dict) and set(receipt) == required
             and receipt.get("schema") == 1
             and receipt.get("profile") == BUILDER_RECEIPT_PROFILE
             and receipt.get("selection_sha256") == selection_hash
             and receipt.get("base_reference") == selection["base"]["child"]
             and isinstance(receipt.get("base_image_id"), str)
             and re.fullmatch(r"sha256:[a-f0-9]{64}",
                              receipt["base_image_id"])
             and receipt.get("builder_reference")
             == builder_reference(selection)
             and isinstance(receipt.get("builder_image_id"), str)
             and re.fullmatch(r"sha256:[a-f0-9]{64}",
                              receipt["builder_image_id"])
             and receipt["builder_image_id"] != receipt["base_image_id"]
             and receipt.get("containerfile_sha256") == hashlib.sha256(
                 builder_containerfile(
                     selection, package_inputs.load_lock(root))).hexdigest(),
             "offline builder receipt binding changed")
    storage = receipt["storage"]
    _require(isinstance(storage, dict) and set(storage) == {
                 "path", "initial_observation", "capacity_bytes",
                 "repository_device", "free_before_bytes",
                 "minimum_free_bytes", "sampled_maximum_used_bytes",
                 "initial_images", "final_images", "inventory_records"}
             and isinstance(storage["path"], str)
             and Path(storage["path"]).is_absolute()
             and isinstance(storage["initial_observation"], dict)
             and set(storage["initial_observation"]) == {
                 "path", "device", "inode", "mode", "uid", "gid",
                 "capacity_bytes", "free_bytes"}
             and storage["initial_observation"]["path"] == storage["path"]
             and all(type(storage["initial_observation"][name]) is int
                     and storage["initial_observation"][name] >= 0
                     for name in ("device", "inode", "mode", "uid", "gid",
                                  "capacity_bytes", "free_bytes"))
             and storage["initial_observation"]["mode"] == 0o700
             and storage["initial_observation"]["capacity_bytes"]
             == storage["capacity_bytes"]
             and storage["initial_observation"]["free_bytes"]
             == storage["free_before_bytes"]
             and type(storage["repository_device"]) is int
             and storage["repository_device"] >= 0
             and storage["repository_device"]
             != storage["initial_observation"]["device"]
             and MIN_PRIVATE_STORAGE_BYTES <= storage["capacity_bytes"]
             <= MAX_PRIVATE_STORAGE_BYTES
             and MIN_PRIVATE_STORAGE_BYTES <= storage["free_before_bytes"]
             <= storage["capacity_bytes"]
             and 0 <= storage["minimum_free_bytes"]
             <= storage["free_before_bytes"]
             and storage["sampled_maximum_used_bytes"]
             == storage["capacity_bytes"] - storage["minimum_free_bytes"]
             and storage["initial_images"] == [receipt["base_image_id"]]
             and storage["final_images"] == storage["initial_images"]
             and receipt["cleanup"] == {
                 "all_containers_absent": True,
                 "builder_image_removed": True,
                 "initial_images_restored": True,
             }, "offline builder cleanup receipt changed")
    engine_base = _engine_command(receipt["engine_base"])
    _require(engine_base == ["/usr/bin/podman"],
             "offline builder receipt used an unreviewed engine")
    workspace = Path(receipt["workspace"])
    selected_intake = Path(receipt["selected_intake"])
    try:
        workspace.relative_to(Path(storage["path"]))
    except ValueError as error:
        raise ValueError(
            "offline builder receipt workspace escaped private storage") from error
    _require(workspace.is_absolute() and selected_intake.is_absolute()
             and workspace == Path(storage["path"]) / "workspace"
             and selected_intake == workspace / "selected-intake",
             "offline builder receipt paths changed")
    context = _validate_engine_context(
        receipt["engine_context"], Path(storage["path"]), engine_base,
        workspace)
    anchor = context["layout"]["directories"]["graph_root"]
    storage_observation = storage["initial_observation"]
    _require(all(anchor[name] == storage_observation[name]
                 for name in ("device", "uid", "gid")),
             "offline builder storage and engine receipts disagree")
    engine = context["engine"]
    _expect_host_command_record(
        receipt["base_inspect"],
        [*engine, "image", "inspect", selection["base"]["child"]])
    _expect_host_command_record(
        receipt["builder_absent"],
        [*engine, "image", "exists", builder_reference(selection)],
        exit_code=1)
    _expect_host_command_record(
        receipt["build"], _builder_command_args(
            root, selected_intake, selection, engine))
    _expect_host_command_record(
        receipt["builder_inspect"],
        [*engine, "image", "inspect", builder_reference(selection)])
    pair = _inventory_commands(engine)
    expected_inventory_commands = [
        *pair, *pair, *pair, *pair, *pair, *pair,
        [*engine, "rmi", "--force", receipt["builder_image_id"]], *pair,
    ]
    records = storage.get("inventory_records")
    _require(isinstance(records, list)
             and len(records) == len(expected_inventory_commands),
             "offline private engine inventory receipt count changed")
    for record, command in zip(records, expected_inventory_commands):
        _expect_host_command_record(record, command)
    return copy.deepcopy(receipt)


def package_input_record(root, intake_record, builder_receipt):
    """Bind a future build observation to exact producer and builder bytes."""
    root = Path(root).resolve(strict=True)
    lock = package_inputs.load_lock(root)
    selection = package_inputs.build_selection(lock, root=root)
    _require(isinstance(intake_record, dict)
             and intake_record.get("selection_lock_sha256")
             == package_inputs.REVIEWED_LOCK_SHA256
             and intake_record.get("run") == lock["run"]
             and intake_record.get("artifact")
             == lock["artifacts"]["candidate"]
             and intake_record.get("producer_result_sha256")
             == lock["bindings"]["rpm_manifest_sha256"]
             and intake_record.get("package_count") == lock["package_count"]
             and intake_record.get("package_bytes") == lock["package_bytes"],
             "offline build intake record is not exact")
    containerfile = builder_containerfile(selection, lock)
    checked_builder = _validate_builder_receipt(
        root, builder_receipt, selection)
    return {
        "selection_lock_sha256": package_inputs.REVIEWED_LOCK_SHA256,
        "producer_run": copy.deepcopy(lock["run"]),
        "candidate_artifact": copy.deepcopy(lock["artifacts"]["candidate"]),
        "producer_result_sha256": lock["bindings"]["rpm_manifest_sha256"],
        "package_count": lock["package_count"],
        "package_bytes": lock["package_bytes"],
        "builder_containerfile_sha256": hashlib.sha256(containerfile).hexdigest(),
        "builder": checked_builder,
        "execution_contract_sha256": hash_direct_file(
            root / EXECUTION_CONTRACT_PATH, MAX_RESULT_BYTES),
    }


def _validate_package_input(root, package_input, selection, lock):
    expected_fields = {
        "selection_lock_sha256", "producer_run", "candidate_artifact",
        "producer_result_sha256", "package_count", "package_bytes",
        "builder_containerfile_sha256", "builder",
        "execution_contract_sha256",
    }
    _require(isinstance(package_input, dict)
             and set(package_input) == expected_fields
             and package_input["selection_lock_sha256"]
             == package_inputs.REVIEWED_LOCK_SHA256
             and package_input["producer_run"] == lock["run"]
             and package_input["candidate_artifact"]
             == lock["artifacts"]["candidate"]
             and package_input["producer_result_sha256"]
             == lock["bindings"]["rpm_manifest_sha256"]
             and package_input["package_count"] == lock["package_count"]
             and package_input["package_bytes"] == lock["package_bytes"]
             and package_input["builder_containerfile_sha256"]
             == hashlib.sha256(
                 builder_containerfile(selection, lock)).hexdigest()
             and _validate_builder_receipt(
                 root, package_input["builder"], selection)
             == package_input["builder"]
             and package_input["execution_contract_sha256"]
             == hash_direct_file(
                 root / EXECUTION_CONTRACT_PATH, MAX_RESULT_BYTES),
             "offline build package input binding changed")
    return copy.deepcopy(package_input)


def _validate_pass_receipt(root, selection, builder_receipt, receipt, report,
                           identities, expected_name):
    required = {
        "schema", "profile", "pass", "execution_id", "container_name",
        "container_id", "builder_image_id", "create", "inspect_before",
        "start", "inspect_after", "remove", "observed_before",
        "observed_after", "pass_result_sha256", "artifacts", "cleanup",
        "selected_intake", "output_directory",
    }
    name_pattern = r"symbi-selinux-pass-" + expected_name[-1] + r"-[a-f0-9]{16}"
    _require(isinstance(receipt, dict) and set(receipt) == required
             and receipt.get("schema") == 1
             and receipt.get("profile") == PASS_RECEIPT_PROFILE
             and receipt.get("pass") == expected_name
             and receipt.get("execution_id") == report["execution_id"]
             and isinstance(receipt.get("container_name"), str)
             and re.fullmatch(name_pattern, receipt["container_name"])
             and isinstance(receipt.get("container_id"), str)
             and HEX64.fullmatch(receipt["container_id"])
             and receipt.get("builder_image_id")
             == report["builder_image_id"]
             and receipt.get("builder_image_id")
             == builder_receipt["builder_image_id"]
             and receipt.get("selected_intake")
             == builder_receipt["selected_intake"]
             and receipt.get("output_directory")
             == str(Path(builder_receipt["workspace"]) / expected_name)
             and receipt.get("artifacts") == identities
             and isinstance(receipt.get("pass_result_sha256"), str)
             and HEX64.fullmatch(receipt["pass_result_sha256"])
             and receipt["pass_result_sha256"] == hashlib.sha256(
                 artifact.canonical_bytes(report)).hexdigest()
             and receipt.get("cleanup") == {
                 "container_removed": True,
                 "all_containers_absent": True,
             }, "offline host pass receipt changed")
    engine = builder_receipt["engine_context"]["engine"]
    expected_commands = {
        "create": _container_command_args(
            root, Path(receipt["selected_intake"]),
            Path(receipt["output_directory"]), selection, expected_name,
            receipt["builder_image_id"], receipt["execution_id"],
            receipt["container_name"], engine),
        "inspect_before": [
            *engine, "container", "inspect", receipt["container_id"]],
        "start": [*engine, "start", "--attach", receipt["container_id"]],
        "inspect_after": [
            *engine, "container", "inspect", receipt["container_id"]],
        "remove": [*engine, "rm", "--force", receipt["container_id"]],
    }
    for name, command in expected_commands.items():
        _expect_host_command_record(receipt[name], command)
    before = receipt["observed_before"]
    after = receipt["observed_after"]
    expected_common = {
        "container_id": receipt["container_id"],
        "container_name": receipt["container_name"],
        "builder_image_id": receipt["builder_image_id"],
        "effective_process": {
            "path": "/usr/bin/python3",
            "args": [
                "-m", "image.headless.selinux_artifact_build",
                "--execute-pass", expected_name],
            "entrypoint": ["/usr/bin/python3"],
            "command": [
                "-m", "image.headless.selinux_artifact_build",
                "--execute-pass", expected_name],
        },
        "user": "10001:10001", "working_directory": "/work/" + expected_name,
        "network": "none", "read_only": True, "cpu_count": 1,
        "pid_namespace": "private", "ipc_namespace": "private",
        "uts_namespace": "private", "privileged": False,
        "capabilities": "none", "no_new_privileges": True,
        "selinux_labeling": "disabled", "log_driver": "none",
        "healthcheck": "disabled",
        "tmpfs_bytes": 16777216,
        "memory_bytes": 1073741824, "memory_swap_bytes": 1073741824,
        "pids_limit": 64, "oom_killed": False,
    }
    _require(before == {**expected_common, "exit_code": None}
             and after == {**expected_common, "exit_code": 0},
             "offline host pass observation changed")
    return copy.deepcopy(receipt)


def _unverified_host_execution(package_input):
    return {
        "verified": False,
        "builder": copy.deepcopy(package_input["builder"]),
        "passes": [],
        "timing": None,
    }


def _validated_host_execution(root, selection, builder, passes, package_input,
                              reports, identities, timing):
    _require(builder == package_input["builder"]
             and isinstance(passes, list) and len(passes) == 2,
             "offline host execution evidence is not controller-bound")
    checked = [
        _validate_pass_receipt(
            root, selection, builder, passes[index], reports[index],
            identities[index], PASS_NAMES[index])
        for index in range(2)
    ]
    _require(checked[0]["execution_id"] != checked[1]["execution_id"]
             and checked[0]["container_id"] != checked[1]["container_id"]
             and checked[0]["container_name"] != checked[1]["container_name"],
             "offline host passes reused an execution or container identity")
    _require(isinstance(timing, dict) and set(timing) == {
                 "timeout_seconds", "cleanup_reserve_seconds",
                 "elapsed_milliseconds", "completed_before_deadline"}
             and type(timing["timeout_seconds"]) is int
             and 600 <= timing["timeout_seconds"] <= HOST_TOTAL_TIMEOUT
             and timing["cleanup_reserve_seconds"] == HOST_CLEANUP_RESERVE
             and type(timing["elapsed_milliseconds"]) is int
             and 0 <= timing["elapsed_milliseconds"]
             < timing["timeout_seconds"] * 1000
             and timing["completed_before_deadline"] is True,
             "offline host controller timing evidence changed")
    return {
        "verified": True, "builder": copy.deepcopy(builder),
        "passes": checked, "timing": copy.deepcopy(timing),
    }


def _remove_intake_snapshot(path, lock):
    path = _absolute(path)
    parent = _open_directory(path.parent)
    root = rpms = None
    try:
        observed = os.stat(path.name, dir_fd=parent, follow_symlinks=False)
        root = os.open(
            path.name, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC
            | os.O_NOFOLLOW, dir_fd=parent)
        _require(_identity(os.fstat(root)) == _identity(observed)
                 and _names(root) == ["producer-result.json", "rpms"],
                 "offline intake snapshot changed before cleanup")
        rpm_observed = os.stat("rpms", dir_fd=root, follow_symlinks=False)
        rpms = os.open(
            "rpms", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC
            | os.O_NOFOLLOW, dir_fd=root)
        _require(_identity(os.fstat(rpms)) == _identity(rpm_observed)
                 and _names(rpms)
                 == sorted(row["filename"] for row in lock["packages"]),
                 "offline intake RPM snapshot changed before cleanup")
        os.fchmod(rpms, 0o700)
        for row in lock["packages"]:
            os.unlink(row["filename"], dir_fd=rpms)
        os.close(rpms)
        rpms = None
        os.fchmod(root, 0o700)
        os.rmdir("rpms", dir_fd=root)
        os.unlink("producer-result.json", dir_fd=root)
        _require(not _names(root), "offline intake snapshot cleanup is incomplete")
        os.close(root)
        root = None
        os.rmdir(path.name, dir_fd=parent)
        os.fsync(parent)
    finally:
        if rpms is not None:
            os.close(rpms)
        if root is not None:
            os.close(root)
        os.close(parent)
    _require(not path.exists() and not path.is_symlink(),
             "offline intake snapshot survived cleanup")


def _restore_engine(runner, engine, initial_images, *, cwd, environment,
                    deadline):
    records = []
    inventory = _engine_inventory(
        runner, engine, cwd=cwd, environment=environment, deadline=deadline)
    records.extend(inventory["records"])
    if inventory["containers"]:
        _, record = _host_run(
            runner, [*engine, "rm", "--force", *inventory["containers"]],
            stage="restore-container", cwd=cwd, environment=environment,
            deadline=deadline, ceiling=60)
        records.append(record)
    inventory = _engine_inventory(
        runner, engine, cwd=cwd, environment=environment, deadline=deadline)
    records.extend(inventory["records"])
    _require(not inventory["containers"],
             "offline private storage retained a container")
    remove_images = sorted(set(inventory["images"]) - set(initial_images))
    if remove_images:
        _, record = _host_run(
            runner, [*engine, "rmi", "--force", *remove_images],
            stage="restore-image", cwd=cwd, environment=environment,
            deadline=deadline, ceiling=60)
        records.append(record)
    final = _engine_inventory(
        runner, engine, cwd=cwd, environment=environment, deadline=deadline)
    records.extend(final["records"])
    _require(not final["containers"] and final["images"] == initial_images,
             "offline private engine inventory was not restored")
    return final, records


def _run_two_pass_build(root, intake, workspace, private_storage,
                        intake_record, *, engine="/usr/bin/podman", runner=None,
                        storage_observer=_private_storage_observation,
                        repository_device_observer=_directory_device,
                        timeout=HOST_TOTAL_TIMEOUT):
    """Build and compare two fresh passes inside one bounded offline store."""
    started = time.monotonic()
    _require(type(timeout) is int and 600 <= timeout <= HOST_TOTAL_TIMEOUT,
             "offline host timeout is invalid")
    deadline = started + timeout
    root = Path(root).resolve(strict=True)
    intake = _absolute(intake)
    workspace = _absolute(workspace)
    private_storage = _absolute(private_storage)
    _require(private_storage != root
             and private_storage not in root.parents
             and root not in private_storage.parents,
             "offline private storage and repository paths overlap")
    lock = package_inputs.load_lock(root)
    selection = package_inputs.build_selection(lock, root=root)
    load_execution_contract(root)
    validate_selected_intake(root, intake)
    _require_deadline(deadline, reserve=HOST_CLEANUP_RESERVE)
    initial_storage = _validate_storage_observation(
        storage_observer(private_storage), private_storage)
    repository_devices = [
        repository_device_observer(path) for path in (
            root, root / "image/atomic/selinux")]
    _require(all(type(value) is int and value >= 0
                 for value in repository_devices)
             and len(set(repository_devices)) == 1
             and repository_devices[0] != initial_storage["device"],
             "offline private storage aliases the repository filesystem")
    repository_device = repository_devices[0]
    engine_base = _engine_command(engine)
    _require(engine_base == ["/usr/bin/podman"],
             "offline private engine executable changed")
    workspace_fd = _open_directory(workspace)
    try:
        _require(not _names(workspace_fd),
                 "offline build workspace must start empty")
    finally:
        os.close(workspace_fd)
    engine_setup = _prepare_private_engine(
        private_storage, initial_storage, workspace)
    environment = _host_environment(private_storage)
    engine_command = None
    engine_context = None
    _require_deadline(deadline, reserve=HOST_CLEANUP_RESERVE)
    storage_identity = (
        initial_storage["device"], initial_storage["inode"],
        initial_storage["mode"], initial_storage["uid"],
        initial_storage["gid"],
        initial_storage["capacity_bytes"])
    minimum_free = initial_storage["free_bytes"]
    snapshot = workspace / "selected-intake"
    pass_paths = [workspace / name for name in PASS_NAMES]
    snapshot_selected_intake(root, intake, snapshot)
    try:
        _require_deadline(deadline, reserve=HOST_CLEANUP_RESERVE)
        workspace_fd = _open_directory(workspace)
    except BaseException:
        _remove_intake_snapshot(snapshot, lock)
        raise
    created_passes = []
    try:
        for name in PASS_NAMES:
            descriptor = None
            try:
                descriptor = _new_directory(workspace_fd, name)
                created_passes.append(name)
                os.fchmod(descriptor, 0o777)
                _require(stat.S_IMODE(os.fstat(descriptor).st_mode) == 0o777,
                         "offline pass bind root is not writable by UID 10001")
            finally:
                if descriptor is not None:
                    os.close(descriptor)
        os.fsync(workspace_fd)
    except BaseException:
        for name in reversed(created_passes):
            os.rmdir(name, dir_fd=workspace_fd)
        _remove_intake_snapshot(snapshot, lock)
        raise
    finally:
        os.close(workspace_fd)
    initial_images = None
    base_image_id = builder_image_id = None
    base_inspect_record = build_record = builder_inspect_record = None
    exists_record = None
    pass_receipts = []
    inventory_records = []
    operation_error = None
    cleanup_error = None
    cleanup = None

    def observe_storage():
        nonlocal minimum_free
        value = _validate_storage_observation(
            storage_observer(private_storage), private_storage)
        _require((value["device"], value["inode"], value["mode"],
                  value["uid"], value["gid"], value["capacity_bytes"])
                 == storage_identity,
                 "offline private storage identity changed")
        _require_capped_storage_paths(private_storage, workspace, value)
        _revalidate_private_engine(
            engine_setup, private_storage, value, workspace)
        if engine_context is not None:
            _require(_host_executable_identity(
                engine_context["runtime"]["requested"])
                == {name: engine_context["runtime"][name] for name in (
                    "requested", "path", "device", "inode", "mode", "uid",
                    "gid", "links", "bytes", "sha256")},
                "offline OCI runtime identity changed")
        minimum_free = min(minimum_free, value["free_bytes"])
        return value

    try:
        observe_storage()
        engine_context = _engine_context(
            runner, private_storage, engine_base, engine_setup,
            initial_storage, workspace, cwd=root, environment=environment,
            deadline=deadline)
        engine_command = engine_context["engine"]
        observe_storage()
        initial = _engine_inventory(
            runner, engine_command, cwd=root, environment=environment,
            deadline=deadline, reserve=HOST_CLEANUP_RESERVE)
        inventory_records.extend(initial["records"])
        _require(not initial["containers"] and len(initial["images"]) == 1,
                 "offline private engine must start with only the selected base")
        initial_images = initial["images"]
        base_result, base_inspect_record = _host_run(
            runner,
            [*engine_command, "image", "inspect", selection["base"]["child"]],
            stage="base-inspect", cwd=root, environment=environment,
            deadline=deadline, ceiling=30,
            reserve=HOST_CLEANUP_RESERVE)
        base_image_id = _validate_base_inspect(
            _json_single(base_result.stdout, "base image"),
            selection["base"]["child"])
        _require(initial_images == [base_image_id],
                 "offline private base inventory is ambiguous")
        exists_result, exists_record = _host_run(
            runner,
            [*engine_command, "image", "exists", builder_reference(selection)],
            stage="builder-exists", cwd=root, environment=environment,
            deadline=deadline, ceiling=30,
            reserve=HOST_CLEANUP_RESERVE, success=False)
        _require(exists_result.returncode == 1,
                 "offline disposable builder reference already exists")
        containerfile = builder_containerfile(selection, lock)
        build_command = builder_command(
            root, snapshot, selection, engine=engine_command)
        _, build_record = _host_run(
            runner, build_command, stage="builder-build", cwd=root,
            environment=environment,
            deadline=deadline, ceiling=1200, stdin_bytes=containerfile,
            reserve=HOST_CLEANUP_RESERVE)
        builder_result, builder_inspect_record = _host_run(
            runner,
            [*engine_command, "image", "inspect", builder_reference(selection)],
            stage="builder-inspect", cwd=root, environment=environment,
            deadline=deadline, ceiling=30,
            reserve=HOST_CLEANUP_RESERVE)
        builder_image_id = _validate_builder_inspect(
            _json_single(builder_result.stdout, "builder image"),
            builder_reference(selection), base_image_id)
        builder_inventory = _engine_inventory(
            runner, engine_command, cwd=root, environment=environment,
            deadline=deadline, reserve=HOST_CLEANUP_RESERVE)
        inventory_records.extend(builder_inventory["records"])
        _require(not builder_inventory["containers"]
                 and builder_inventory["images"]
                 == sorted([base_image_id, builder_image_id]),
                 "offline builder created an unexpected engine object")
        observe_storage()

        for pass_name, output in zip(PASS_NAMES, pass_paths):
            execution_id = secrets.token_hex(32)
            container_name = (
                "symbi-selinux-" + pass_name + "-" + secrets.token_hex(8))
            create_command = container_command(
                root, snapshot, output, selection, pass_name,
                builder_image_id, execution_id, container_name,
                engine=engine_command)
            created, create_record = _host_run(
                runner, create_command, stage="pass-create", cwd=root,
                environment=environment,
                deadline=deadline, ceiling=60,
                reserve=HOST_CLEANUP_RESERVE)
            container_id = _normal_container_id(
                created.stdout.decode("ascii", "strict").strip())
            before_result, before_record = _host_run(
                runner, [*engine_command, "container", "inspect", container_id],
                stage="pass-inspect", cwd=root, environment=environment,
                deadline=deadline,
                ceiling=30, reserve=HOST_CLEANUP_RESERVE)
            before_row = _json_single(before_result.stdout, "pass container")
            observed_before = _container_observation(
                before_row, container_id=container_id,
                container_name=container_name, pass_name=pass_name,
                builder_image_id=builder_image_id, execution_id=execution_id,
                root=root, intake=snapshot, output=output, finished=False)
            _, start_record = _host_run(
                runner, [*engine_command, "start", "--attach", container_id],
                stage="pass-start", cwd=root, environment=environment,
                deadline=deadline,
                ceiling=300, reserve=HOST_CLEANUP_RESERVE)
            after_result, after_record = _host_run(
                runner, [*engine_command, "container", "inspect", container_id],
                stage="pass-inspect", cwd=root, environment=environment,
                deadline=deadline,
                ceiling=30, reserve=HOST_CLEANUP_RESERVE)
            after_row = _json_single(after_result.stdout, "finished pass container")
            observed_after = _container_observation(
                after_row, container_id=container_id,
                container_name=container_name, pass_name=pass_name,
                builder_image_id=builder_image_id, execution_id=execution_id,
                root=root, intake=snapshot, output=output, finished=True)
            report, identities = _load_pass(
                root, output, selection, pass_name)
            _require(report["execution_id"] == execution_id
                     and report["builder_image_id"] == builder_image_id,
                     "offline pass output is not bound to its host execution")
            _, remove_record = _host_run(
                runner, [*engine_command, "rm", "--force", container_id],
                stage="pass-remove", cwd=root, environment=environment,
                deadline=deadline,
                ceiling=60, reserve=HOST_CLEANUP_RESERVE)
            output_descriptor = _open_directory(output)
            try:
                _require(_names(output_descriptor)
                         == ["pass-result.json", "payload"],
                         "offline pass output changed before host sealing")
                os.fchmod(output_descriptor, 0o700)
                os.fsync(output_descriptor)
                _require(stat.S_IMODE(os.fstat(output_descriptor).st_mode)
                         == 0o700,
                         "offline pass output root was not host-sealed")
            finally:
                os.close(output_descriptor)
            inventory = _engine_inventory(
                runner, engine_command, cwd=root, environment=environment,
                deadline=deadline, reserve=HOST_CLEANUP_RESERVE)
            inventory_records.extend(inventory["records"])
            _require(not inventory["containers"]
                     and inventory["images"]
                     == sorted([base_image_id, builder_image_id]),
                     "offline pass left an unexpected engine object")
            receipt = {
                "schema": 1, "profile": PASS_RECEIPT_PROFILE,
                "pass": pass_name, "execution_id": execution_id,
                "container_name": container_name,
                "container_id": container_id,
                "builder_image_id": builder_image_id,
                "selected_intake": str(snapshot),
                "output_directory": str(output),
                "create": create_record, "inspect_before": before_record,
                "start": start_record, "inspect_after": after_record,
                "remove": remove_record, "observed_before": observed_before,
                "observed_after": observed_after,
                "pass_result_sha256": _pass_result_digest(output),
                "artifacts": identities,
                "cleanup": {"container_removed": True,
                            "all_containers_absent": True},
            }
            pass_receipts.append(receipt)
            observe_storage()
    except BaseException as error:
        operation_error = error
    finally:
        if initial_images is not None and engine_command is not None:
            try:
                observe_storage()
                final, records = _restore_engine(
                    runner, engine_command, initial_images, cwd=root,
                    environment=environment, deadline=deadline)
                inventory_records.extend(records)
                observe_storage()
                cleanup = {
                    "all_containers_absent": not final["containers"],
                    "builder_image_removed": (
                        builder_image_id is None
                        or builder_image_id not in final["images"]),
                    "initial_images_restored": final["images"] == initial_images,
                }
            except BaseException as error:
                cleanup_error = error
        try:
            _remove_intake_snapshot(snapshot, lock)
        except BaseException as error:
            cleanup_error = cleanup_error or error
    if cleanup_error is not None:
        raise cleanup_error
    if operation_error is not None:
        raise operation_error
    _require_deadline(deadline)
    _require(len(pass_receipts) == 2 and cleanup == {
                 "all_containers_absent": True,
                 "builder_image_removed": True,
                 "initial_images_restored": True,
             }, "offline host build cleanup is incomplete")
    builder_receipt = {
        "schema": 1, "profile": BUILDER_RECEIPT_PROFILE,
        "selection_sha256": hashlib.sha256(
            artifact.canonical_bytes(selection)).hexdigest(),
        "base_reference": selection["base"]["child"],
        "base_image_id": base_image_id,
        "builder_reference": builder_reference(selection),
        "builder_image_id": builder_image_id,
        "containerfile_sha256": hashlib.sha256(
            builder_containerfile(selection, lock)).hexdigest(),
        "base_inspect": base_inspect_record, "build": build_record,
        "builder_inspect": builder_inspect_record,
        "builder_absent": exists_record,
        "engine_base": engine_base,
        "engine_context": engine_context,
        "workspace": str(workspace), "selected_intake": str(snapshot),
        "storage": {
            "path": str(private_storage),
            "initial_observation": copy.deepcopy(initial_storage),
            "repository_device": repository_device,
            "capacity_bytes": initial_storage["capacity_bytes"],
            "free_before_bytes": initial_storage["free_bytes"],
            "minimum_free_bytes": minimum_free,
            "sampled_maximum_used_bytes": (
                initial_storage["capacity_bytes"] - minimum_free),
            "initial_images": initial_images, "final_images": initial_images,
            "inventory_records": inventory_records,
        },
        "cleanup": cleanup,
    }
    package_input = package_input_record(
        root, intake_record, builder_receipt)
    requirements, _ = package_inputs._current_inputs(root, lock)
    manifest = finalize_two_pass_build(
        root, pass_paths[0], pass_paths[1], selection, package_input,
        requirements=requirements)
    _require_deadline(deadline)
    elapsed = int((time.monotonic() - started) * 1000)
    timing = {
        "timeout_seconds": timeout,
        "cleanup_reserve_seconds": HOST_CLEANUP_RESERVE,
        "elapsed_milliseconds": elapsed,
        "completed_before_deadline": True,
    }
    manifest["host_execution"] = _validated_host_execution(
        root, selection, builder_receipt, pass_receipts,
        manifest["package_input"], manifest["passes"],
        [manifest["artifacts"], manifest["artifacts"]], timing)
    _require_deadline(deadline)
    elapsed = int((time.monotonic() - started) * 1000)
    _require(elapsed < timeout * 1000,
             "offline host execution exceeded its total deadline")
    manifest["host_execution"]["timing"]["elapsed_milliseconds"] = elapsed
    manifest["byte_comparison"]["independent_builds_verified"] = True
    return manifest


def run_two_pass_build(root, intake, workspace, private_storage,
                       intake_record, *, timeout=HOST_TOTAL_TIMEOUT):
    """Run the production controller without injectable execution evidence."""
    return _run_two_pass_build(
        root, intake, workspace, private_storage, intake_record,
        engine="/usr/bin/podman", runner=None,
        storage_observer=_private_storage_observation, timeout=timeout)


def finalize_two_pass_build(root, pass_a, pass_b, selection, package_input,
                            *, requirements):
    """Compare two executed candidates without selecting them for an image."""
    root = Path(root).resolve(strict=True)
    checked = artifact.validate_selection(selection, root=root)
    artifact.validate_requirements(requirements, root=root)
    first, first_artifacts = _load_pass(root, pass_a, checked, "pass-a")
    second, second_artifacts = _load_pass(root, pass_b, checked, "pass-b")
    _require(first["execution_id"] != second["execution_id"],
             "offline build passes do not have distinct execution identities")
    _require(first["builder_image_id"] == second["builder_image_id"],
             "offline build passes used different builder images")
    _require(first_artifacts == second_artifacts,
             "offline SELinux build payload bytes differ")
    _require(first["expanded_policy"] == second["expanded_policy"],
             "offline SELinux expanded-policy evidence differs")
    _require(first["tool_nevras"] == second["tool_nevras"],
             "offline builder tool identities differ between passes")
    validate_sesearch_evidence(first["expanded_policy"])
    lock = package_inputs.load_lock(root)
    checked_input = _validate_package_input(
        root, package_input, checked, lock)
    _require(first["builder_image_id"]
             == checked_input["builder"]["builder_image_id"],
             "offline build report used an unbound builder image")
    host_execution = _unverified_host_execution(checked_input)
    boundary = {
        "artifact_names": sorted(artifact.ARTIFACTS),
        "selected_build_only_nevras": sorted(
            package["nevra"] for package in lock["packages"]),
        "inherited_build_only_nevras": copy.deepcopy(
            requirements["inherited_removal_nevras"]),
        "build_only_package_names": _build_only_names(lock, requirements),
        "primary_forbidden_paths": copy.deepcopy(
            requirements["primary_forbidden_paths"]),
        "build_tools_copied": False,
        "final_image_absence_verified": False,
    }
    return {
        "schema": 1,
        "profile": BUILD_PROFILE,
        "selection_sha256": hashlib.sha256(
            artifact.canonical_bytes(checked)).hexdigest(),
        "selection": checked,
        "package_input": checked_input,
        "passes": [first, second],
        "host_execution": host_execution,
        "artifacts": first_artifacts,
        "byte_comparison": {
            "directories": 2, "byte_identical": True,
            "independent_builds_verified": host_execution["verified"],
        },
        "semantic_comparison": {
            "modules": 2, "identical": True, "contract_verified": True,
        },
        "payload_boundary": boundary,
        "status": "verified-offline-build-candidate",
        "selected": False,
        "consumable": False,
        "os_qualified": False,
        "release_qualified": False,
        "scope": BUILD_SCOPE,
    }


def validate_consumer_manifest(manifest, *, root):
    """Revalidate every retained build observation before artifact selection.

    This is the public consumer boundary for the hosted candidate manifest.  It
    intentionally derives the selection, requirements, RPM lock and execution
    contract from the current reviewed repository inputs rather than accepting
    those bindings from the candidate itself.
    """
    root = Path(root).resolve(strict=True)
    required = {
        "schema", "profile", "selection_sha256", "selection",
        "package_input", "passes", "host_execution", "artifacts",
        "byte_comparison", "semantic_comparison", "payload_boundary",
        "status", "selected", "consumable", "os_qualified",
        "release_qualified", "scope",
    }
    _require(isinstance(manifest, dict) and set(manifest) == required,
             "offline consumer manifest fields changed")
    lock = package_inputs.load_lock(root)
    selection = package_inputs.build_selection(lock, root=root)
    requirements, _trust = package_inputs._current_inputs(root, lock)
    execution_contract = load_execution_contract(root)
    selection_sha256 = hashlib.sha256(
        artifact.canonical_bytes(selection)).hexdigest()
    _require(type(manifest["schema"]) is int
             and manifest["schema"] == 1
             and manifest["profile"] == BUILD_PROFILE
             and manifest["selection_sha256"] == selection_sha256
             and manifest["selection"] == selection
             and execution_contract["inputs"]["selection_sha256"]
             == selection_sha256
             and execution_contract["inputs"]["rpm_lock"] == {
                 "path": str(package_inputs.LOCK_PATH),
                 "sha256": package_inputs.REVIEWED_LOCK_SHA256,
             }
             and execution_contract["inputs"]["requirements"]
             == lock["bindings"]["requirements"],
             "offline consumer selection or current input binding changed")
    package_input = _validate_package_input(
        root, manifest["package_input"], selection, lock)
    artifacts = _validate_artifact_identities(manifest["artifacts"])
    reports = manifest["passes"]
    _require(isinstance(reports, list) and len(reports) == len(PASS_NAMES),
             "offline consumer pass inventory changed")
    checked_reports = [
        _validate_pass_report(reports[index], selection, pass_name, artifacts)
        for index, pass_name in enumerate(PASS_NAMES)
    ]
    _require(checked_reports[0]["execution_id"]
             != checked_reports[1]["execution_id"]
             and checked_reports[0]["builder_image_id"]
             == checked_reports[1]["builder_image_id"]
             == package_input["builder"]["builder_image_id"]
             and checked_reports[0]["expanded_policy"]
             == checked_reports[1]["expanded_policy"]
             and checked_reports[0]["tool_nevras"]
             == checked_reports[1]["tool_nevras"],
             "offline consumer pass independence changed")
    host = manifest["host_execution"]
    _require(isinstance(host, dict)
             and set(host) == {"verified", "builder", "passes", "timing"}
             and host["verified"] is True,
             "offline consumer host execution fields changed")
    checked_host = _validated_host_execution(
        root, selection, host["builder"], host["passes"], package_input,
        checked_reports, [artifacts, artifacts], host["timing"])
    expected_boundary = {
        "artifact_names": sorted(artifact.ARTIFACTS),
        "selected_build_only_nevras": sorted(
            row["nevra"] for row in lock["packages"]),
        "inherited_build_only_nevras": copy.deepcopy(
            requirements["inherited_removal_nevras"]),
        "build_only_package_names": _build_only_names(lock, requirements),
        "primary_forbidden_paths": copy.deepcopy(
            requirements["primary_forbidden_paths"]),
        "build_tools_copied": False,
        "final_image_absence_verified": False,
    }
    _require(manifest["package_input"] == package_input
             and manifest["passes"] == checked_reports
             and manifest["host_execution"] == checked_host
             and manifest["artifacts"] == artifacts
             and manifest["byte_comparison"] == {
                 "directories": 2, "byte_identical": True,
                 "independent_builds_verified": True,
             }
             and manifest["semantic_comparison"] == {
                 "modules": 2, "identical": True,
                 "contract_verified": True,
             }
             and manifest["payload_boundary"] == expected_boundary
             and manifest["status"] == "verified-offline-build-candidate"
             and manifest["selected"] is False
             and manifest["consumable"] is False
             and manifest["os_qualified"] is False
             and manifest["release_qualified"] is False
             and manifest["scope"] == BUILD_SCOPE,
             "offline consumer manifest result changed")
    return copy.deepcopy(manifest)


def validate_final_image_absence(installed_packages, existing_paths, lock,
                                 requirements):
    """Fail if any disposable build input appears in an assembled-image probe."""
    _require(isinstance(installed_packages, list)
             and all(isinstance(item, dict)
                     and set(item) == {"name", "nevra"}
                     and isinstance(item["name"], str)
                     and RPM_PACKAGE_NAME.fullmatch(item["name"])
                     and isinstance(item["nevra"], str)
                     and 0 < len(item["nevra"].encode("ascii")) <= 256
                     and item["nevra"].startswith(item["name"] + "-")
                     and not any(character.isspace()
                                 for character in item["nevra"])
                     for item in installed_packages)
             and installed_packages == sorted(
                 installed_packages, key=lambda item: item["nevra"])
             and len(installed_packages)
             == len({item["nevra"] for item in installed_packages})
             and isinstance(existing_paths, list)
             and all(isinstance(item, str) for item in existing_paths)
             and len(existing_paths) == len(set(existing_paths)),
             "final-image build-input inventory is invalid")
    forbidden_nevras = {
        row["nevra"] for row in lock["packages"]
    } | set(requirements["inherited_removal_nevras"])
    forbidden_names = set(_build_only_names(lock, requirements))
    _require(forbidden_nevras.isdisjoint(
                 item["nevra"] for item in installed_packages)
             and forbidden_names.isdisjoint(
                 item["name"] for item in installed_packages)
             and set(requirements["primary_forbidden_paths"]).isdisjoint(
                 existing_paths),
             "disposable SELinux build input entered the final image")
    return {
        "build_package_nevras_absent": True,
        "primary_build_paths_absent": True,
    }


def _final_image_command_result(
        command, *, runner=subprocess.run, timeout=180,
        maximum=MAX_HOST_OUTPUT_BYTES):
    _require(isinstance(command, (list, tuple)) and command
             and all(isinstance(item, str) and item and "\0" not in item
                     for item in command)
             and Path(command[0]).is_absolute()
             and sum(len(item.encode("utf-8")) + 1
                     for item in command) <= MAX_COMMAND_BYTES
             and type(timeout) in (int, float) and 0 < timeout <= 180
             and type(maximum) is int
             and 0 < maximum <= MAX_HOST_OUTPUT_BYTES,
             "final-image command contract is invalid")
    environment = {
        "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8",
        "PATH": "/usr/sbin:/usr/bin:/sbin:/bin",
    }
    if runner is subprocess.run:
        result = _subprocess_bounded(
            list(command), cwd="/", environment=environment,
            timeout=timeout, maximum=maximum)
    else:
        result = runner(
            list(command), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, timeout=timeout, check=False,
            env=environment)
    stdout = result.stdout if isinstance(result.stdout, bytes) else None
    stderr = result.stderr if isinstance(result.stderr, bytes) else None
    _require(type(result.returncode) is int and result.returncode == 0
             and stdout is not None and stderr is not None
             and len(stdout) <= maximum and len(stderr) <= maximum,
             "final-image command failed or exceeded its bound")
    return {"stdout": stdout, "stderr": stderr}


def _final_image_command(
        command, *, runner=subprocess.run, timeout=180,
        maximum=MAX_HOST_OUTPUT_BYTES):
    return _final_image_command_result(
        command, runner=runner, timeout=timeout,
        maximum=maximum)["stdout"]


def _installed_packages(*, runner=subprocess.run):
    raw = _final_image_command(FINAL_IMAGE_RPM_QUERY, runner=runner)
    try:
        lines = raw.decode("ascii", "strict").splitlines()
    except UnicodeDecodeError as error:
        raise ValueError("final-image RPM inventory is not ASCII") from error
    packages = []
    for line in lines:
        fields = line.split("\t")
        _require(len(fields) == 2,
                 "final-image RPM inventory row is invalid")
        name, nevra = fields
        _require(RPM_PACKAGE_NAME.fullmatch(name)
                 and 0 < len(nevra.encode("ascii")) <= 256
                 and nevra.startswith(name + "-")
                 and not any(character.isspace() for character in nevra),
                 "final-image RPM inventory row is invalid")
        packages.append({"name": name, "nevra": nevra})
    packages.sort(key=lambda item: item["nevra"])
    _require(0 < len(packages) <= 10000
             and len(packages)
             == len({item["nevra"] for item in packages}),
             "final-image RPM inventory is invalid")
    return packages


def _runtime_semantic_observation(
        runtime_identities, installed_packages, *, runner=subprocess.run):
    expected_paths = [row["path"] for row in runtime_identities]
    installed_nevras = {
        row["nevra"] for row in installed_packages
        if isinstance(row, dict) and set(row) == {"name", "nevra"}
        and isinstance(row["nevra"], str)
    }
    _require(expected_paths == list(FINAL_IMAGE_REQUIRED_EXECUTABLES)
             and FINAL_IMAGE_RPM_TOOL in FINAL_IMAGE_REQUIRED_EXECUTABLES
             and isinstance(FINAL_IMAGE_RUNTIME_PROBES, tuple)
             and FINAL_IMAGE_RUNTIME_PROBES
             and installed_nevras
             and len(installed_nevras) == len(installed_packages),
             "required runtime semantic probe set is invalid")
    probe_executables = []
    probes = []
    for command in FINAL_IMAGE_RUNTIME_PROBES:
        _require(isinstance(command, tuple) and len(command) >= 2
                 and all(isinstance(item, str) and item
                         for item in command)
                 and Path(command[0]).is_absolute()
                 and command[0] in FINAL_IMAGE_REQUIRED_EXECUTABLES
                 and sum(len(item.encode("utf-8")) + 1
                         for item in command) <= MAX_COMMAND_BYTES,
                 "required runtime semantic probe command is invalid")
        probe_executables.append(command[0])
        result = _final_image_command_result(
            command, runner=runner, timeout=15,
            maximum=MAX_COMMAND_BYTES)
        _require(0 < len(result["stdout"]) + len(result["stderr"])
                 <= MAX_COMMAND_BYTES,
                 "required runtime semantic probe output is invalid")
        probes.append({
            "command": list(command),
            "stdout_bytes": len(result["stdout"]),
            "stdout_sha256": hashlib.sha256(
                result["stdout"]).hexdigest(),
            "stderr_bytes": len(result["stderr"]),
            "stderr_sha256": hashlib.sha256(
                result["stderr"]).hexdigest(),
        })
    _require(len(probe_executables) == len(set(probe_executables)),
             "required runtime semantic probe executable is duplicated")
    owners = []
    for identity in runtime_identities:
        targets = list(dict.fromkeys(
            (identity["path"], identity["resolved"])))
        for target in targets:
            command = (FINAL_IMAGE_RPM_TOOL, "-qf", "--qf",
                       "%{NEVRA}\\n", target)
            result = _final_image_command_result(
                command, runner=runner, timeout=15,
                maximum=MAX_COMMAND_BYTES)
            raw = result["stdout"]
            try:
                lines = raw.decode("ascii", "strict").splitlines()
            except UnicodeDecodeError as error:
                raise ValueError(
                    "required runtime RPM owner is not ASCII") from error
            _require(result["stderr"] == b""
                     and len(lines) == 1 and 0 < len(lines[0]) <= 256
                     and not any(character.isspace()
                                 for character in lines[0])
                     and lines[0] in installed_nevras,
                     "required runtime RPM owner is invalid")
            owners.append({"path": target, "nevra": lines[0]})
    return {"probes": probes, "rpm_owners": owners}


def remove_final_image_build_inputs(
        root, *, runner=subprocess.run,
        path_exists=os.path.lexists):
    """Remove only reviewed inherited build packages and prove the equation."""
    root = Path(root).resolve(strict=True)
    lock = package_inputs.load_lock(root)
    requirements, _trust = package_inputs._current_inputs(root, lock)
    artifact.validate_requirements(requirements, root=root)
    load_execution_contract(root)
    inherited = list(requirements["inherited_removal_nevras"])
    selected = sorted(row["nevra"] for row in lock["packages"])
    _require(inherited == artifact.INHERITED_REMOVAL_NEVRAS
             and len(inherited) == 5 and len(set(inherited)) == 5,
             "reviewed inherited build-package removal set changed")
    before = _installed_packages(runner=runner)
    before_by_nevra = {row["nevra"]: row for row in before}
    before_set = set(before_by_nevra)
    selected_set = set(selected)
    inherited_set = set(inherited)
    forbidden_names = set(_build_only_names(lock, requirements))
    observed_forbidden = {
        row["nevra"] for row in before if row["name"] in forbidden_names
    }
    _require(inherited_set.issubset(before_set)
             and selected_set.isdisjoint(before_set)
             and observed_forbidden == inherited_set
             and FINAL_IMAGE_REMOVE_TOOL in FINAL_IMAGE_REQUIRED_EXECUTABLES,
             "final-image build-package identities differ before removal")
    runtime_before = _runtime_executable_identities()
    semantics_before = _runtime_semantic_observation(
        runtime_before, before, runner=runner)
    command = [
        FINAL_IMAGE_REMOVE_TOOL, "--assumeyes", "--cacheonly",
        "--disable-plugin=*", "--setopt=reposdir=" + FINAL_IMAGE_EMPTY_REPOS,
        "remove", "--no-autoremove", "--", *inherited,
    ]
    _final_image_command(command, runner=runner)
    after = _installed_packages(runner=runner)
    expected_after = sorted(
        (row for nevra, row in before_by_nevra.items()
         if nevra not in inherited_set),
        key=lambda item: item["nevra"])
    _require(after == expected_after
             and len(after) == len(before) - len(inherited),
             "final-image RPM before/after equation changed")
    runtime_after = _runtime_executable_identities()
    _require(runtime_after == runtime_before,
             "required final-image runtime executable identity changed")
    semantics_after = _runtime_semantic_observation(
        runtime_after, after, runner=runner)
    _require(semantics_after == semantics_before,
             "required final-image runtime semantic observation changed")
    existing_paths = [
        path for path in requirements["primary_forbidden_paths"]
        if path_exists(path)]
    absence = validate_final_image_absence(
        after, existing_paths, lock, requirements)
    return {
        "removed_nevras": inherited,
        "before_count": len(before),
        "after_count": len(after),
        "before_inventory_sha256": hashlib.sha256(
            artifact.canonical_bytes(before)).hexdigest(),
        "after_inventory_sha256": hashlib.sha256(
            artifact.canonical_bytes(after)).hexdigest(),
        "package_equation_verified": True,
        "offline_transaction": True,
        "required_runtime_preserved": True,
        "required_runtime_semantics_preserved": True,
        "required_runtime_semantics_sha256": hashlib.sha256(
            artifact.canonical_bytes(semantics_after)).hexdigest(),
        "required_runtime_sha256": {
            row["path"]: row["sha256"] for row in runtime_after
        },
        **absence,
    }


def read_cgroup_limits(proc_cgroup=Path("/proc/self/cgroup"),
                       cgroup_root=Path("/sys/fs/cgroup")):
    raw = Path(proc_cgroup).read_text().splitlines()
    _require(len(raw) == 1 and raw[0].startswith("0::/"),
             "offline build is not in one cgroup v2 unit")
    relative = Path(raw[0][3:].removeprefix("/"))
    _require(not relative.is_absolute() and ".." not in relative.parts,
             "offline build cgroup path is unsafe")
    group = Path(cgroup_root) / relative
    names = ("memory.max", "memory.swap.max", "cpu.max", "pids.max")
    values = {name: (group / name).read_text().strip() for name in names}
    _require(values == artifact.EXPECTED_LIMITS,
             "offline build cgroup limits changed")
    return values


def require_networkless(net_root=Path("/sys/class/net"),
                        route_path=Path("/proc/net/route")):
    names = sorted(path.name for path in Path(net_root).iterdir())
    _require(names == ["lo"], "offline build has a non-loopback interface")
    lines = Path(route_path).read_text().splitlines()
    _require(lines and all(
        not line.strip() or index == 0 or line.split()[0] == "lo"
        for index, line in enumerate(lines)),
        "offline build has a non-loopback route")
    return True


def _write_exclusive(path, raw, mode):
    path = Path(path)
    parent = _open_directory(path.parent.absolute())
    descriptor = None
    try:
        descriptor = os.open(
            path.name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC
            | os.O_NOFOLLOW, mode, dir_fd=parent)
        view = memoryview(raw)
        while view:
            written = os.write(descriptor, view)
            _require(written > 0, "offline build report write made no progress")
            view = view[written:]
        os.fchmod(descriptor, mode)
        _require(stat.S_IMODE(os.fstat(descriptor).st_mode) == mode,
                 "offline build report mode changed")
        os.fsync(descriptor)
        os.fsync(parent)
    finally:
        if descriptor is not None:
            os.close(descriptor)
        os.close(parent)


def execute_pass_cli(pass_name):
    root = Path("/repository")
    lock = package_inputs.load_lock(root)
    selection = package_inputs.build_selection(lock, root=root)
    load_execution_contract(root)
    validate_selected_intake(
        root, Path("/inputs/packages"), file_mode=0o444)
    network_verified = require_networkless()
    limits = read_cgroup_limits()
    output_root = Path(selection["build"]["working_directories"][
        PASS_NAMES.index(pass_name)])
    _require(output_root.is_dir() and not any(output_root.iterdir()),
             "offline build output root must start empty")
    payload = output_root / "payload"
    payload.mkdir(mode=0o700)
    previous = os.umask(0o077)
    try:
        marker = os.environ.get("SYMBI_BUILD_EXECUTION_ID", "")
        builder_image_id = os.environ.get("SYMBI_BUILDER_IMAGE_ID", "")
        report = execute_build_pass(
            root, payload, selection, pass_name, cgroup=limits,
            execution_id=marker, builder_image_id=builder_image_id,
            network_verified=network_verified)
    finally:
        os.umask(previous)
    payload_descriptor = _open_directory(payload.absolute())
    try:
        _require(_names(payload_descriptor) == sorted(artifact.ARTIFACTS),
                 "offline build payload inventory changed before sealing")
        os.fchmod(payload_descriptor, 0o555)
        os.fsync(payload_descriptor)
        _require(stat.S_IMODE(os.fstat(payload_descriptor).st_mode) == 0o555,
                 "offline build payload was not sealed for host validation")
    finally:
        os.close(payload_descriptor)
    raw = artifact.canonical_bytes(report)
    _write_exclusive(output_root / "pass-result.json", raw, 0o644)
    return report


def _read_unique_json_file(path, maximum=MAX_RESULT_BYTES):
    descriptor, opened = _open_regular(_absolute(path), maximum)
    try:
        chunks = []
        count = 0
        while True:
            chunk = os.read(descriptor, min(COPY_BYTES, maximum + 1 - count))
            if not chunk:
                break
            count += len(chunk)
            _require(count <= maximum and count <= opened.st_size,
                     "offline JSON input exceeded its byte ceiling")
            chunks.append(chunk)
        _require(count == opened.st_size
                 and _identity(os.fstat(descriptor)) == _identity(opened),
                 "offline JSON input changed while reading")
    finally:
        os.close(descriptor)
    return artifact.unique_json(b"".join(chunks))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    operation = parser.add_mutually_exclusive_group(required=True)
    operation.add_argument("--execute-pass", choices=PASS_NAMES)
    operation.add_argument("--consume-selected", action="store_true")
    operation.add_argument("--run-two-pass", action="store_true")
    operation.add_argument("--remove-final-image-build-inputs",
                           action="store_true")
    parser.add_argument("--repository", type=Path)
    parser.add_argument("--archive", type=Path)
    parser.add_argument("--run-metadata", type=Path)
    parser.add_argument("--artifact-metadata", type=Path)
    parser.add_argument("--destination", type=Path)
    parser.add_argument("--record", type=Path)
    parser.add_argument("--intake", type=Path)
    parser.add_argument("--workspace", type=Path)
    parser.add_argument("--private-storage", type=Path)
    parser.add_argument("--intake-record", type=Path)
    parser.add_argument("--manifest", type=Path)
    parser.add_argument("--timeout", type=int, default=HOST_TOTAL_TIMEOUT)
    arguments = parser.parse_args(argv)
    if arguments.execute_pass is not None:
        execute_pass_cli(arguments.execute_pass)
        return
    if arguments.remove_final_image_build_inputs:
        if arguments.repository is None:
            parser.error("the reviewed repository root is required")
        result = remove_final_image_build_inputs(arguments.repository)
        print(json.dumps(result, sort_keys=True, separators=(",", ":")))
        return
    required = [arguments.repository]
    if arguments.consume_selected:
        required.extend([
            arguments.archive, arguments.run_metadata,
            arguments.artifact_metadata, arguments.destination,
            arguments.record,
        ])
        if any(value is None for value in required):
            parser.error("selected archive consumption paths are required")
        repository = arguments.repository.resolve(strict=True)
        record = consume_selected_archive(
            repository, arguments.archive,
            _read_unique_json_file(arguments.run_metadata),
            _read_unique_json_file(arguments.artifact_metadata),
            arguments.destination)
        _write_exclusive(
            arguments.record, artifact.canonical_bytes(record), 0o644)
        return
    required.extend([
        arguments.intake, arguments.workspace, arguments.private_storage,
        arguments.intake_record, arguments.manifest,
    ])
    if any(value is None for value in required):
        parser.error("two-pass host build paths are required")
    repository = arguments.repository.resolve(strict=True)
    manifest = run_two_pass_build(
        repository, arguments.intake, arguments.workspace,
        arguments.private_storage,
        _read_unique_json_file(arguments.intake_record),
        timeout=arguments.timeout)
    _write_exclusive(
        arguments.manifest, artifact.canonical_bytes(manifest), 0o644)


if __name__ == "__main__":
    main()
