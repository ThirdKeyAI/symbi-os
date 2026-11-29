#!/usr/bin/env python3
"""Build the bounded OCI artifact consumed by native fixture qualification.

The hosted fixture job has already authenticated and exercised the image before
this module runs.  This exporter accepts only one Linux/amd64 image from the
local Docker archive.  It preserves exact config and stored layer descriptors
and blobs, verifies each uncompressed layer diff ID, and records provenance
without a qualification claim.
"""
import argparse
from contextlib import contextmanager
import gzip
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import tarfile
import tempfile

from image.atomic.contract import unpack_oci
from image.container.native_fixture_inputs import (
    ARCHIVE_NAME,
    ARTIFACT_NAME,
    IMAGE_REPOSITORY,
    MANIFEST_SCOPE,
    MAX_MANIFEST_BYTES,
    PRODUCER_WORKFLOW,
    REPOSITORY,
    load_fixture_pin,
    validate_generated_manifest,
    validate_generated_source_binding,
)


DOCKER_ARCHIVE_NAME = "fixture-image.docker.tar"
FIXTURE_WORK_PREFIX = ".symbi-container-fixture-work-"
MAX_DOCKER_ARCHIVE_BYTES = 1024**3
MAX_PRODUCED_ARCHIVE_BYTES = 512 * 1024**2
MAX_PRODUCED_OCI_BYTES = 1024**3
MAX_DOCKER_MEMBERS = 1024
MAX_LAYERS = 128
MAX_CONFIG_BYTES = 1024**2
MAX_DOCKER_MANIFEST_BYTES = 1024**2
MAX_INSPECT_BYTES = 4 * 1024**2
MAX_PRODUCER_RECEIPT_BYTES = 64 * 1024
OCI_MANIFEST_MEDIA_TYPE = "application/vnd.oci.image.manifest.v1+json"
OCI_CONFIG_MEDIA_TYPE = "application/vnd.oci.image.config.v1+json"
DOCKER_SCHEMA2_GZIP_LAYER_MEDIA_TYPE = (
    "application/vnd.docker.image.rootfs.diff.tar.gzip")
OCI_LAYER_MEDIA_TYPES = {
    "application/vnd.oci.image.layer.v1.tar": False,
    "application/vnd.oci.image.layer.v1.tar+gzip": True,
    DOCKER_SCHEMA2_GZIP_LAYER_MEDIA_TYPE: True,
}
SOURCE_TARGET_ANNOTATION = "org.symbi-os.fixture.source-target.digest"
QUALIFICATION_REFERENCE = IMAGE_REPOSITORY + ":qualification"
PRODUCER_RECEIPT_NAME = "producer-receipt.json"
PRODUCER_RECEIPT_FIELDS = {
    "schema", "source_commit", "producer", "fixture_source", "archive",
    "tested_image", "image", "cold_load", "scope",
}
PRODUCER_RECEIPT_SCOPE = (
    "Current hosted producer and same-run cold-load receipt; artifact selection "
    "and every qualification claim remain open"
)
PUBLICATION_PREFIX = "symbi-native-fixture-upload-"
DEFAULT_PUBLICATION_ROOT = Path("/var/lib/symbi-native-fixture-artifacts")
MIN_FREE_BEFORE_SAVE = (
    MAX_DOCKER_ARCHIVE_BYTES + MAX_PRODUCED_ARCHIVE_BYTES
    + MAX_PRODUCED_OCI_BYTES + 2 * 1024**3
)
MIN_FREE_AFTER_SAVE = (
    MAX_PRODUCED_ARCHIVE_BYTES + MAX_PRODUCED_OCI_BYTES + 2 * 1024**3
)
PREREQUISITE_FIELDS = {
    "schema", "state", "selected", "built", "qualified",
    "container_qualified", "os_qualified", "release_qualified",
    "signature_qualified", "fixture_source", "package_selection", "limits",
    "execution", "cold_load", "evidence_review", "artifact_upload", "scope",
}
PACKAGE_SELECTION_POLICY = {
    "path": "image/container/ubuntu-fixture-packages.lock.json",
    "sha256": "dd0d73ddf90ecc25bf3169b4ea185ac0bee31505bca0b6a7a0af88233518b6a4",
    "state": "selected",
}
PREREQUISITE_LIMITS = {
    "compressed_oci_bytes": MAX_PRODUCED_ARCHIVE_BYTES,
    "expanded_oci_bytes": MAX_PRODUCED_OCI_BYTES,
    "manifest_bytes": MAX_MANIFEST_BYTES,
    "producer_cpu": 1,
}
EXECUTION_POLICY = {
    "authorized": True,
    "network": "none",
    "offline_install": True,
    "fixture_profiles": 6,
    "deterministic_export": True,
    "remove_before_cold_load": True,
}
COLD_LOAD_POLICY = {
    "required": True,
    "timing": "same-run",
    "network": "none",
    "reference": "manifest-digest",
    "repository": IMAGE_REPOSITORY,
}
PENDING_ARTIFACT_UPLOAD_POLICY = {
    "enabled": False,
    "approval": "pending-evidence-review",
    "name": ARTIFACT_NAME,
}
READY_ARTIFACT_UPLOAD_POLICY = {
    "enabled": True,
    "approval": "reviewed-hosted-success",
    "name": ARTIFACT_NAME,
}
PENDING_EVIDENCE_REVIEW = {
    "state": "pending",
    "workflow": {"id": None, "path": PRODUCER_WORKFLOW},
    "producer": {
        "run_id": None, "run_attempt": None, "event": "workflow_dispatch",
        "head_sha": None, "head_branch": None, "status": "pending",
        "conclusion": None,
    },
    "artifact": {
        "id": None, "name": "container-fixture-evidence",
        "bytes": None, "sha256": None,
    },
    "result_sha256": None,
}
PENDING_PREREQUISITE_SCOPE = (
    "Reviewed evidence-only native fixture run; exact offline packages, six "
    "profiles, deterministic export, removal and same-run cold load are "
    "authorized; OCI upload and every qualification claim remain disabled"
)
READY_PREREQUISITE_SCOPE = (
    "Reviewed hosted fixture evidence authorizes a subsequent successful run to "
    "retain its independently revalidated OCI; native container, OS, release and "
    "signature qualification remain open"
)
OUTPUT_SCOPE = (
    "Hosted development fixture OCI; native container, OS and release "
    "qualification remain open"
)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def exact_record(actual, expected):
    """Compare JSON-shaped policy without bool/number equality aliases."""
    if type(actual) is not type(expected):
        return False
    if isinstance(expected, dict):
        return (set(actual) == set(expected)
                and all(exact_record(actual[key], value)
                        for key, value in expected.items()))
    if isinstance(expected, list):
        return (len(actual) == len(expected)
                and all(exact_record(left, right)
                        for left, right in zip(actual, expected, strict=True)))
    return actual == expected


def exact_hash(value, length=64):
    return (isinstance(value, str)
            and re.fullmatch(r"[a-f0-9]{" + str(length) + r"}", value) is not None)


def sha256(path):
    with Path(path).open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def _file_identity(info):
    return (
        info.st_dev, info.st_ino, info.st_mode, info.st_nlink,
        info.st_size, info.st_mtime_ns, info.st_ctime_ns,
    )


@contextmanager
def _bound_archive_copy(
        source, directory, expected_bytes, expected_sha256, source_dir_fd=None):
    """Copy, authenticate and expose one OCI through a stable private descriptor."""
    source = Path(source)
    directory = Path(directory)
    directory_info = directory.lstat()
    require(directory.is_absolute() and directory.resolve() == directory
            and stat.S_ISDIR(directory_info.st_mode)
            and directory_info.st_uid == os.geteuid()
            and stat.S_IMODE(directory_info.st_mode) == 0o700,
            "native fixture archive staging directory is unsafe")
    directory_fd = os.open(
        directory, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW)
    source_fd = -1
    target_fd = -1
    try:
        source_fd = os.open(
            source if source_dir_fd is None else source.name,
            os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW,
            dir_fd=source_dir_fd)
        source_before = os.fstat(source_fd)
        require(stat.S_ISREG(source_before.st_mode)
                and source_before.st_nlink == 1
                and stat.S_IMODE(source_before.st_mode) == 0o644
                and source_before.st_size == expected_bytes,
                "native fixture upload archive is not one exact regular file")
        target_fd = os.open(
            "bound.oci.tar.gz",
            os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | os.O_NOFOLLOW,
            0o400,
            dir_fd=directory_fd,
        )
        checksum = hashlib.sha256()
        total = 0
        while chunk := os.read(source_fd, 64 * 1024):
            total += len(chunk)
            require(total <= expected_bytes,
                    "native fixture upload archive exceeded its manifest size")
            checksum.update(chunk)
            view = memoryview(chunk)
            while view:
                written = os.write(target_fd, view)
                require(written > 0,
                        "native fixture upload archive copy was truncated")
                view = view[written:]
        os.fsync(target_fd)
        os.fchmod(target_fd, 0o400)
        source_after_copy = os.fstat(source_fd)
        target_before = os.fstat(target_fd)
        require(_file_identity(source_before) == _file_identity(source_after_copy)
                and total == expected_bytes
                and checksum.hexdigest() == expected_sha256
                and stat.S_ISREG(target_before.st_mode)
                and target_before.st_nlink == 1
                and target_before.st_size == expected_bytes
                and stat.S_IMODE(target_before.st_mode) == 0o400,
                "native fixture upload archive changed while it was bound")
        os.lseek(target_fd, 0, os.SEEK_SET)
        with os.fdopen(os.dup(target_fd), "rb") as stream:
            def verify_bound():
                source_after = os.fstat(source_fd)
                target_after = os.fstat(target_fd)
                require(_file_identity(source_before) == _file_identity(source_after)
                        and _file_identity(target_before)
                        == _file_identity(target_after),
                        "bound native fixture archive changed during OCI validation")

            try:
                yield stream, verify_bound
            finally:
                verify_bound()
    finally:
        if target_fd >= 0:
            os.close(target_fd)
        if source_fd >= 0:
            os.close(source_fd)
        os.close(directory_fd)


def canonical(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode()


def unique_json_bytes(raw):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            require(key not in result, "duplicate producer JSON key")
            result[key] = value
        return result

    return json.loads(
        raw, object_pairs_hook=unique,
        parse_constant=lambda item: (_ for _ in ()).throw(
            ValueError("noncanonical producer JSON number")),
    )


def _write_all(descriptor, raw):
    view = memoryview(raw)
    while view:
        written = os.write(descriptor, view)
        require(written > 0, "native fixture file write was truncated")
        view = view[written:]


def _hash_descriptor(descriptor, maximum):
    os.lseek(descriptor, 0, os.SEEK_SET)
    checksum = hashlib.sha256()
    total = 0
    while chunk := os.read(descriptor, 64 * 1024):
        total += len(chunk)
        require(total <= maximum, "native fixture file exceeded its bound")
        checksum.update(chunk)
    os.lseek(descriptor, 0, os.SEEK_SET)
    return total, checksum.hexdigest()


def _identity_record(info, checksum=None):
    record = {
        "device": info.st_dev,
        "inode": info.st_ino,
        "mode": stat.S_IMODE(info.st_mode),
        "links": info.st_nlink,
        "owner": info.st_uid,
        "group": info.st_gid,
        "bytes": info.st_size,
        "mtime_ns": info.st_mtime_ns,
        "ctime_ns": info.st_ctime_ns,
    }
    if checksum is not None:
        record["sha256"] = checksum
    return record


def _default_publication_directory():
    """Create the disk-backed root authority used by hosted publication."""
    require(os.geteuid() == 0,
            "native fixture publication requires root authority")
    parent = DEFAULT_PUBLICATION_ROOT.parent
    parent_info = parent.lstat()
    require(not parent.is_symlink() and parent.resolve() == parent
            and stat.S_ISDIR(parent_info.st_mode)
            and parent_info.st_uid == 0
            and stat.S_IMODE(parent_info.st_mode) & 0o022 == 0,
            "native fixture publication parent is unsafe")
    parent_fd = os.open(
        parent, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW)
    directory_fd = -1
    try:
        require(_file_identity(os.fstat(parent_fd))
                == _file_identity(parent_info),
                "native fixture publication parent changed")
        try:
            os.mkdir(DEFAULT_PUBLICATION_ROOT.name, 0o755, dir_fd=parent_fd)
        except FileExistsError:
            pass
        directory_fd = os.open(
            DEFAULT_PUBLICATION_ROOT.name,
            os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW,
            dir_fd=parent_fd)
        info = os.fstat(directory_fd)
        require(stat.S_ISDIR(info.st_mode) and info.st_uid == 0
                and stat.S_IMODE(info.st_mode) == 0o755,
                "native fixture publication authority is unsafe")
    finally:
        if directory_fd >= 0:
            os.close(directory_fd)
        os.close(parent_fd)
    return DEFAULT_PUBLICATION_ROOT


def _read_private_receipt(path):
    """Descriptor-read one exact receipt below its private authority directory."""
    path = Path(os.path.abspath(os.fspath(path)))
    parent = path.parent
    parent_info = parent.lstat()
    require(path.name == PRODUCER_RECEIPT_NAME
            and parent.is_absolute() and parent.resolve() == parent
            and not parent.is_symlink()
            and stat.S_ISDIR(parent_info.st_mode)
            and parent_info.st_uid == os.geteuid()
            and stat.S_IMODE(parent_info.st_mode) == 0o700,
            "native fixture producer receipt authority is unsafe")
    parent_fd = os.open(
        parent, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW)
    descriptor = -1
    try:
        descriptor = os.open(
            path.name, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW,
            dir_fd=parent_fd)
        before = os.fstat(descriptor)
        require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
                and before.st_uid == os.geteuid()
                and stat.S_IMODE(before.st_mode) == 0o600
                and 0 < before.st_size <= MAX_PRODUCER_RECEIPT_BYTES,
                "native fixture producer receipt is unsafe or oversized")
        raw = bytearray()
        while chunk := os.read(descriptor, 16 * 1024):
            raw.extend(chunk)
            require(len(raw) <= MAX_PRODUCER_RECEIPT_BYTES,
                    "native fixture producer receipt is oversized")
        after = os.fstat(descriptor)
        require(_file_identity(before) == _file_identity(after)
                and len(raw) == before.st_size,
                "native fixture producer receipt changed while reading")
        final_parent = os.fstat(parent_fd)
        require(_file_identity(parent_info) == _file_identity(final_parent),
                "native fixture producer receipt authority changed")
        return unique_json_bytes(bytes(raw)), bytes(raw), {
            "path": path,
            "parent": _file_identity(parent_info),
            "file": _file_identity(before),
        }
    finally:
        if descriptor >= 0:
            os.close(descriptor)
        os.close(parent_fd)


def _recheck_private_receipt(binding):
    path = binding["path"]
    parent = path.parent
    parent_fd = os.open(
        parent, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW)
    descriptor = -1
    try:
        descriptor = os.open(
            path.name, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW,
            dir_fd=parent_fd)
        require(_file_identity(os.fstat(parent_fd)) == binding["parent"]
                and _file_identity(os.fstat(descriptor)) == binding["file"],
                "native fixture producer receipt changed during validation")
    finally:
        if descriptor >= 0:
            os.close(descriptor)
        os.close(parent_fd)


def _validate_producer_receipt(receipt, identity, fixture_source):
    producer = receipt.get("producer") if isinstance(receipt, dict) else None
    archive = receipt.get("archive") if isinstance(receipt, dict) else None
    tested = receipt.get("tested_image") if isinstance(receipt, dict) else None
    image = receipt.get("image") if isinstance(receipt, dict) else None
    require(isinstance(receipt, dict)
            and set(receipt) == PRODUCER_RECEIPT_FIELDS
            and type(receipt.get("schema")) is int and receipt["schema"] == 1
            and receipt.get("source_commit") == identity["source_commit"]
            and producer == {
                "run_id": identity["run_id"],
                "run_attempt": identity["run_attempt"],
                "workflow_id": identity["workflow_id"],
            }
            and receipt.get("fixture_source") == fixture_source
            and isinstance(archive, dict)
            and set(archive) == {"name", "bytes", "sha256"}
            and archive.get("name") == ARCHIVE_NAME
            and type(archive.get("bytes")) is int
            and 0 < archive["bytes"] <= MAX_PRODUCED_ARCHIVE_BYTES
            and exact_hash(archive.get("sha256"))
            and isinstance(tested, dict)
            and set(tested) == {
                "initial_target_digest", "initial_target_media_type",
                "config_digest", "config_media_type",
            }
            and isinstance(tested.get("initial_target_digest"), str)
            and re.fullmatch(r"sha256:[a-f0-9]{64}",
                             tested["initial_target_digest"])
            and tested.get("initial_target_media_type")
            == OCI_MANIFEST_MEDIA_TYPE
            and isinstance(tested.get("config_digest"), str)
            and re.fullmatch(r"sha256:[a-f0-9]{64}", tested["config_digest"])
            and tested.get("config_media_type") == OCI_CONFIG_MEDIA_TYPE
            and isinstance(image, dict)
            and set(image) == {
                "repository", "generated_target_digest",
                "generated_target_media_type", "repo_digest",
            }
            and image.get("repository") == IMAGE_REPOSITORY
            and isinstance(image.get("generated_target_digest"), str)
            and re.fullmatch(r"sha256:[a-f0-9]{64}",
                             image["generated_target_digest"])
            and image.get("generated_target_media_type")
            == OCI_MANIFEST_MEDIA_TYPE
            and image.get("repo_digest")
            == IMAGE_REPOSITORY + "@" + image["generated_target_digest"]
            and len({tested["initial_target_digest"], tested["config_digest"],
                     image["generated_target_digest"]}) == 3
            and receipt.get("cold_load") == {
                "tested_target_removed": True,
                "tested_target_absent": True,
                "network": "none",
                "reference": "manifest-digest",
            }
            and receipt.get("scope") == PRODUCER_RECEIPT_SCOPE,
            "native fixture producer receipt differs from current cold-load evidence")
    return archive, tested, image


def _regular(path, maximum, description):
    path = Path(path)
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1
            and not path.is_symlink() and path.resolve() == path
            and 0 < info.st_size <= maximum,
            description + " must be one bounded direct regular file")
    return info


def _bind_source_work(root, source_work, source_work_identity, environment):
    """Bind the exporter to one direct work directory for this hosted attempt."""
    external = source_work is not None
    if external:
        path = Path(source_work)
        run_id = environment.get("GITHUB_RUN_ID", "")
        run_attempt = environment.get("GITHUB_RUN_ATTEMPT", "")
        prefix = FIXTURE_WORK_PREFIX + run_id + "-" + run_attempt + "-"
        require(
            re.fullmatch(r"[1-9][0-9]*", run_id) is not None
            and re.fullmatch(r"[1-9][0-9]*", run_attempt) is not None
            and path.is_absolute() and path.parent == Path("/tmp")
            and re.fullmatch(
                re.escape(prefix) + r"[a-z0-9_]{8}", path.name) is not None
            and type(source_work_identity) is tuple
            and len(source_work_identity) == 2
            and all(type(value) is int for value in source_work_identity),
            "native fixture source work identity is invalid",
        )
    else:
        require(source_work_identity is None,
                "native fixture source work identity is invalid")
        path = Path(root) / ".cache/container-fixture-work"

    info = path.lstat()
    identity = (info.st_dev, info.st_ino)
    require(
        not path.is_symlink() and stat.S_ISDIR(info.st_mode)
        and path.resolve() == path and info.st_uid == os.geteuid()
        and (not external or stat.S_IMODE(info.st_mode) == 0o711)
        and (not external or source_work_identity == identity),
        "native fixture source work changed or is unsafe",
    )
    return path, identity, stat.S_IMODE(info.st_mode)


def _require_source_work(path, identity, mode):
    """Recheck the bound source directory around each path-based source read."""
    info = Path(path).lstat()
    require(
        not Path(path).is_symlink() and stat.S_ISDIR(info.st_mode)
        and Path(path).resolve() == Path(path) and info.st_uid == os.geteuid()
        and stat.S_IMODE(info.st_mode) == mode
        and (info.st_dev, info.st_ino) == identity,
        "native fixture source work changed or is unsafe",
    )


def _safe_name(name):
    if not isinstance(name, str) or not name:
        return False
    value = PurePosixPath(name)
    return ("\\" not in name and not value.is_absolute() and str(value) == name
            and all(part not in ("", ".", "..") for part in value.parts))


def validate_producer_identity(environment, metadata):
    """Bind output to the active manual hosted run and its repository."""
    require(environment.get("GITHUB_ACTIONS") == "true"
            and environment.get("RUNNER_ENVIRONMENT") == "github-hosted"
            and environment.get("GITHUB_EVENT_NAME") == "workflow_dispatch"
            and environment.get("GITHUB_REPOSITORY") == REPOSITORY["full_name"]
            and exact_hash(environment.get("GITHUB_SHA"), 40)
            and re.fullmatch(r"[1-9][0-9]*",
                             environment.get("GITHUB_RUN_ID", "")) is not None
            and re.fullmatch(r"[1-9][0-9]*",
                             environment.get("GITHUB_RUN_ATTEMPT", "")) is not None
            and isinstance(environment.get("GITHUB_REF_NAME"), str)
            and environment["GITHUB_REF_NAME"]
            and not any(character.isspace()
                        for character in environment["GITHUB_REF_NAME"]),
            "native fixture output requires an exact manual hosted identity")
    repository = metadata.get("repository") if isinstance(metadata, dict) else None
    head_repository = (
        metadata.get("head_repository") if isinstance(metadata, dict) else None)
    require(isinstance(repository, dict) and isinstance(head_repository, dict)
            and type(metadata.get("id")) is int
            and metadata["id"] == int(environment["GITHUB_RUN_ID"])
            and type(metadata.get("run_attempt")) is int
            and metadata["run_attempt"]
            == int(environment["GITHUB_RUN_ATTEMPT"])
            and metadata.get("event") == environment["GITHUB_EVENT_NAME"]
            and metadata.get("path") == PRODUCER_WORKFLOW
            and type(metadata.get("workflow_id")) is int
            and metadata["workflow_id"] > 0
            and metadata.get("head_sha") == environment["GITHUB_SHA"]
            and metadata.get("head_branch") == environment["GITHUB_REF_NAME"]
            and metadata.get("status") == "in_progress"
            and metadata.get("conclusion") is None
            and type(repository.get("id")) is int
            and repository["id"] == REPOSITORY["id"]
            and repository.get("full_name") == REPOSITORY["full_name"]
            and type(head_repository.get("id")) is int
            and head_repository["id"] == REPOSITORY["id"]
            and head_repository.get("full_name") == REPOSITORY["full_name"],
            "current native fixture producer metadata changed")
    return {
        "source_commit": environment["GITHUB_SHA"],
        "run_id": int(environment["GITHUB_RUN_ID"]),
        "run_attempt": int(environment["GITHUB_RUN_ATTEMPT"]),
        "workflow_id": metadata["workflow_id"],
    }


def load_producer_metadata(path):
    info = _regular(path, 4 * 1024**2, "producer run metadata")
    raw = Path(path).read_bytes()
    require(len(raw) == info.st_size, "producer run metadata changed while reading")
    value = unique_json_bytes(raw)
    require(isinstance(value, dict), "producer run metadata must be an object")
    return value


def record_producer_receipt(
        root, receipt_directory, initial_target_digest, exported, cold_absence,
        cold_image, environment=None, authority_root=None):
    """Retain root-owned authority from the real export and same-run cold load."""
    root = Path(root).resolve()
    authority_root = Path(
        root if authority_root is None else authority_root).resolve()
    environment = dict(os.environ if environment is None else environment)
    identity = validate_producer_identity(
        environment,
        load_producer_metadata(
            authority_root / ".cache/container-fixture-producer-run.json"))
    fixture_source = load_fixture_pin(authority_root)
    require(isinstance(exported, dict)
            and exported.get("built") is True
            and exported.get("qualified") is False
            and exported.get("container_qualified") is False
            and exported.get("os_qualified") is False
            and exported.get("release_qualified") is False
            and exported.get("signature_qualified") is False
            and exported.get("source_commit") == identity["source_commit"]
            and exported.get("producer") == {
                "run_id": identity["run_id"],
                "run_attempt": identity["run_attempt"],
                "workflow_id": identity["workflow_id"],
            }, "native fixture export differs from the current producer")
    archive_record = exported.get("archive")
    tested_image = exported.get("tested_image")
    image = exported.get("image")
    descriptor = (
        cold_image.get("Descriptor") if isinstance(cold_image, dict) else None)
    require(isinstance(archive_record, dict)
            and set(archive_record) == {"name", "bytes", "sha256"}
            and archive_record.get("name") == ARCHIVE_NAME
            and isinstance(tested_image, dict)
            and tested_image.get("initial_target_digest")
            == initial_target_digest
            and cold_absence == {
                "tested_target_digest": initial_target_digest,
                "tested_target_removed": True,
                "tested_target_absent": True,
            }
            and isinstance(image, dict)
            and isinstance(descriptor, dict)
            and cold_image.get("Id") == image.get("generated_target_digest")
            and descriptor.get("digest") == image.get("generated_target_digest")
            and descriptor.get("mediaType")
            == image.get("generated_target_media_type")
            and cold_image.get("RepoDigests") == [image.get("repo_digest")],
            "native fixture cold load differs from the current export")
    archive_path = (
        root / ".cache/container-native-fixture-output" / ARCHIVE_NAME)
    archive_fd = os.open(
        archive_path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
    try:
        archive_before = os.fstat(archive_fd)
        require(stat.S_ISREG(archive_before.st_mode)
                and archive_before.st_nlink == 1
                and stat.S_IMODE(archive_before.st_mode) == 0o644,
                "native fixture receipt archive is unsafe")
        archive_bytes, archive_sha256 = _hash_descriptor(
            archive_fd, MAX_PRODUCED_ARCHIVE_BYTES)
        archive_after = os.fstat(archive_fd)
        require(_file_identity(archive_before) == _file_identity(archive_after)
                and archive_bytes == archive_record.get("bytes")
                and archive_sha256 == archive_record.get("sha256"),
                "native fixture receipt archive differs from the current export")
    finally:
        os.close(archive_fd)
    receipt = {
        "schema": 1,
        "source_commit": identity["source_commit"],
        "producer": {
            "run_id": identity["run_id"],
            "run_attempt": identity["run_attempt"],
            "workflow_id": identity["workflow_id"],
        },
        "fixture_source": fixture_source,
        "archive": {
            "name": ARCHIVE_NAME,
            "bytes": archive_bytes,
            "sha256": archive_sha256,
        },
        "tested_image": tested_image,
        "image": image,
        "cold_load": {
            "tested_target_removed": True,
            "tested_target_absent": True,
            "network": "none",
            "reference": "manifest-digest",
        },
        "scope": PRODUCER_RECEIPT_SCOPE,
    }
    _validate_producer_receipt(receipt, identity, fixture_source)
    raw = canonical(receipt)
    require(len(raw) <= MAX_PRODUCER_RECEIPT_BYTES,
            "native fixture producer receipt is oversized")

    receipt_directory = Path(
        os.path.abspath(os.fspath(receipt_directory)))
    parent = receipt_directory.parent
    parent_info = parent.lstat()
    require(receipt_directory.name
            and receipt_directory.resolve(strict=False) == receipt_directory
            and not receipt_directory.exists()
            and not receipt_directory.is_symlink()
            and parent.is_absolute() and parent.resolve() == parent
            and not parent.is_symlink()
            and stat.S_ISDIR(parent_info.st_mode)
            and parent_info.st_uid == os.geteuid()
            and stat.S_IMODE(parent_info.st_mode) & 0o022 == 0,
            "native fixture producer receipt destination is unsafe")
    parent_fd = os.open(
        parent, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW)
    directory_fd = -1
    receipt_fd = -1
    created = False
    try:
        require(_file_identity(os.fstat(parent_fd))
                == _file_identity(parent_info),
                "native fixture producer receipt destination changed")
        os.mkdir(receipt_directory.name, 0o700, dir_fd=parent_fd)
        created = True
        directory_fd = os.open(
            receipt_directory.name,
            os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW,
            dir_fd=parent_fd)
        directory_info = os.fstat(directory_fd)
        require(stat.S_ISDIR(directory_info.st_mode)
                and directory_info.st_uid == os.geteuid()
                and stat.S_IMODE(directory_info.st_mode) == 0o700,
                "native fixture producer receipt directory is unsafe")
        receipt_fd = os.open(
            PRODUCER_RECEIPT_NAME,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC
            | os.O_NOFOLLOW,
            0o600, dir_fd=directory_fd)
        _write_all(receipt_fd, raw)
        os.fchmod(receipt_fd, 0o600)
        os.fsync(receipt_fd)
        receipt_info = os.fstat(receipt_fd)
        require(stat.S_ISREG(receipt_info.st_mode)
                and receipt_info.st_uid == os.geteuid()
                and receipt_info.st_nlink == 1
                and stat.S_IMODE(receipt_info.st_mode) == 0o600
                and receipt_info.st_size == len(raw),
                "native fixture producer receipt was not retained exactly")
        os.fsync(directory_fd)
    except BaseException:
        if receipt_fd >= 0:
            os.close(receipt_fd)
            receipt_fd = -1
        if directory_fd >= 0:
            try:
                os.unlink(PRODUCER_RECEIPT_NAME, dir_fd=directory_fd)
            except FileNotFoundError:
                pass
            os.close(directory_fd)
            directory_fd = -1
        if created:
            try:
                os.rmdir(receipt_directory.name, dir_fd=parent_fd)
            except FileNotFoundError:
                pass
        raise
    finally:
        if receipt_fd >= 0:
            os.close(receipt_fd)
        if directory_fd >= 0:
            os.close(directory_fd)
        os.close(parent_fd)
    receipt_path = receipt_directory / PRODUCER_RECEIPT_NAME
    observed, observed_raw, _ = _read_private_receipt(receipt_path)
    require(observed == receipt and observed_raw == raw,
            "native fixture producer receipt changed after retention")
    return {
        "path": str(receipt_path),
        "sha256": hashlib.sha256(raw).hexdigest(),
        "record": receipt,
    }


def load_image_inspect(path):
    info = _regular(path, MAX_INSPECT_BYTES, "tested image inspection")
    raw = Path(path).read_bytes()
    require(len(raw) == info.st_size,
            "tested image inspection changed while reading")
    value = unique_json_bytes(raw)
    require(isinstance(value, list) and len(value) == 1
            and isinstance(value[0], dict),
            "tested image inspection must contain exactly one image")
    return value[0]


def load_prerequisites(root, fixture_source):
    """Validate the reviewed evidence-only producer authorization."""
    path = Path(root) / "image/container/native-fixture-build.lock.json"
    info = _regular(path, MAX_MANIFEST_BYTES, "native fixture build prerequisite")
    raw = path.read_bytes()
    require(len(raw) == info.st_size,
            "native fixture build prerequisite changed while reading")
    value = unique_json_bytes(raw)
    require(isinstance(value, dict) and set(value) == PREREQUISITE_FIELDS
            and type(value.get("schema")) is int and value["schema"] == 3
            and value.get("state") in {"run-ready", "artifact-ready"}
            and value.get("selected") is False
            and value.get("built") is False
            and value.get("qualified") is False
            and value.get("container_qualified") is False
            and value.get("os_qualified") is False
            and value.get("release_qualified") is False
            and value.get("signature_qualified") is False
            and exact_record(value.get("fixture_source"), fixture_source)
            and exact_record(
                value.get("package_selection"), PACKAGE_SELECTION_POLICY)
            and exact_record(value.get("limits"), PREREQUISITE_LIMITS)
            and exact_record(value.get("execution"), EXECUTION_POLICY)
            and exact_record(value.get("cold_load"), COLD_LOAD_POLICY)
            and isinstance(value.get("evidence_review"), dict)
            and isinstance(value.get("artifact_upload"), dict),
            "native fixture build prerequisite slot changed or made a claim")
    review = value["evidence_review"]
    if value["state"] == "run-ready":
        require(exact_record(review, PENDING_EVIDENCE_REVIEW)
                and exact_record(
                    value["artifact_upload"], PENDING_ARTIFACT_UPLOAD_POLICY)
                and value.get("scope") == PENDING_PREREQUISITE_SCOPE,
                "pending native fixture evidence review changed or enabled upload")
    else:
        workflow = review.get("workflow") if isinstance(review, dict) else None
        producer = review.get("producer") if isinstance(review, dict) else None
        artifact = review.get("artifact") if isinstance(review, dict) else None
        require(set(review) == set(PENDING_EVIDENCE_REVIEW)
                and review.get("state") == "reviewed"
                and isinstance(workflow, dict)
                and set(workflow) == {"id", "path"}
                and type(workflow.get("id")) is int and workflow["id"] > 0
                and workflow.get("path") == PRODUCER_WORKFLOW
                and isinstance(producer, dict)
                and set(producer) == set(PENDING_EVIDENCE_REVIEW["producer"])
                and type(producer.get("run_id")) is int
                and producer["run_id"] > 0
                and type(producer.get("run_attempt")) is int
                and producer["run_attempt"] > 0
                and producer.get("event") == "workflow_dispatch"
                and exact_hash(producer.get("head_sha"), 40)
                and isinstance(producer.get("head_branch"), str)
                and producer["head_branch"]
                and not any(character.isspace()
                            for character in producer["head_branch"])
                and producer.get("status") == "completed"
                and producer.get("conclusion") == "success"
                and isinstance(artifact, dict)
                and set(artifact) == set(PENDING_EVIDENCE_REVIEW["artifact"])
                and type(artifact.get("id")) is int and artifact["id"] > 0
                and artifact.get("name") == "container-fixture-evidence"
                and type(artifact.get("bytes")) is int
                and 0 < artifact["bytes"] <= 64 * 1024**2
                and exact_hash(artifact.get("sha256"))
                and exact_hash(review.get("result_sha256"))
                and exact_record(
                    value["artifact_upload"], READY_ARTIFACT_UPLOAD_POLICY)
                and value.get("scope") == READY_PREREQUISITE_SCOPE,
                "reviewed native fixture evidence or upload authorization changed")
    return {
        "ready": True,
        "execution": dict(EXECUTION_POLICY),
        "cold_load": dict(COLD_LOAD_POLICY),
        "evidence_review": review,
        "artifact_upload": value["artifact_upload"],
    }


def preflight_fixture_output(root):
    """Bind the exact offline inputs before authorizing image work."""
    from image.container import ubuntu_fixture_inputs as package_inputs

    root = Path(root).resolve()
    try:
        package_lock = package_inputs.load_lock(root)
        package_status = package_inputs.validate_lock(root, package_lock)
    except (OSError, ValueError) as error:
        raise ValueError(
            "native fixture producer is blocked: "
            "offline-ubuntu-package-selection: " + str(error)) from error
    require(package_status.get("ready") is True
            and package_status.get("status") == "selected",
            "native fixture producer is blocked: "
            "offline-ubuntu-package-selection")
    fixture_source = load_fixture_pin(root)
    prerequisites = load_prerequisites(root, fixture_source)
    package_path = root / PACKAGE_SELECTION_POLICY["path"]
    require(sha256(package_path) == PACKAGE_SELECTION_POLICY["sha256"],
            "selected package lock differs from reviewed prerequisite")
    return prerequisites


def _tar_members(stream):
    members = {}
    for row in stream:
        name = (row.name[:-1]
                if row.isdir() and row.name.endswith("/") else row.name)
        require(len(members) < MAX_DOCKER_MEMBERS and name not in members
                and _safe_name(name)
                and not row.pax_headers and not getattr(row, "sparse", None)
                and (row.isfile() or row.isdir()),
                "Docker archive contains an unsafe, duplicate or excessive member")
        row.name = name
        members[name] = row
    return members


def _read_member(stream, row, maximum):
    require(row.isfile() and 0 < row.size <= maximum,
            "Docker archive JSON member is missing or oversized")
    with stream.extractfile(row) as source:
        raw = source.read(maximum + 1)
    require(len(raw) == row.size, "Docker archive member changed while reading")
    return raw


def _member_digest(stream, row):
    require(row.isfile() and 0 < row.size <= MAX_DOCKER_ARCHIVE_BYTES,
            "Docker image layer is missing or oversized")
    checksum = hashlib.sha256()
    count = 0
    with stream.extractfile(row) as source:
        while block := source.read(1024**2):
            count += len(block)
            require(count <= row.size, "Docker image layer grew while reading")
            checksum.update(block)
    require(count == row.size, "Docker image layer was truncated")
    return checksum.hexdigest()


def _descriptor(value, media_types, description, allow_platform=False):
    """Validate one local SHA-256 OCI descriptor without remote transports."""
    require(isinstance(value, dict)
            and {"mediaType", "digest", "size"}.issubset(value)
            and set(value) <= ({"mediaType", "digest", "size", "annotations"}
                               | ({"platform"} if allow_platform else set()))
            and value.get("mediaType") in media_types
            and isinstance(value.get("digest"), str)
            and value["digest"].startswith("sha256:")
            and exact_hash(value["digest"].removeprefix("sha256:"))
            and type(value.get("size")) is int and 0 < value["size"]
            <= MAX_DOCKER_ARCHIVE_BYTES,
            description + " descriptor is malformed or unsupported")
    annotations = value.get("annotations")
    require(annotations is None or (
        isinstance(annotations, dict)
        and all(isinstance(key, str) and key
                and isinstance(item, str)
                for key, item in annotations.items())),
        description + " descriptor annotations are malformed")
    return dict(value)


def _blob_name(value):
    return "blobs/sha256/" + value.removeprefix("sha256:")


def _verified_blob(stream, members, descriptor, maximum, description):
    name = _blob_name(descriptor["digest"])
    row = members.get(name)
    require(row is not None and row.isfile()
            and row.size == descriptor["size"] and row.size <= maximum,
            description + " blob path or size differs from its descriptor")
    require(_member_digest(stream, row) == descriptor["digest"].removeprefix("sha256:"),
            description + " blob differs from its descriptor digest")
    return name, row


def _layer_diff_id(stream, row, compressed, maximum):
    """Hash one bounded layer's uncompressed tar stream without retaining it."""
    checksum = hashlib.sha256()
    count = 0
    try:
        with stream.extractfile(row) as source:
            content = gzip.GzipFile(fileobj=source, mode="rb") if compressed else source
            while block := content.read(1024**2):
                count += len(block)
                require(count <= maximum,
                        "uncompressed Docker layer exceeded its aggregate bound")
                checksum.update(block)
            if compressed:
                content.close()
    except (EOFError, OSError) as error:
        raise ValueError("Docker gzip layer is malformed") from error
    require(count > 0, "Docker layer expanded to an empty payload")
    return "sha256:" + checksum.hexdigest(), count


def inspect_docker_archive(path, initial_target_digest, image_inspect):
    """Validate the exact OCI graph exported by Docker's containerd image store."""
    require(isinstance(initial_target_digest, str)
            and initial_target_digest.startswith("sha256:")
            and exact_hash(initial_target_digest.removeprefix("sha256:")),
            "tested fixture initial target digest is invalid")
    inspected_descriptor = (
        image_inspect.get("Descriptor") if isinstance(image_inspect, dict)
        else None)
    inspected_rootfs = (
        image_inspect.get("RootFS") if isinstance(image_inspect, dict)
        else None)
    require(isinstance(inspected_descriptor, dict)
            and inspected_descriptor.get("digest") == initial_target_digest
            and inspected_descriptor.get("mediaType") == OCI_MANIFEST_MEDIA_TYPE
            and type(inspected_descriptor.get("size")) is int
            and inspected_descriptor["size"] > 0
            and image_inspect.get("Id") == initial_target_digest
            and image_inspect.get("Architecture") == "amd64"
            and image_inspect.get("Os") == "linux"
            and image_inspect.get("RepoDigests") == []
            and isinstance(inspected_rootfs, dict)
            and inspected_rootfs.get("Type") == "layers"
            and isinstance(inspected_rootfs.get("Layers"), list),
            "pre-save fixture inspection differs from the initial OCI target")
    info = _regular(path, MAX_DOCKER_ARCHIVE_BYTES, "Docker image archive")
    initial = (info.st_dev, info.st_ino, info.st_mode, info.st_nlink,
               info.st_size, info.st_mtime_ns)
    with tarfile.open(path, "r:") as stream:
        members = _tar_members(stream)
        require("oci-layout" in members and "index.json" in members,
                "Docker archive omitted its OCI layout or index")
        layout = unique_json_bytes(
            _read_member(stream, members["oci-layout"], MAX_DOCKER_MANIFEST_BYTES))
        require(layout == {"imageLayoutVersion": "1.0.0"},
                "Docker archive uses an unsupported OCI layout")
        index = unique_json_bytes(
            _read_member(stream, members["index.json"], MAX_DOCKER_MANIFEST_BYTES))
        require(set(index) in ({"schemaVersion", "manifests"},
                               {"schemaVersion", "mediaType", "manifests"})
                and index.get("schemaVersion") == 2
                and index.get("mediaType", "application/vnd.oci.image.index.v1+json")
                == "application/vnd.oci.image.index.v1+json"
                and isinstance(index.get("manifests"), list)
                and len(index["manifests"]) == 1,
                "Docker archive must select exactly one OCI image manifest")
        initial_descriptor = _descriptor(
            index["manifests"][0], {OCI_MANIFEST_MEDIA_TYPE}, "initial target",
            allow_platform=True)
        platform = initial_descriptor.pop("platform", None)
        require(platform is None or platform == {"architecture": "amd64", "os": "linux"},
                "initial target platform is not Linux/amd64")
        require(initial_descriptor["digest"] == initial_target_digest
                and initial_descriptor["size"] == inspected_descriptor["size"],
                "Docker index target differs from the tested initial target")
        target_name, target_row = _verified_blob(
            stream, members, initial_descriptor,
            MAX_DOCKER_MANIFEST_BYTES, "initial target")
        manifest_raw = _read_member(stream, target_row, MAX_DOCKER_MANIFEST_BYTES)
        manifest = unique_json_bytes(manifest_raw)
        require(set(manifest) in (
            {"schemaVersion", "mediaType", "config", "layers"},
            {"schemaVersion", "mediaType", "config", "layers", "annotations"})
            and manifest.get("schemaVersion") == 2
            and manifest.get("mediaType") == OCI_MANIFEST_MEDIA_TYPE
            and isinstance(manifest.get("layers"), list)
            and 0 < len(manifest["layers"]) <= MAX_LAYERS,
            "initial target is not one supported OCI image manifest")
        annotations = manifest.get("annotations", {})
        require(isinstance(annotations, dict)
                and SOURCE_TARGET_ANNOTATION not in annotations
                and all(isinstance(key, str) and key
                        and isinstance(value, str)
                        for key, value in annotations.items()),
                "initial target annotations are malformed or reserve the source binding")
        config_descriptor = _descriptor(
            manifest.get("config"), {OCI_CONFIG_MEDIA_TYPE}, "config")
        config_name, config_row = _verified_blob(
            stream, members, config_descriptor, MAX_CONFIG_BYTES, "config")
        config_raw = _read_member(stream, config_row, MAX_CONFIG_BYTES)
        config = unique_json_bytes(config_raw)
        rootfs = config.get("rootfs") if isinstance(config, dict) else None
        require(config.get("architecture") == "amd64"
                and config.get("os") == "linux"
                and isinstance(rootfs, dict)
                and set(rootfs) >= {"type", "diff_ids"}
                and rootfs.get("type") == "layers"
                and isinstance(rootfs.get("diff_ids"), list)
                and len(rootfs["diff_ids"]) == len(manifest["layers"])
                and rootfs["diff_ids"] == inspected_rootfs["Layers"]
                and all(isinstance(value, str)
                        and value.startswith("sha256:")
                        and exact_hash(value.removeprefix("sha256:"))
                        for value in rootfs["diff_ids"]),
                "Docker config is not the inspected Linux/amd64 layered image")
        layer_records = []
        uncompressed_total = 0
        for descriptor, expected_diff_id in zip(
                manifest["layers"], rootfs["diff_ids"], strict=True):
            layer_descriptor = _descriptor(
                descriptor, set(OCI_LAYER_MEDIA_TYPES), "layer")
            layer_name, layer_row = _verified_blob(
                stream, members, layer_descriptor,
                MAX_DOCKER_ARCHIVE_BYTES, "layer")
            diff_id, uncompressed_bytes = _layer_diff_id(
                stream, layer_row,
                OCI_LAYER_MEDIA_TYPES[layer_descriptor["mediaType"]],
                MAX_PRODUCED_OCI_BYTES - uncompressed_total)
            require(diff_id == expected_diff_id,
                    "Docker layer differs from its config diff ID")
            uncompressed_total += uncompressed_bytes
            layer_records.append({
                "descriptor": layer_descriptor,
                "source": layer_name,
                "diff_id": diff_id,
                "uncompressed_bytes": uncompressed_bytes,
            })
        identities = {
            initial_target_digest, config_descriptor["digest"],
            *(row["descriptor"]["digest"] for row in layer_records),
        }
        require(initial_target_digest != config_descriptor["digest"],
                "initial target and config identities overlap")
        require(config_descriptor["digest"] not in {
            row["descriptor"]["digest"] for row in layer_records
        }, "config and layer identities overlap")
        referenced = {target_name, config_name}
        referenced.update(row["source"] for row in layer_records)
        blob_members = {
            name for name, row in members.items()
            if row.isfile() and name.startswith("blobs/")
        }
        require(blob_members == referenced,
                "Docker archive contains an unreferenced or missing OCI blob")
        allowed_files = referenced | {
            "oci-layout", "index.json", "manifest.json", "repositories",
        }
        allowed_directories = {"blobs", "blobs/sha256"}
        require(all((row.isfile() and name in allowed_files)
                    or (row.isdir() and name in allowed_directories)
                    for name, row in members.items()),
                "Docker archive contains an unexpected OCI member")
        for name in ("manifest.json", "repositories"):
            if name in members:
                _read_member(stream, members[name], MAX_DOCKER_MANIFEST_BYTES)
        unique_descriptors = {}
        for descriptor in [config_descriptor] + [
                row["descriptor"] for row in layer_records]:
            prior = unique_descriptors.setdefault(
                descriptor["digest"], descriptor)
            require(prior == descriptor,
                    "repeated OCI blob digest changed its descriptor")
        expanded = (
            sum(value["size"] for value in unique_descriptors.values())
            + 2 * MAX_MANIFEST_BYTES + 1024)
        require(expanded <= MAX_PRODUCED_OCI_BYTES,
                "referenced OCI bytes exceed the expanded producer bound")
    final = Path(path).stat()
    require(initial == (
        final.st_dev, final.st_ino, final.st_mode, final.st_nlink,
        final.st_size, final.st_mtime_ns),
        "Docker image archive changed while it was inspected")
    return {
        "initial_target_digest": initial_target_digest,
        "initial_target_media_type": initial_descriptor["mediaType"],
        "config_descriptor": config_descriptor,
        "config_source": config_name,
        "manifest_annotations": dict(annotations),
        "layers": layer_records,
        "expanded_bytes_upper_bound": expanded,
        "identities": identities,
    }


class _BoundedWriter:
    """Stop gzip output before it can exceed the retained compressed bound."""

    def __init__(self, output, maximum):
        self.output = output
        self.maximum = maximum
        self.count = 0

    def write(self, raw):
        require(self.count + len(raw) <= self.maximum,
                "generated OCI archive exceeded its compressed bound")
        written = self.output.write(raw)
        require(written == len(raw), "generated OCI archive write was truncated")
        self.count += written
        return written

    def flush(self):
        return self.output.flush()

    def tell(self):
        return self.count


def _tar_row(name, size=0, directory=False):
    row = tarfile.TarInfo(name)
    row.size = size
    row.mode = 0o700 if directory else 0o600
    row.mtime = 0
    row.uid = row.gid = 0
    row.uname = row.gname = ""
    if directory:
        row.type = tarfile.DIRTYPE
    return row


def _add_bytes(output, name, raw):
    output.addfile(_tar_row(name, len(raw)), io.BytesIO(raw))


def _generated_graph(inspected):
    """Describe the deterministic OCI graph derived from the tested source target."""
    annotations = dict(inspected["manifest_annotations"])
    annotations[SOURCE_TARGET_ANNOTATION] = inspected["initial_target_digest"]
    manifest_raw = canonical({
        "schemaVersion": 2,
        "mediaType": inspected["initial_target_media_type"],
        "config": dict(inspected["config_descriptor"]),
        "layers": [dict(row["descriptor"]) for row in inspected["layers"]],
        "annotations": annotations,
    })
    generated_target_digest = "sha256:" + hashlib.sha256(manifest_raw).hexdigest()
    require(generated_target_digest not in inspected["identities"],
            "initial target, config, layers and generated target identities overlap")
    index_raw = canonical({
        "schemaVersion": 2,
        "manifests": [{
            "mediaType": inspected["initial_target_media_type"],
            "digest": generated_target_digest,
            "size": len(manifest_raw),
            "annotations": {
                "org.opencontainers.image.ref.name": QUALIFICATION_REFERENCE,
            },
        }],
    })
    selected = {
        _blob_name(inspected["config_descriptor"]["digest"]):
        inspected["config_source"],
    }
    selected_sizes = {
        _blob_name(inspected["config_descriptor"]["digest"]):
        inspected["config_descriptor"]["size"],
    }
    for row in inspected["layers"]:
        descriptor = row["descriptor"]
        target_name = _blob_name(descriptor["digest"])
        if target_name in selected:
            require(selected_sizes[target_name] == descriptor["size"],
                    "repeated OCI blob identity changed size")
            continue
        selected[target_name] = row["source"]
        selected_sizes[target_name] = descriptor["size"]
    return {
        "layout_raw": b'{"imageLayoutVersion":"1.0.0"}',
        "index_raw": index_raw,
        "manifest_raw": manifest_raw,
        "generated_target_digest": generated_target_digest,
        "selected": selected,
        "selected_sizes": selected_sizes,
    }


def verify_generated_oci(path, inspected, exported):
    """Recheck every generated descriptor, blob and source-target binding."""
    expected = _generated_graph(inspected)
    require(exported == {
        "initial_target_digest": inspected["initial_target_digest"],
        "initial_target_media_type": inspected["initial_target_media_type"],
        "config_digest": inspected["config_descriptor"]["digest"],
        "config_media_type": inspected["config_descriptor"]["mediaType"],
        "generated_target_digest": expected["generated_target_digest"],
        "generated_target_media_type": inspected["initial_target_media_type"],
        "repo_digest": IMAGE_REPOSITORY + "@" + expected["generated_target_digest"],
    }, "generated OCI identity record differs from its exact graph")
    with tarfile.open(path, "r:gz") as stream:
        members = _tar_members(stream)
        generated_name = _blob_name(expected["generated_target_digest"])
        expected_files = {
            "oci-layout", "index.json", generated_name,
            *expected["selected"],
        }
        require(set(members) == expected_files | {"blobs", "blobs/sha256"}
                and members["blobs"].isdir()
                and members["blobs/sha256"].isdir()
                and all(members[name].isfile() for name in expected_files),
                "generated OCI contains an unexpected, missing or mistyped member")
        require(_read_member(
            stream, members["oci-layout"], MAX_DOCKER_MANIFEST_BYTES)
            == expected["layout_raw"]
            and _read_member(
                stream, members["index.json"], MAX_DOCKER_MANIFEST_BYTES)
            == expected["index_raw"]
            and _read_member(
                stream, members[generated_name], MAX_DOCKER_MANIFEST_BYTES)
            == expected["manifest_raw"],
            "generated OCI metadata differs from the deterministic graph")
        require(_member_digest(stream, members[generated_name])
                == expected["generated_target_digest"].removeprefix("sha256:"),
                "generated OCI target digest differs from its blob")
        for target_name, size in expected["selected_sizes"].items():
            row = members[target_name]
            require(row.size == size
                    and _member_digest(stream, row) == target_name.rsplit("/", 1)[1],
                    "generated OCI retained blob differs from its descriptor")
    return {
        "generated_target_digest": expected["generated_target_digest"],
        "config_digest": inspected["config_descriptor"]["digest"],
        "layers": len(inspected["layers"]),
        "blobs": len(expected["selected"]) + 1,
    }


def write_oci_archive(docker_archive, target, inspected):
    """Stream exact source config/layer blobs into one bounded OCI archive."""
    target = Path(target)
    require(not target.exists() and not target.is_symlink()
            and target.parent.is_dir() and target.parent.resolve() == target.parent,
            "OCI destination must be new under a canonical directory")
    graph = _generated_graph(inspected)
    require(
        len(graph["layout_raw"]) + len(graph["index_raw"])
        + len(graph["manifest_raw"]) + sum(graph["selected_sizes"].values())
        <= MAX_PRODUCED_OCI_BYTES,
        "exact referenced OCI bytes exceed the expanded producer bound")
    exported = {
        "initial_target_digest": inspected["initial_target_digest"],
        "initial_target_media_type": inspected["initial_target_media_type"],
        "config_digest": inspected["config_descriptor"]["digest"],
        "config_media_type": inspected["config_descriptor"]["mediaType"],
        "generated_target_digest": graph["generated_target_digest"],
        "generated_target_media_type": inspected["initial_target_media_type"],
        "repo_digest": IMAGE_REPOSITORY + "@" + graph["generated_target_digest"],
    }
    try:
        with tarfile.open(docker_archive, "r:") as source:
            members = _tar_members(source)
            with target.open("xb") as raw_output:
                bounded_output = _BoundedWriter(
                    raw_output, MAX_PRODUCED_ARCHIVE_BYTES)
                with gzip.GzipFile(
                        filename="", mode="wb", compresslevel=1,
                        fileobj=bounded_output, mtime=0) as compressed:
                    with tarfile.open(
                            fileobj=compressed, mode="w|",
                            format=tarfile.USTAR_FORMAT) as output:
                        output.addfile(_tar_row("blobs", directory=True))
                        output.addfile(_tar_row("blobs/sha256", directory=True))
                        _add_bytes(output, "oci-layout", graph["layout_raw"])
                        _add_bytes(output, "index.json", graph["index_raw"])
                        _add_bytes(
                            output, _blob_name(graph["generated_target_digest"]),
                            graph["manifest_raw"])
                        for target_name, source_name in graph["selected"].items():
                            row = members.get(source_name)
                            require(row is not None and row.isfile()
                                    and row.size == graph["selected_sizes"][target_name],
                                    "Docker archive changed before OCI export")
                            with source.extractfile(row) as content:
                                output.addfile(_tar_row(target_name, row.size), content)
        info = _regular(
            target, MAX_PRODUCED_ARCHIVE_BYTES, "generated OCI archive")
        require(info.st_size <= MAX_PRODUCED_ARCHIVE_BYTES,
                "generated OCI archive exceeds its retained bound")
        verify_generated_oci(target, inspected, exported)
        return exported
    except BaseException:
        target.unlink(missing_ok=True)
        raise


def _export_fixture_output(
        root, initial_target_digest, environment=None, available_bytes=None,
        authority_root=None, source_work=None, source_work_identity=None):
    """Create exact upload members after separately reviewed prerequisites."""
    root = Path(root).resolve()
    authority_root = Path(
        root if authority_root is None else authority_root).resolve()
    environment = dict(os.environ if environment is None else environment)
    cache = root / ".cache"
    source_work, bound_source_identity, source_mode = _bind_source_work(
        root, source_work, source_work_identity, environment)
    docker_archive = source_work / DOCKER_ARCHIVE_NAME
    inspect_path = source_work / "fixture-image-inspect.json"
    metadata_path = (
        authority_root / ".cache/container-fixture-producer-run.json")
    output = cache / "container-native-fixture-output"
    require(cache.is_dir() and not cache.is_symlink() and cache.resolve() == cache,
            "native fixture producer cache is not canonical")
    require(not output.exists() and not output.is_symlink(),
            "native fixture output destination already exists")
    free = shutil.disk_usage(cache).free if available_bytes is None else available_bytes
    require(type(free) is int and free >= MIN_FREE_AFTER_SAVE,
            "native fixture producer lacks bounded output and verification space")
    identity = validate_producer_identity(
        environment, load_producer_metadata(metadata_path))
    fixture_source = load_fixture_pin(authority_root)
    _require_source_work(source_work, bound_source_identity, source_mode)
    image_inspect = load_image_inspect(inspect_path)
    _require_source_work(source_work, bound_source_identity, source_mode)
    inspected = inspect_docker_archive(
        docker_archive, initial_target_digest, image_inspect)
    _require_source_work(source_work, bound_source_identity, source_mode)
    output.mkdir(mode=0o755)
    archive = output / ARCHIVE_NAME
    verify = output / "verified-oci"
    try:
        exported = write_oci_archive(docker_archive, archive, inspected)
        _require_source_work(source_work, bound_source_identity, source_mode)
        tested_image = {
            key: exported[key] for key in (
                "initial_target_digest", "initial_target_media_type",
                "config_digest", "config_media_type",
            )
        }
        image = {
            "repository": IMAGE_REPOSITORY,
            **{key: exported[key] for key in (
                "generated_target_digest", "generated_target_media_type",
                "repo_digest",
            )},
        }
        archive_binding = {
            "name": ARCHIVE_NAME,
            "bytes": archive.stat().st_size,
            "sha256": sha256(archive),
        }
        manifest = {
            "schema": 1,
            "built": True,
            "qualified": False,
            "container_qualified": False,
            "os_qualified": False,
            "release_qualified": False,
            "signature_qualified": False,
            "source_commit": identity["source_commit"],
            "producer": {
                "run_id": identity["run_id"],
                "run_attempt": identity["run_attempt"],
                "workflow_id": identity["workflow_id"],
            },
            "fixture_source": fixture_source,
            "archive": archive_binding,
            "tested_image": tested_image,
            "image": image,
            "scope": MANIFEST_SCOPE,
        }
        manifest_raw = (json.dumps(manifest, indent=2) + "\n").encode()
        require(len(manifest_raw) <= MAX_MANIFEST_BYTES,
                "generated fixture manifest is oversized")
        selection = {
            "producer": {
                "run_id": identity["run_id"],
                "run_attempt": identity["run_attempt"],
                "head_sha": identity["source_commit"],
            },
            "workflow": {"id": identity["workflow_id"]},
            "fixture_source": fixture_source,
            "manifest": {
                "sha256": hashlib.sha256(manifest_raw).hexdigest(),
                "archive": archive_binding,
            },
        }
        validate_generated_manifest(manifest, manifest_raw, selection)
        (output / "manifest.json").write_bytes(manifest_raw)
        (output / "manifest.json").chmod(0o644)
        archive.chmod(0o644)
        verified = unpack_oci(
            archive, verify, image["generated_target_digest"],
            tested_image["config_digest"],
            max_bytes=MAX_PRODUCED_OCI_BYTES)
        require(verified.get("root_filesystem_extracted") is False
                and verified.get("config_digest") == tested_image["config_digest"]
                and verified.get("manifest_digest")
                == image["generated_target_digest"],
                "generated OCI failed its independent bounded verification")
        shutil.rmtree(verify)
        require({path.name for path in output.iterdir()}
                == {"manifest.json", ARCHIVE_NAME},
                "native fixture output contains unexpected members")
        output.chmod(0o755)
        return {
            "schema": 1,
            "built": True,
            "qualified": False,
            "container_qualified": False,
            "os_qualified": False,
            "release_qualified": False,
            "signature_qualified": False,
            "source_commit": identity["source_commit"],
            "producer": manifest["producer"],
            "archive": archive_binding,
            "tested_image": manifest["tested_image"],
            "image": manifest["image"],
            "scope": OUTPUT_SCOPE,
        }
    except BaseException:
        shutil.rmtree(output)
        raise


@contextmanager
def _publication_guard(publication_root, identity):
    """Publish exact authenticated bytes no-replace and remove on later failure."""
    publication_root = Path(
        os.path.abspath(os.fspath(publication_root)))
    root_info = publication_root.lstat()
    require(publication_root.is_absolute()
            and publication_root.resolve() == publication_root
            and not publication_root.is_symlink()
            and stat.S_ISDIR(root_info.st_mode)
            and root_info.st_uid == os.geteuid()
            and stat.S_IMODE(root_info.st_mode) & 0o022 == 0,
            "native fixture publication root is unsafe")
    name = (PUBLICATION_PREFIX + str(identity["run_id"]) + "-"
            + str(identity["run_attempt"]))
    publication_path = publication_root / name
    require(not publication_path.exists() and not publication_path.is_symlink(),
            "native fixture publication path must be new")
    root_fd = os.open(
        publication_root,
        os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW)
    directory_fd = -1
    created = False
    published = False
    require(_file_identity(os.fstat(root_fd)) == _file_identity(root_info),
            "native fixture publication root changed")

    def cleanup():
        nonlocal directory_fd
        if directory_fd >= 0:
            try:
                os.fchmod(directory_fd, 0o700)
            except OSError:
                pass
            for member in ("manifest.json", ARCHIVE_NAME):
                try:
                    os.unlink(member, dir_fd=directory_fd)
                except FileNotFoundError:
                    pass
            os.close(directory_fd)
            directory_fd = -1
        if created:
            try:
                os.rmdir(name, dir_fd=root_fd)
            except FileNotFoundError:
                pass

    def publish(manifest_raw, bound_archive, archive_record):
        nonlocal directory_fd, created, published
        require(not published, "native fixture publication was attempted twice")
        os.mkdir(name, 0o700, dir_fd=root_fd)
        created = True
        directory_fd = os.open(
            name, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW,
            dir_fd=root_fd)
        directory_info = os.fstat(directory_fd)
        require(stat.S_ISDIR(directory_info.st_mode)
                and directory_info.st_uid == os.geteuid()
                and stat.S_IMODE(directory_info.st_mode) == 0o700,
                "native fixture publication directory is unsafe")
        members = {}
        manifest_fd = -1
        archive_fd = -1
        source_fd = -1
        try:
            manifest_fd = os.open(
                "manifest.json",
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC
                | os.O_NOFOLLOW,
                0o400, dir_fd=directory_fd)
            _write_all(manifest_fd, manifest_raw)
            os.fchmod(manifest_fd, 0o444)
            os.fsync(manifest_fd)
            manifest_info = os.fstat(manifest_fd)
            manifest_sha256 = hashlib.sha256(manifest_raw).hexdigest()
            require(stat.S_ISREG(manifest_info.st_mode)
                    and manifest_info.st_uid == os.geteuid()
                    and manifest_info.st_nlink == 1
                    and stat.S_IMODE(manifest_info.st_mode) == 0o444
                    and manifest_info.st_size == len(manifest_raw),
                    "native fixture publication manifest is unsafe")
            members["manifest.json"] = _identity_record(
                manifest_info, manifest_sha256)

            bound_archive.seek(0)
            source_fd = os.dup(bound_archive.fileno())
            os.lseek(source_fd, 0, os.SEEK_SET)
            archive_fd = os.open(
                ARCHIVE_NAME,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC
                | os.O_NOFOLLOW,
                0o400, dir_fd=directory_fd)
            checksum = hashlib.sha256()
            total = 0
            while chunk := os.read(source_fd, 64 * 1024):
                total += len(chunk)
                require(total <= archive_record["bytes"],
                        "native fixture publication archive exceeded its receipt")
                checksum.update(chunk)
                _write_all(archive_fd, chunk)
            os.fchmod(archive_fd, 0o444)
            os.fsync(archive_fd)
            archive_info = os.fstat(archive_fd)
            require(total == archive_record["bytes"]
                    and checksum.hexdigest() == archive_record["sha256"]
                    and stat.S_ISREG(archive_info.st_mode)
                    and archive_info.st_uid == os.geteuid()
                    and archive_info.st_nlink == 1
                    and stat.S_IMODE(archive_info.st_mode) == 0o444
                    and archive_info.st_size == total,
                    "native fixture publication archive changed")
            members[ARCHIVE_NAME] = _identity_record(
                archive_info, checksum.hexdigest())
        finally:
            if source_fd >= 0:
                os.close(source_fd)
            if archive_fd >= 0:
                os.close(archive_fd)
            if manifest_fd >= 0:
                os.close(manifest_fd)
        os.fsync(directory_fd)
        os.fchmod(directory_fd, 0o555)
        os.fsync(directory_fd)
        os.fsync(root_fd)
        final_directory = os.fstat(directory_fd)
        require(stat.S_IMODE(final_directory.st_mode) == 0o555
                and final_directory.st_uid == os.geteuid(),
                "native fixture publication directory was not frozen")
        published = True
        return {
            "directory": _identity_record(final_directory),
            "members": members,
        }

    try:
        yield publication_path, publish
        require(published, "native fixture publication was not materialized")
    except BaseException:
        cleanup()
        raise
    finally:
        if directory_fd >= 0:
            os.close(directory_fd)
        os.close(root_fd)


def artifact_upload_state(
        root, environment=None, producer_receipt=None, publication_root=None):
    """Validate current-run authority and publish immutable upload bytes."""
    root = Path(root).resolve()
    environment = dict(os.environ if environment is None else environment)
    prerequisite = preflight_fixture_output(root)
    if prerequisite["artifact_upload"]["enabled"] is False:
        return {"ready": False, "blocker": "pending-evidence-review"}
    require(prerequisite["artifact_upload"] == READY_ARTIFACT_UPLOAD_POLICY
            and prerequisite["evidence_review"].get("state") == "reviewed",
            "native fixture upload lacks a reviewed hosted success")
    require(producer_receipt is not None,
            "native fixture upload lacks current cold-load authority")
    cache = root / ".cache"
    identity = validate_producer_identity(
        environment,
        load_producer_metadata(
            cache / "container-fixture-producer-run.json"))
    fixture_source = load_fixture_pin(root)
    receipt, receipt_raw, receipt_binding = _read_private_receipt(
        producer_receipt)
    archive, tested_image, receipt_image = _validate_producer_receipt(
        receipt, identity, fixture_source)

    output = cache / "container-native-fixture-output"
    cache_info = cache.lstat()
    output_info = output.lstat()
    require(stat.S_ISDIR(cache_info.st_mode) and not cache.is_symlink()
            and cache.resolve() == cache
            and stat.S_ISDIR(output_info.st_mode) and not output.is_symlink()
            and output.resolve() == output
            and output_info.st_uid == os.geteuid()
            and stat.S_IMODE(output_info.st_mode) == 0o755,
            "native fixture upload path is not one direct readable directory")
    output_fd = os.open(
        output, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW)
    try:
        require(set(os.listdir(output_fd)) == {"manifest.json", ARCHIVE_NAME},
                "native fixture upload path contains unexpected members")
        identities = {}
        for name, maximum in (
                ("manifest.json", MAX_MANIFEST_BYTES),
                (ARCHIVE_NAME, MAX_PRODUCED_ARCHIVE_BYTES)):
            info = os.stat(name, dir_fd=output_fd, follow_symlinks=False)
            require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1
                    and info.st_uid == os.geteuid()
                    and stat.S_IMODE(info.st_mode) == 0o644
                    and 0 < info.st_size <= maximum,
                    "native fixture upload member is unsafe or oversized")
            identities[name] = _file_identity(info)
        require(identities[ARCHIVE_NAME][4] == archive["bytes"],
                "native fixture upload archive differs from producer receipt")
        manifest_fd = os.open(
            "manifest.json", os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW,
            dir_fd=output_fd)
        try:
            manifest_before = os.fstat(manifest_fd)
            manifest_raw = bytearray()
            while chunk := os.read(manifest_fd, 16 * 1024):
                manifest_raw.extend(chunk)
                require(len(manifest_raw) <= MAX_MANIFEST_BYTES,
                        "native fixture upload manifest is oversized")
            manifest_after = os.fstat(manifest_fd)
            require(_file_identity(manifest_before)
                    == _file_identity(manifest_after)
                    == identities["manifest.json"]
                    and len(manifest_raw) == manifest_before.st_size,
                    "native fixture upload manifest changed while reading")
        finally:
            os.close(manifest_fd)
        manifest_raw = bytes(manifest_raw)
        manifest = unique_json_bytes(manifest_raw)
        selection = {
            "producer": {
                "run_id": identity["run_id"],
                "run_attempt": identity["run_attempt"],
                "head_sha": identity["source_commit"],
            },
            "workflow": {"id": identity["workflow_id"]},
            "fixture_source": fixture_source,
            "manifest": {
                "sha256": hashlib.sha256(manifest_raw).hexdigest(),
                "archive": archive,
            },
        }
        image = validate_generated_manifest(manifest, manifest_raw, selection)
        require(manifest.get("tested_image") == tested_image
                and image == receipt_image,
                "native fixture manifest differs from producer receipt")
        publication_root = (_default_publication_directory()
                            if publication_root is None else publication_root)
        publication = None
        with _publication_guard(
                publication_root, identity) as (publication_path, publish):
            with tempfile.TemporaryDirectory() as directory:
                private = Path(directory)
                private.chmod(0o700)
                with _bound_archive_copy(
                        Path(ARCHIVE_NAME), private, archive["bytes"],
                        archive["sha256"], source_dir_fd=output_fd
                        ) as (bound_archive, verify_bound):
                    verify = private / "verified-oci"
                    try:
                        oci = unpack_oci(
                            bound_archive, verify,
                            receipt_image["generated_target_digest"],
                            tested_image["config_digest"],
                            max_bytes=MAX_PRODUCED_OCI_BYTES)
                        require(oci.get("root_filesystem_extracted") is False
                                and oci.get("manifest_digest")
                                == receipt_image["generated_target_digest"]
                                and oci.get("config_digest")
                                == tested_image["config_digest"],
                                "native fixture upload OCI identity changed")
                        validate_generated_source_binding(
                            verify, receipt_image, tested_image)
                    finally:
                        if verify.exists():
                            shutil.rmtree(verify)
                    verify_bound()
                    _recheck_private_receipt(receipt_binding)
                    for name in identities:
                        require(_file_identity(os.stat(
                            name, dir_fd=output_fd, follow_symlinks=False))
                            == identities[name],
                            "native fixture upload member changed during validation")
                    require(_file_identity(os.fstat(output_fd))
                            == _file_identity(output_info),
                            "native fixture upload directory changed during validation")
                    publication = publish(
                        manifest_raw, bound_archive, archive)
                    verify_bound()
                    _recheck_private_receipt(receipt_binding)
                    for name in identities:
                        require(_file_identity(os.stat(
                            name, dir_fd=output_fd, follow_symlinks=False))
                            == identities[name],
                            "native fixture upload member changed during publication")
                    require(_file_identity(os.fstat(output_fd))
                            == _file_identity(output_info),
                            "native fixture upload directory changed during publication")
        return {
            "ready": True,
            "blocker": None,
            "path": str(publication_path),
            "manifest_sha256": selection["manifest"]["sha256"],
            "archive_sha256": archive["sha256"],
            "archive_bytes": archive["bytes"],
            "producer_receipt_sha256": hashlib.sha256(receipt_raw).hexdigest(),
            "publication": publication,
        }
    finally:
        os.close(output_fd)


def publication_handoff_path(root, result_path, environment=None):
    """Revalidate the root-owned publication before exposing its exact path."""
    root = Path(root).resolve()
    environment = dict(os.environ if environment is None else environment)
    identity = validate_producer_identity(
        environment,
        load_producer_metadata(
            root / ".cache/container-fixture-producer-run.json"))
    result_path = Path(os.path.abspath(os.fspath(result_path)))
    descriptor = os.open(
        result_path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
    try:
        before = os.fstat(descriptor)
        require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
                and 0 < before.st_size <= 16 * 1024**2,
                "native fixture result evidence is unsafe or oversized")
        raw = bytearray()
        while chunk := os.read(descriptor, 64 * 1024):
            raw.extend(chunk)
            require(len(raw) <= 16 * 1024**2,
                    "native fixture result evidence is oversized")
        after = os.fstat(descriptor)
        require(_file_identity(before) == _file_identity(after)
                and len(raw) == before.st_size,
                "native fixture result evidence changed while reading")
    finally:
        os.close(descriptor)
    result = unique_json_bytes(bytes(raw))
    native = result.get("native_fixture") if isinstance(result, dict) else None
    state = native.get("artifact_upload") if isinstance(native, dict) else None
    if state == {"ready": False, "blocker": "pending-evidence-review"}:
        return None
    require(isinstance(state, dict) and set(state) == {
                "ready", "blocker", "path", "manifest_sha256",
                "archive_sha256", "archive_bytes",
                "producer_receipt_sha256", "publication",
            }
            and state.get("ready") is True and state.get("blocker") is None
            and exact_hash(state.get("manifest_sha256"))
            and exact_hash(state.get("archive_sha256"))
            and type(state.get("archive_bytes")) is int
            and state["archive_bytes"] > 0
            and exact_hash(state.get("producer_receipt_sha256")),
            "native fixture result lacks one exact publication handoff")
    expected = DEFAULT_PUBLICATION_ROOT / (
        PUBLICATION_PREFIX + str(identity["run_id"]) + "-"
        + str(identity["run_attempt"]))
    require(state.get("path") == str(expected),
            "native fixture publication path differs from this attempt")
    publication = state.get("publication")
    require(isinstance(publication, dict)
            and set(publication) == {"directory", "members"}
            and isinstance(publication.get("directory"), dict)
            and isinstance(publication.get("members"), dict)
            and set(publication["members"])
            == {"manifest.json", ARCHIVE_NAME},
            "native fixture publication identity is incomplete")
    directory_fd = os.open(
        expected, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW)
    try:
        directory_info = os.fstat(directory_fd)
        require(directory_info.st_uid == 0
                and stat.S_IMODE(directory_info.st_mode) == 0o555
                and _identity_record(directory_info)
                == publication["directory"]
                and set(os.listdir(directory_fd))
                == {"manifest.json", ARCHIVE_NAME},
                "native fixture publication directory changed")
        observed = {}
        for name, maximum in (
                ("manifest.json", MAX_MANIFEST_BYTES),
                (ARCHIVE_NAME, MAX_PRODUCED_ARCHIVE_BYTES)):
            member_fd = os.open(
                name, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW,
                dir_fd=directory_fd)
            try:
                member_before = os.fstat(member_fd)
                size, checksum = _hash_descriptor(member_fd, maximum)
                member_after = os.fstat(member_fd)
                require(_file_identity(member_before)
                        == _file_identity(member_after)
                        and member_before.st_uid == 0
                        and member_before.st_nlink == 1
                        and stat.S_IMODE(member_before.st_mode) == 0o444
                        and size == member_before.st_size,
                        "native fixture publication member changed")
                observed[name] = _identity_record(member_before, checksum)
            finally:
                os.close(member_fd)
        require(observed == publication["members"]
                and observed["manifest.json"]["sha256"]
                == state["manifest_sha256"]
                and observed[ARCHIVE_NAME]["sha256"]
                == state["archive_sha256"]
                and observed[ARCHIVE_NAME]["bytes"]
                == state["archive_bytes"]
                and _identity_record(os.fstat(directory_fd))
                == publication["directory"],
                "native fixture publication bytes changed after validation")
    finally:
        os.close(directory_fd)
    return str(expected)


def build_fixture_output(
        root, initial_target_digest, environment=None, available_bytes=None,
        authority_root=None, source_work=None, source_work_identity=None):
    """Fail closed until every committed native producer prerequisite is ready."""
    root = Path(root).resolve()
    authority_root = Path(
        root if authority_root is None else authority_root).resolve()
    preflight_fixture_output(authority_root)
    return _export_fixture_output(
        root, initial_target_digest, environment=environment,
        available_bytes=available_bytes, authority_root=authority_root,
        source_work=source_work, source_work_identity=source_work_identity)


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", required=True, type=Path)
    subparsers = parser.add_subparsers(dest="mode", required=True)
    subparsers.add_parser("preflight")
    subparsers.add_parser("upload-state")
    handoff = subparsers.add_parser("publication-handoff")
    handoff.add_argument("--result", required=True, type=Path)
    export = subparsers.add_parser("export")
    export.add_argument("--initial-target-digest", required=True)
    args = parser.parse_args(argv)
    if args.mode == "upload-state":
        state = artifact_upload_state(args.root)
        print("ready" if state["ready"] else "disabled")
        return
    if args.mode == "publication-handoff":
        path = publication_handoff_path(args.root, args.result)
        print("disabled" if path is None else path)
        return
    record = (preflight_fixture_output(args.root) if args.mode == "preflight"
              else build_fixture_output(args.root, args.initial_target_digest))
    print(json.dumps(record, sort_keys=True))


if __name__ == "__main__":
    main()
