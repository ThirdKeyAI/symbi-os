"""Stage one exact hosted Atomic preflight for review without selecting it.

The caller downloads authenticated GitHub API responses and the artifact ZIP.
This module has no network client and never writes into the repository.  A
successful run creates a fresh candidate tree whose paths match the eventual
repository paths; review and a separate commit are still required.
"""
import argparse
import base64
import ctypes
from dataclasses import dataclass
from datetime import datetime, timezone
import errno
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import secrets
import signal
import stat
import subprocess
import sys
import tempfile
import zipfile

from image.atomic.hosted import (
    RETAINED_REPORT_MAX_BYTES,
    retained_reconciliation_checks,
    validate_retained_preflight,
)
from image.boot.inputs import require_desktop_image
from image.boot.preflight import expected_inputs
from image.toolchain.reuse import unique_json
from image.variants import (
    atomic_preflight_artifact_name,
    preflight_lock_path,
    preflight_scope,
    require_variant,
)


REPOSITORY = {"id": 1472078858, "full_name": "ThirdKeyAI/symbi-os"}
WORKFLOW = "Atomic image preflight"
WORKFLOW_PATH = ".github/workflows/atomic-preflight.yml"
ARTIFACT_NAME = atomic_preflight_artifact_name("generic")
REQUIRED_STEPS = (
    "Check out the proposed inspection revision",
    "Download the exact retained development artifact",
    "Verify metadata and stream the exact retained image",
    "Inspect installed payload, kernel, installer and trust without privileges",
    "Retain bounded public preflight evidence",
)
MAX_API_BYTES = 4 * 1024**2
MAX_ARCHIVE_MEMBERS = 128
MAX_EXPANDED_BYTES = 4 * 1024**2
MAX_SNAPSHOT_REQUEST_BYTES = 24 * 1024**2
MAX_SNAPSHOT_RESPONSE_BYTES = 6 * 1024**2
SHA40 = re.compile(r"[0-9a-f]{40}")
GIT = Path("/usr/bin/git")
_RENAME_NOREPLACE = 1
EXECUTED_VALIDATOR_MODULES = (
    ("image.appliance.contract", "image/appliance/contract.py"),
    ("image.atomic.preflight_reconcile",
     "image/atomic/preflight_reconcile.py"),
    ("image.atomic.hosted", "image/atomic/hosted.py"),
    ("image.atomic.contract", "image/atomic/contract.py"),
    ("image.atomic.git_ancestry", "image/atomic/git_ancestry.py"),
    ("image.atomic.update_contract", "image/atomic/update_contract.py"),
    ("image.atomic.update_process", "image/atomic/update_process.py"),
    ("image.boot.inputs", "image/boot/inputs.py"),
    ("image.boot.preflight", "image/boot/preflight.py"),
    ("image.desktop.controller_inputs",
     "image/desktop/controller_inputs.py"),
    ("image.evidence_retention", "image/evidence_retention.py"),
    ("image.launcher.probes.bounded_process",
     "image/launcher/probes/bounded_process.py"),
    ("image.qualification.hosted_process",
     "image/qualification/hosted_process.py"),
    ("image.signing", "image/signing.py"),
    ("image.toolchain.reuse", "image/toolchain/reuse.py"),
    ("image.variants", "image/variants.py"),
)
VALIDATOR_PATHS = (
    "image/appliance/contract.py",
    "image/atomic/preflight_reconcile.py",
    "image/atomic/hosted.py",
    "image/atomic/contract.py",
    "image/atomic/git_ancestry.py",
    "image/atomic/update_contract.py",
    "image/atomic/update_process.py",
    "image/boot/inputs.py",
    "image/boot/preflight.py",
    "image/desktop/controller_inputs.py",
    "image/desktop/verify.py",
    "image/evidence_retention.py",
    "image/fonts/verify.py",
    "image/signing.py",
    "image/launcher/probes/bounded_process.py",
    "image/qualification/hosted_process.py",
    "image/toolchain/reuse.py",
    "image/variants.py",
    "image/atomic/update_guest.py",
    "image/atomic/selinux/symbi_atomic_update.te",
    "image/atomic/selinux/symbi_atomic_update.fc",
    "image/atomic/selinux/symbi-atomic-update.c",
    "image/atomic/selinux/symbi-bootc-transition.c",
    "image/boot/probe.py",
)
RECONCILIATION_INPUT_PATHS = (
    "image/desktop-images.lock.json",
    "image/base-images.json",
    WORKFLOW_PATH,
)
RECONCILER_DATA_PATHS = (
    "image/release-trust.json",
)


@dataclass(frozen=True)
class ApiResponse:
    """One bounded API object plus the identity of its authenticated bytes."""

    value: dict
    raw: bytes
    sha256: str

    @property
    def bytes(self):
        return len(self.raw)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest_bytes(raw):
    return hashlib.sha256(raw).hexdigest()


def _read_direct_file(path, maximum, description):
    path = Path(path)
    info = path.lstat()
    require(not path.is_symlink() and stat.S_ISREG(info.st_mode)
            and info.st_nlink == 1 and 0 < info.st_size <= maximum,
            description + " is not one bounded direct regular file")
    descriptor = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW
                         | os.O_NONBLOCK)
    try:
        opened = os.fstat(descriptor)
        require((opened.st_dev, opened.st_ino, opened.st_mode, opened.st_nlink,
                 opened.st_size)
                == (info.st_dev, info.st_ino, info.st_mode, info.st_nlink,
                    info.st_size),
                description + " changed while opening")
        raw = bytearray()
        while len(raw) <= maximum:
            block = os.read(descriptor, min(65536, maximum + 1 - len(raw)))
            if not block:
                break
            raw.extend(block)
        final = os.fstat(descriptor)
        require(len(raw) == info.st_size
                and (final.st_dev, final.st_ino, final.st_mode, final.st_nlink,
                     final.st_size)
                == (info.st_dev, info.st_ino, info.st_mode, info.st_nlink,
                    info.st_size),
                description + " changed while reading")
        return bytes(raw)
    finally:
        os.close(descriptor)


def load_api(path):
    raw = _read_direct_file(path, MAX_API_BYTES, "GitHub API response")
    value = unique_json(raw)
    require(isinstance(value, dict), "GitHub API response is not an object")
    return ApiResponse(value, raw, digest_bytes(raw))


def _repository(value):
    return (isinstance(value, dict)
            and value.get("id") == REPOSITORY["id"]
            and value.get("full_name") == REPOSITORY["full_name"])


def _utc(value, description):
    require(isinstance(value, str) and value.endswith("Z"),
            description + " is not a UTC timestamp")
    try:
        parsed = datetime.fromisoformat(value[:-1] + "+00:00")
    except ValueError as error:
        raise ValueError(description + " is not an ISO timestamp") from error
    require(parsed.tzinfo is not None, description + " has no timezone")
    return parsed


def validate_run(run, run_id, source_commit, source_ref):
    require(type(run_id) is int and run_id > 0
            and isinstance(source_commit, str) and SHA40.fullmatch(source_commit)
            and isinstance(source_ref, str) and source_ref
            and not any(character.isspace() for character in source_ref),
            "expected hosted run identity is invalid")
    require(isinstance(run, dict)
            and run.get("id") == run_id
            and run.get("name") == WORKFLOW
            and run.get("path") == WORKFLOW_PATH
            and run.get("event") == "workflow_dispatch"
            and run.get("head_sha") == source_commit
            and run.get("head_branch") == source_ref
            and type(run.get("run_attempt")) is int
            and run["run_attempt"] > 0
            and run.get("status") == "completed"
            and run.get("conclusion") == "success"
            and type(run.get("workflow_id")) is int
            and run["workflow_id"] > 0
            and _repository(run.get("repository"))
            and _repository(run.get("head_repository")),
            "workflow run is not the requested exact repository success")
    return run


def validate_jobs(jobs, run):
    rows = jobs.get("jobs") if isinstance(jobs, dict) else None
    require(type(jobs.get("total_count")) is int
            and jobs["total_count"] == 1
            and isinstance(rows, list) and len(rows) == 1,
            "preflight run does not have exactly one job")
    job = rows[0]
    steps = job.get("steps") if isinstance(job, dict) else None
    require(isinstance(job, dict)
            and job.get("run_id") == run["id"]
            and job.get("run_attempt") == run["run_attempt"]
            and job.get("workflow_name") == WORKFLOW
            and job.get("head_sha") == run["head_sha"]
            and job.get("name") == "preflight"
            and job.get("status") == "completed"
            and job.get("conclusion") == "success"
            and isinstance(job.get("labels"), list)
            and "ubuntu-24.04" in job["labels"]
            and isinstance(steps, list) and steps,
            "preflight job identity or result changed")
    names = [step.get("name") for step in steps if isinstance(step, dict)]
    require(all(isinstance(step, dict)
                and type(step.get("number")) is int
                and step.get("status") == "completed"
                and step.get("conclusion") == "success"
                for step in steps)
            and len(names) == len(set(names))
            and all(names.count(name) == 1 for name in REQUIRED_STEPS),
            "preflight job has an incomplete, failed or duplicate step")
    return job


def validate_artifact(metadata, archive, run, variant, now=None):
    variant = require_variant(variant)
    archive = Path(archive)
    raw = _read_direct_file(
        archive, RETAINED_REPORT_MAX_BYTES, "preflight artifact ZIP")
    archive_digest = digest_bytes(raw)
    workflow = metadata.get("workflow_run") if isinstance(metadata, dict) else None
    require(isinstance(metadata, dict)
            and type(metadata.get("id")) is int and metadata["id"] > 0
            and metadata.get("name") == atomic_preflight_artifact_name(variant)
            and type(metadata.get("size_in_bytes")) is int
            and metadata["size_in_bytes"] == len(raw)
            and metadata.get("expired") is False
            and isinstance(metadata.get("digest"), str)
            and metadata["digest"] == "sha256:" + archive_digest
            and isinstance(workflow, dict)
            and workflow.get("id") == run["id"]
            and workflow.get("head_sha") == run["head_sha"]
            and workflow.get("head_branch") == run["head_branch"]
            and workflow.get("repository_id") == REPOSITORY["id"]
            and workflow.get("head_repository_id") == REPOSITORY["id"],
            "artifact API identity and downloaded ZIP differ")
    expires = _utc(metadata.get("expires_at"), "preflight artifact expiry")
    now = datetime.now(timezone.utc) if now is None else now
    require(isinstance(now, datetime) and now.tzinfo is not None
            and expires > now.astimezone(timezone.utc),
            "preflight evidence artifact is already expired")
    return {"raw": raw, "bytes": len(raw), "sha256": archive_digest}


def read_artifact(archive):
    """Read a small evidence ZIP without extracting any path."""
    if isinstance(archive, dict):
        require(set(archive) == {"raw", "bytes", "sha256"}
                and isinstance(archive["raw"], bytes)
                and archive["bytes"] == len(archive["raw"])
                and archive["sha256"] == digest_bytes(archive["raw"]),
                "preflight artifact byte binding changed")
        raw_archive = archive["raw"]
    else:
        raw_archive = _read_direct_file(
            archive, RETAINED_REPORT_MAX_BYTES, "preflight artifact ZIP")
    from io import BytesIO
    with zipfile.ZipFile(BytesIO(raw_archive), "r") as bundle:
        rows = bundle.infolist()
        require(0 < len(rows) <= MAX_ARCHIVE_MEMBERS,
                "preflight artifact has no or too many members")
        names = [row.filename for row in rows]
        folded = [name.casefold() for name in names]
        require(len(names) == len(set(names)) == len(set(folded)),
                "preflight artifact has duplicate or colliding members")
        total = 0
        by_name = {}
        for row in rows:
            path = PurePosixPath(row.filename)
            kind = stat.S_IFMT(row.external_attr >> 16)
            require(not row.is_dir() and not row.flag_bits & 1
                    and kind in (0, stat.S_IFREG)
                    and row.compress_type in (zipfile.ZIP_STORED,
                                              zipfile.ZIP_DEFLATED)
                    and not path.is_absolute() and path.parts
                    and all(part not in ("", ".", "..") for part in path.parts)
                    and path.as_posix() == row.filename
                    and "\\" not in row.filename and "\x00" not in row.filename
                    and 0 <= row.file_size <= RETAINED_REPORT_MAX_BYTES,
                    "preflight artifact has an unsafe or oversized member")
            total += row.file_size
            require(total <= MAX_EXPANDED_BYTES,
                    "preflight artifact expands beyond its evidence bound")
            by_name[row.filename] = row
        require("prepare.json" in by_name and "inspect.json" in by_name
                and not {"independent-check.json", "preflight.lock.json",
                         "preflight-nvidia.lock.json"}
                & set(by_name),
                "preflight artifact is missing reports or contains selector output")
        required = {}
        for name in ("prepare.json", "inspect.json"):
            raw = bundle.read(by_name[name])
            require(0 < len(raw) <= RETAINED_REPORT_MAX_BYTES
                    and len(raw) == by_name[name].file_size,
                    "preflight report changed while reading the ZIP")
            unique_json(raw)
            required[name.removesuffix(".json")] = raw
        require(bundle.testzip() is None, "preflight artifact failed its CRC check")
    return required, {
        "regular_members": len(rows),
        "compressed_bytes": sum(row.compress_size for row in rows),
        "uncompressed_bytes": total,
        "unsafe_duplicate_encrypted_special_colliding_or_crc_failed_members": 0,
        "extracted": False,
    }


def _git(root, *arguments, text=True):
    info = GIT.lstat()
    parents = (GIT.parent, GIT.parent.parent, GIT.parent.parent.parent)
    require(stat.S_ISREG(info.st_mode) and info.st_uid == 0
            and not info.st_mode & 0o022
            and all(stat.S_ISDIR(parent.lstat().st_mode)
                    and parent.lstat().st_uid == 0
                    and not parent.lstat().st_mode & 0o022 for parent in parents),
            "trusted absolute Git executable is unavailable")
    environment = {
        "PATH": "/usr/bin:/bin",
        "LANG": "C",
        "LC_ALL": "C",
        "HOME": "/nonexistent",
        "GIT_NO_REPLACE_OBJECTS": "1",
        "GIT_OPTIONAL_LOCKS": "0",
        "GIT_PAGER": "cat",
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": "/dev/null",
    }
    return subprocess.run(
        [str(GIT), "-c", "core.preloadIndex=false",
         "-c", "core.fsmonitor=false",
         "-c", "core.hooksPath=/dev/null", "-c", "color.ui=false",
         "-C", str(root), *arguments], check=True,
        capture_output=True, text=text, timeout=10, env=environment).stdout


def _git_object(root, source_commit):
    commit = _git(root, "rev-parse", "--verify",
                  source_commit + "^{commit}").strip()
    tree = _git(root, "rev-parse", "--verify",
                source_commit + "^{tree}").strip()
    require(commit == source_commit and SHA40.fullmatch(tree),
            "hosted source commit is not an exact local Git object")
    return tree


def _git_blob(root, commit, relative):
    path = PurePosixPath(relative)
    require(not path.is_absolute() and path.parts
            and all(part not in ("", ".", "..") for part in path.parts)
            and path.as_posix() == relative,
            "committed input path is not direct")
    entry = _git(
        root, "ls-tree", "-z", "--full-tree", commit, "--",
        ":(literal)" + relative,
        text=False)
    fields = entry.removesuffix(b"\0").split(b"\t", 1)
    header = fields[0].split(b" ") if len(fields) == 2 else ()
    require(entry.endswith(b"\0") and len(fields) == 2 and len(header) == 3
            and fields[1] == os.fsencode(relative)
            and header[0] in (b"100644", b"100755")
            and header[1] == b"blob"
            and re.fullmatch(b"[0-9a-f]{40}", header[2]),
            "committed input is not a direct regular file")
    object_name = header[2].decode("ascii")
    size = _git(root, "cat-file", "-s", object_name).strip()
    require(size.isdigit() and 0 < int(size) <= MAX_API_BYTES,
            "committed input is missing or oversized")
    raw = _git(root, "cat-file", "blob", object_name, text=False)
    require(len(raw) == int(size), "committed input changed while reading")
    return raw


def _reconciler_data_paths(inputs, release_raw, variant):
    """Return every data path consumed through the reconciler snapshot root."""
    variant = require_variant(variant)
    lock = unique_json(inputs["image/desktop-images.lock.json"])
    pins = unique_json(inputs["image/base-images.json"])
    release = unique_json(release_raw)
    try:
        selected = lock["images"][variant]
        run_id = selected["run_id"]
        key_paths = {release["public_key"]}
        key_paths.update(
            row["public_key"] for row in pins["variants"].values())
    except (KeyError, TypeError, AttributeError) as error:
        raise ValueError("reconciler committed inputs are incomplete") from error
    require(type(run_id) is int and run_id > 0
            and isinstance(key_paths, set) and key_paths,
            "reconciler committed inputs are incomplete")
    controller = ("docs/security/reports/P0-03-desktop/" + str(run_id)
                  + "/controller-inputs.json")
    return tuple(sorted(key_paths | {controller}))


def _recheck_reconciler_context(root, head, snapshots):
    """Reject a worktree, HEAD or captured Git input that changed mid-run."""
    current = _git(root, "rev-parse", "--verify", "HEAD^{commit}").strip()
    status = _git(root, "status", "--porcelain=v1", "--untracked-files=all")
    require(current == head and status == "",
            "reconciler HEAD or worktree changed while validating")
    for relative, raw in snapshots.items():
        require(_git_blob(root, head, relative) == raw,
                "reconciler committed input changed while validating: "
                + relative)
    final = _git(root, "rev-parse", "--verify", "HEAD^{commit}").strip()
    final_status = _git(
        root, "status", "--porcelain=v1", "--untracked-files=all")
    require(final == head and final_status == "",
            "reconciler HEAD or worktree changed while validating")


def _reconciler_context(root, variant):
    """Bind the clean committed validator and reconciliation input bytes."""
    variant = require_variant(variant)
    root = Path(root).resolve(strict=True)
    top = Path(_git(root, "rev-parse", "--show-toplevel").strip()).resolve()
    require(top == root, "reconciler root is not the Git worktree root")
    status = _git(root, "status", "--porcelain=v1", "--untracked-files=all")
    require(status == "", "reconciler worktree is not clean")
    head = _git(root, "rev-parse", "--verify", "HEAD^{commit}").strip()
    tree = _git(root, "rev-parse", "--verify", head + "^{tree}").strip()
    require(SHA40.fullmatch(head) and SHA40.fullmatch(tree),
            "reconciler Git identity is malformed")
    snapshots = {
        relative: _git_blob(root, head, relative)
        for relative in (VALIDATOR_PATHS + RECONCILIATION_INPUT_PATHS
                         + RECONCILER_DATA_PATHS)
    }
    inputs = {
        relative: snapshots[relative]
        for relative in RECONCILIATION_INPUT_PATHS
    }
    for relative in _reconciler_data_paths(
            inputs, snapshots["image/release-trust.json"], variant):
        snapshots[relative] = _git_blob(root, head, relative)
    _recheck_reconciler_context(root, head, snapshots)
    validators = {
        relative: digest_bytes(snapshots[relative])
        for relative in VALIDATOR_PATHS
    }
    data_paths = tuple(
        relative for relative in snapshots if relative not in VALIDATOR_PATHS)
    identity = {
        "head_commit": head,
        "head_tree": tree,
        "validator_sha256": validators,
        "input_sha256": {
            relative: digest_bytes(snapshots[relative])
            for relative in data_paths
        },
    }
    return identity, inputs, snapshots


def reconciler_identity(root, variant):
    """Return the identity of the clean, committed candidate reconciler."""
    identity, _inputs, _snapshots = _reconciler_context(root, variant)
    return identity


def _producer_identity(root, source_commit, reconciler_inputs):
    tree = _git_object(root, source_commit)
    inputs = {}
    for relative, reconciler_raw in reconciler_inputs.items():
        producer_raw = _git_blob(root, source_commit, relative)
        require(producer_raw == reconciler_raw,
                "hosted producer and reconciler inputs differ: " + relative)
        inputs[relative] = digest_bytes(producer_raw)
    return {
        "head_commit": source_commit,
        "head_tree": tree,
        "input_sha256": inputs,
    }


def _materialize_snapshot(root, snapshots):
    """Materialize captured Git blobs below one private temporary root."""
    for relative, raw in snapshots.items():
        path = PurePosixPath(relative)
        require(not path.is_absolute() and path.parts
                and all(part not in ("", ".", "..") for part in path.parts)
                and path.as_posix() == relative and isinstance(raw, bytes)
                and 0 < len(raw) <= MAX_API_BYTES,
                "reconciler snapshot input is malformed")
        destination = root / relative
        destination.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        descriptor = os.open(
            destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL
            | os.O_CLOEXEC | os.O_NOFOLLOW, 0o400)
        try:
            view = memoryview(raw)
            while view:
                count = os.write(descriptor, view)
                require(count > 0, "reconciler snapshot write stalled")
                view = view[count:]
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
        require(_read_direct_file(
                    destination, MAX_API_BYTES, "reconciler snapshot input")
                == raw,
                "reconciler snapshot input changed while materializing")


def _verify_materialized_snapshot(root, snapshots):
    """Require every materialized input to remain the captured Git blob."""
    for relative, raw in snapshots.items():
        require(_read_direct_file(
                    root / relative, MAX_API_BYTES,
                    "reconciler materialized snapshot input") == raw,
                "reconciler materialized snapshot input changed: " + relative)


def _snapshot_module_hashes(root):
    """Bind every loaded repository module to its captured source bytes."""
    expected = dict(EXECUTED_VALIDATOR_MODULES)
    namespaces = {
        ".".join(name.split(".")[:count])
        for name in expected
        for count in range(1, len(name.split(".")))
    }
    loaded = {}
    for name, module in tuple(sys.modules.items()):
        if name != "image" and not name.startswith("image."):
            continue
        source = getattr(module, "__file__", None)
        if source is None:
            require(name in namespaces
                    and hasattr(module, "__path__"),
                    "snapshot validator namespace escaped its private root")
            continue
        require(name in expected,
                "snapshot validator loaded an unrecorded repository module: "
                + name)
        path = Path(source).resolve(strict=True)
        intended = (root / expected[name]).resolve(strict=True)
        digest = getattr(module, "__snapshot_sha256__", None)
        relative = getattr(module, "__snapshot_relative__", None)
        loader = getattr(module, "__loader__", None)
        require(path == intended and path.suffix == ".py"
                and relative == expected[name]
                and isinstance(digest, str)
                and re.fullmatch(r"[0-9a-f]{64}", digest)
                and getattr(loader, "snapshot_source_loader", False) is True,
                "snapshot validator module escaped its captured source: " + name)
        loaded[name] = digest
    require(set(loaded) == set(expected),
            "snapshot validator executable import closure is incomplete")
    return {expected[name]: loaded[name] for name in sorted(loaded)}


def _snapshot_api_response(encoded, description):
    """Rebuild one bounded API response from bytes supplied to the worker."""
    require(isinstance(encoded, str),
            description + " encoding is malformed")
    raw = base64.b64decode(encoded, validate=True)
    require(0 < len(raw) <= MAX_API_BYTES,
            description + " is oversized")
    value = unique_json(raw)
    require(isinstance(value, dict), description + " is not an object")
    return ApiResponse(value, raw, digest_bytes(raw))


def _candidate_for_wire(candidate):
    """Encode the exact candidate bytes for the parent process."""
    return {
        "readiness": candidate["readiness"],
        "reconciliation": candidate["reconciliation"],
        "report_bytes": {
            name: base64.b64encode(raw).decode("ascii")
            for name, raw in candidate["report_bytes"].items()
        },
    }


def _candidate_from_wire(candidate):
    """Decode and bound one captured-worker candidate response."""
    require(isinstance(candidate, dict)
            and set(candidate) == {
                "readiness", "reconciliation", "report_bytes"}
            and isinstance(candidate["readiness"], dict)
            and isinstance(candidate["reconciliation"], dict)
            and isinstance(candidate["report_bytes"], dict)
            and set(candidate["report_bytes"])
            == {"inspect", "prepare", "independent_check"},
            "snapshot validator candidate response is malformed")
    report_bytes = {}
    for name, encoded in candidate["report_bytes"].items():
        require(isinstance(encoded, str),
                "snapshot validator report encoding is malformed")
        raw = base64.b64decode(encoded, validate=True)
        require(0 < len(raw) <= RETAINED_REPORT_MAX_BYTES,
                "snapshot validator report is oversized")
        report_bytes[name] = raw
    return {
        "readiness": candidate["readiness"],
        "reconciliation": candidate["reconciliation"],
        "report_bytes": report_bytes,
    }


def _snapshot_worker(root, request, response_path):
    """Build one candidate entirely in the captured-source interpreter."""
    root = Path(root).resolve(strict=True)
    response_path = Path(response_path)
    require(response_path.parent == root and _safe_leaf(response_path.name),
            "snapshot validator response path is not direct")
    try:
        require(isinstance(request, dict)
                and set(request) == {
                    "api_responses", "archive_path", "now",
                    "repository_root", "run_id", "source_commit",
                    "source_ref", "variant"}
                and isinstance(request["api_responses"], dict)
                and set(request["api_responses"])
                == {"artifact", "jobs", "run"}
                and isinstance(request["repository_root"], str)
                and isinstance(request["archive_path"], str),
                "snapshot validator request is malformed")
        repository_root = Path(request["repository_root"])
        require(repository_root.is_absolute()
                and repository_root.resolve(strict=True) == repository_root,
                "snapshot validator repository root is not canonical")
        archive_path = Path(request["archive_path"])
        require(archive_path.is_absolute(),
                "snapshot validator archive path is not absolute")
        when = request["now"]
        if when is not None:
            require(isinstance(when, str),
                    "snapshot validator time is malformed")
            when = datetime.fromisoformat(when)
            require(when.tzinfo is not None,
                    "snapshot validator time has no timezone")
        api = {
            name: _snapshot_api_response(encoded, name + " API response")
            for name, encoded in request["api_responses"].items()
        }
        variant = require_variant(request["variant"])
        reconciler, inputs, snapshots = _reconciler_context(
            repository_root, variant)
        _verify_materialized_snapshot(root, snapshots)
        candidate = _build_candidate_from_context(
            repository_root, root, reconciler, inputs, snapshots,
            api["run"], api["jobs"], api["artifact"], archive_path,
            request["run_id"], request["source_commit"],
            request["source_ref"], variant, when)
        _verify_materialized_snapshot(root, snapshots)
        response = {
            "ok": True,
            "candidate": _candidate_for_wire(candidate),
            "module_sha256": _snapshot_module_hashes(root),
        }
    except Exception as error:
        response = {
            "ok": False,
            "error": (type(error).__name__ + ": " + str(error))[:512],
        }
    raw = (json.dumps(response, sort_keys=True, separators=(",", ":"))
           + "\n").encode()
    require(len(raw) <= MAX_SNAPSHOT_RESPONSE_BYTES,
            "snapshot validator response is oversized")
    directory = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC
                        | os.O_NOFOLLOW)
    try:
        _write_new_at(directory, response_path.name, raw)
    finally:
        os.close(directory)


def _trusted_python():
    """Return the resolved non-writable interpreter running this command."""
    executable = Path(sys.executable).resolve(strict=True)
    info = executable.stat()
    parents = tuple(executable.parents)
    require(executable.is_absolute() and stat.S_ISREG(info.st_mode)
            and not info.st_mode & 0o022
            and all(stat.S_ISDIR(parent.lstat().st_mode)
                    and not parent.lstat().st_mode & 0o022
                    for parent in parents),
            "trusted absolute Python interpreter is unavailable")
    return executable


SNAPSHOT_PROCESS_TIMEOUT_SECONDS = 20


def _terminate_snapshot_process_group(process):
    """Kill the isolated worker and every child in its private session."""
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    finally:
        if process.poll() is None:
            process.kill()
        process.wait()


def _run_snapshot_process(command, payload, environment):
    """Run, time-bound and reap the isolated interpreter process tree."""
    process = subprocess.Popen(
        command, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL, env=environment, start_new_session=True)
    try:
        process.communicate(
            input=payload, timeout=SNAPSHOT_PROCESS_TIMEOUT_SECONDS)
    except subprocess.TimeoutExpired as error:
        _terminate_snapshot_process_group(process)
        raise ValueError("captured snapshot validator process timed out") from error
    except BaseException:
        _terminate_snapshot_process_group(process)
        raise
    if process.returncode != 0:
        _terminate_snapshot_process_group(process)
        raise ValueError("captured snapshot validator process failed")


def _run_snapshot_validator(root, snapshots, request):
    """Build a candidate in a fresh interpreter using captured sources."""
    sources = {
        name: {
            "path": relative,
            "raw": base64.b64encode(snapshots[relative]).decode("ascii"),
        }
        for name, relative in EXECUTED_VALIDATOR_MODULES
    }
    payload_raw = (json.dumps(
        {"request": request, "sources": sources},
        sort_keys=True, separators=(",", ":")) + "\n").encode()
    require(len(payload_raw) <= MAX_SNAPSHOT_REQUEST_BYTES,
            "snapshot validator request is oversized")
    response_path = root / ".validation-response.json"
    bootstrap = (
        "import base64,hashlib,importlib.abc,importlib.machinery,"
        "importlib.util,json,pathlib,sys;"
        "payload=json.loads(sys.stdin.buffer.read());"
        "root=pathlib.Path(sys.argv[1]).resolve(strict=True);"
        "sources={name:(row['path'],base64.b64decode(row['raw'],validate=True))"
        " for name,row in payload['sources'].items()};"
        "packages={'.'.join(name.split('.')[:count]) for name in sources"
        " for count in range(1,len(name.split('.')))};"
        "exec("
        "'class SnapshotLoader(importlib.abc.Loader):\\n'"
        "+'    snapshot_source_loader=True\\n'"
        "+'    def __init__(self,name): self.name=name\\n'"
        "+'    def exec_module(self,module):\\n'"
        "+'        relative,raw=sources[self.name]\\n'"
        "+'        filename=str(root/relative)\\n'"
        "+'        module.__file__=filename\\n'"
        "+'        exec(compile(raw,filename,\\\"exec\\\",dont_inherit=True),module.__dict__)\\n'"
        "+'        module.__snapshot_relative__=relative\\n'"
        "+'        module.__snapshot_sha256__=hashlib.sha256(raw).hexdigest()\\n'"
        "+'class SnapshotFinder(importlib.abc.MetaPathFinder):\\n'"
        "+'    def find_spec(self,fullname,path=None,target=None):\\n'"
        "+'        if fullname in sources:\\n'"
        "+'            return importlib.util.spec_from_loader(fullname,SnapshotLoader(fullname))\\n'"
        "+'        if fullname in packages:\\n'"
        "+'            spec=importlib.machinery.ModuleSpec(fullname,None,is_package=True)\\n'"
        "+'            spec.submodule_search_locations=[]\\n'"
        "+'            return spec\\n'"
        "+'        return None\\n');"
        "sys.meta_path.insert(0,SnapshotFinder());"
        "from image.atomic.preflight_reconcile import _snapshot_worker;"
        "_snapshot_worker(root,payload['request'],pathlib.Path(sys.argv[2]))"
    )
    environment = {
        "HOME": "/nonexistent",
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "PATH": "/usr/bin:/bin",
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    _run_snapshot_process(
        [str(_trusted_python()), "-I", "-S", "-B", "-c", bootstrap,
         str(root), str(response_path)],
        payload_raw, environment)
    _verify_materialized_snapshot(root, snapshots)
    response = unique_json(_read_direct_file(
        response_path, MAX_SNAPSHOT_RESPONSE_BYTES,
        "snapshot validator response"))
    error = (response.get("error") if isinstance(response, dict)
             and isinstance(response.get("error"), str)
             else "malformed response")
    require(isinstance(response, dict) and response.get("ok") is True,
            "captured snapshot validator rejected candidate: " + error)
    require(set(response) == {"candidate", "module_sha256", "ok"},
            "snapshot validator response is malformed")
    module_sha256 = {
        relative: digest_bytes(snapshots[relative])
        for _name, relative in EXECUTED_VALIDATOR_MODULES
    }
    require(response["module_sha256"] == module_sha256,
            "executed validator source identity differs from captured commit")
    return _candidate_from_wire(response["candidate"])


def _events(final):
    result = {}
    for line in final["memory.events"].splitlines():
        fields = line.split()
        require(len(fields) == 2 and fields[0] not in result
                and fields[1].isdigit(),
                "preflight memory event record is malformed")
        result[fields[0]] = int(fields[1])
    return result


def _independent_check(readiness, selected, current_lock, reports, metadata):
    variant = require_variant(readiness.get("variant"))
    inspect_final = reports["inspect"]["cgroup_final"]
    events = _events(inspect_final)
    return {
        "schema": 1,
        "passed": True,
        "workflow_run": readiness["preflight_run"],
        "workflow": WORKFLOW,
        "source_commit": readiness["source_commit"],
        "variant": variant,
        "image_source_commit": selected["tested_commit"],
        "manifest_digest": readiness["manifest_digest"],
        "desktop_images_lock_sha256": current_lock,
        "retained_reports": {
            "inspect.json": readiness["inspect_sha256"],
            "prepare.json": readiness["prepare_sha256"],
        },
        "evidence_artifact": {
            "id": metadata["id"],
            "name": metadata["name"],
            "bytes": metadata["size_in_bytes"],
            "sha256": metadata["digest"].removeprefix("sha256:"),
            "expires_at": metadata["expires_at"],
        },
        "development_image_artifact": selected["artifact"],
        "checks": retained_reconciliation_checks(variant),
        "resource_observation": {
            "prepare_memory_peak_bytes": int(
                reports["prepare"]["cgroup_final"]["memory.peak"]),
            "inspect_memory_peak_bytes": int(inspect_final["memory.peak"]),
            "inspect_memory_max_events": events["max"],
            "swap_max_bytes": 0,
            "oom": 0,
            "oom_kill": 0,
            "oom_group_kill": 0,
        },
        "os_qualified": False,
        "release_qualified": False,
        "scope": preflight_scope(variant),
    }


def _api_response(response, description):
    require(isinstance(response, ApiResponse)
            and isinstance(response.value, dict)
            and isinstance(response.raw, bytes)
            and type(response.bytes) is int and 0 < response.bytes <= MAX_API_BYTES
            and isinstance(response.sha256, str)
            and re.fullmatch(r"[0-9a-f]{64}", response.sha256)
            and digest_bytes(response.raw) == response.sha256
            and unique_json(response.raw) == response.value,
            description + " is not authenticated bounded API input")
    return response.value


def _build_candidate_from_context(
        repository_root, validation_root, reconciler, inputs, snapshots,
        run_response, jobs_response, artifact_response, archive, run_id,
        source_commit, source_ref, variant, now=None):
    """Validate every candidate input with the captured worker code."""
    variant = require_variant(variant)
    repository_root = Path(repository_root).resolve(strict=True)
    validation_root = Path(validation_root).resolve(strict=True)
    producer = _producer_identity(repository_root, source_commit, inputs)
    api_responses = {
        "run": {"bytes": run_response.bytes,
                "sha256": run_response.sha256},
        "jobs": {"bytes": jobs_response.bytes,
                 "sha256": jobs_response.sha256},
        "artifact": {"bytes": artifact_response.bytes,
                     "sha256": artifact_response.sha256},
    }
    run_value = _api_response(run_response, "workflow run response")
    jobs_value = _api_response(jobs_response, "workflow jobs response")
    artifact_value = _api_response(
        artifact_response, "artifact response")
    run = validate_run(
        run_value, run_id, source_commit, source_ref)
    job = validate_jobs(jobs_value, run)
    metadata = artifact_value
    archive = validate_artifact(metadata, archive, run, variant, now)
    report_raw, archive_audit = read_artifact(archive)
    reports = {name: unique_json(raw) for name, raw in report_raw.items()}

    lock_raw = inputs["image/desktop-images.lock.json"]
    lock = unique_json(lock_raw)
    pins = unique_json(inputs["image/base-images.json"])
    selected = lock["images"][variant]
    manifest = require_desktop_image(lock, pins, variant)
    image_expires = _utc(selected.get("expires_at"), "development image expiry")
    current = datetime.now(timezone.utc) if now is None else now
    require(image_expires > current.astimezone(timezone.utc),
            "selected development image artifact is already expired")

    readiness = {
        "schema": 1,
        "variant": variant,
        "preflight_run": run_id,
        "repository_id": REPOSITORY["id"],
        "evidence_artifact_id": metadata["id"],
        "evidence_artifact_bytes": metadata["size_in_bytes"],
        "evidence_artifact_sha256": metadata["digest"].removeprefix("sha256:"),
        "source_commit": source_commit,
        "inspect_sha256": digest_bytes(report_raw["inspect"]),
        "prepare_sha256": digest_bytes(report_raw["prepare"]),
        "independent_check_sha256": "0" * 64,
        "kernel_observation_sha256": reports["inspect"].get(
            "kernel_copy", {}).get("observation_sha256"),
        "manifest_digest": reports["inspect"].get(
            "loaded_image", {}).get("Digest"),
    }
    current_lock = digest_bytes(lock_raw)
    independent = _independent_check(
        readiness, selected, current_lock, reports, metadata)
    independent_raw = (json.dumps(independent, indent=2) + "\n").encode()
    readiness["independent_check_sha256"] = digest_bytes(independent_raw)
    candidate_bytes = {**report_raw, "independent_check": independent_raw}
    expected = expected_inputs(validation_root, lock, pins, variant)
    validated = validate_retained_preflight(
        validation_root, readiness, selected, manifest, expected,
        candidate_bytes)
    reconciliation = {
        "schema": 1,
        "candidate_staged": True,
        "repository_selected": False,
        "source": readiness,
        "run": {
            "id": run_id,
            "attempt": run["run_attempt"],
            "head_ref": source_ref,
            "head_sha": source_commit,
            "head_tree": producer["head_tree"],
            "event": run["event"],
            "workflow": WORKFLOW,
            "job_id": job.get("id"),
            "job_name": job["name"],
            "conclusion": job["conclusion"],
            "url": run.get("html_url"),
        },
        "artifact": {
            "id": metadata["id"],
            "name": metadata["name"],
            "bytes": metadata["size_in_bytes"],
            "digest": metadata["digest"],
            "expires_at": metadata["expires_at"],
            "downloaded_digest_matched": True,
        },
        "archive_audit": archive_audit,
        "api_responses": api_responses,
        "producer": producer,
        "reconciler": reconciler,
        "image_binding": {
            "desktop_lock_sha256": current_lock,
            "base_images_sha256": digest_bytes(
                inputs["image/base-images.json"]),
            "workflow_sha256": digest_bytes(inputs[WORKFLOW_PATH]),
            "image_artifact": selected["artifact"],
            "image_source_run": selected["run_id"],
            "image_source_commit": selected["tested_commit"],
            "image_manifest_sha256": selected["manifest_sha256"],
            "oci_archive": manifest["archive"],
            "manifest_digest": readiness["manifest_digest"],
        },
        "checks": {
            "required_workflow_steps": len(REQUIRED_STEPS),
            "prepare_passed": validated["prepare"]["passed"],
            "inspect_passed": validated["inspect"]["passed"],
            "installed_files_checked": validated["inspect"]["installed_files"]
                ["installed_files_checked"],
            "installed_package_identities_preserved": validated["inspect"]
                ["installed_files"]["all_package_identities_preserved_after_build"],
            "cleanup_complete": validated["inspect"]["image_removed"],
        },
        "claims": {
            "installation_attempted": False,
            "guest_booted": False,
            "landlock_qualified": False,
            "containment_qualified": False,
            "os_qualified": False,
            "signature_qualified": False,
            "release_qualified": False,
        },
        "limitations": ("This candidate authenticates and validates a read-only "
                        "hosted preflight. It is not selected until its staged "
                        "files are reviewed and committed."),
    }
    _recheck_reconciler_context(
        repository_root, reconciler["head_commit"], snapshots)
    return {
        "readiness": readiness,
        "report_bytes": candidate_bytes,
        "reconciliation": reconciliation,
    }


def _api_bytes_for_snapshot(response, description):
    """Transport bounded raw API bytes without trusting caller-side parsing."""
    raw = response.raw if isinstance(response, ApiResponse) else response
    require(isinstance(raw, bytes) and 0 < len(raw) <= MAX_API_BYTES,
            description + " is not bounded raw API input")
    return base64.b64encode(raw).decode("ascii")


def build_candidate(root, run, jobs, metadata, archive, run_id, source_commit,
                    source_ref, variant, now=None):
    """Build only through the clean target checkout's captured code snapshot."""
    variant = require_variant(variant)
    root = Path(root).resolve(strict=True)
    reconciler, inputs, snapshots = _reconciler_context(root, variant)
    archive_path = Path(os.path.abspath(os.fspath(archive)))
    when = None
    if now is not None:
        require(isinstance(now, datetime) and now.tzinfo is not None,
                "candidate validation time has no timezone")
        when = now.isoformat()
    request = {
        "api_responses": {
            "run": _api_bytes_for_snapshot(run, "workflow run response"),
            "jobs": _api_bytes_for_snapshot(jobs, "workflow jobs response"),
            "artifact": _api_bytes_for_snapshot(
                metadata, "artifact response"),
        },
        "archive_path": str(archive_path),
        "now": when,
        "repository_root": str(root),
        "run_id": run_id,
        "source_commit": source_commit,
        "source_ref": source_ref,
        "variant": variant,
    }
    with tempfile.TemporaryDirectory(
            prefix="symbi-preflight-reconciler-") as temporary:
        snapshot_root = Path(temporary).resolve(strict=True)
        _materialize_snapshot(snapshot_root, snapshots)
        _verify_materialized_snapshot(snapshot_root, snapshots)
        candidate = _run_snapshot_validator(
            snapshot_root, snapshots, request)
        _verify_materialized_snapshot(snapshot_root, snapshots)
    _recheck_reconciler_context(
        root, reconciler["head_commit"], snapshots)
    return candidate


def _write_new_at(directory, name, raw):
    require(isinstance(name, str) and name and "/" not in name,
            "candidate filename is not direct")
    descriptor = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL
                         | os.O_CLOEXEC | os.O_NOFOLLOW, 0o600,
                         dir_fd=directory)
    try:
        with os.fdopen(descriptor, "wb") as output:
            descriptor = -1
            output.write(raw)
            output.flush()
            os.fchmod(output.fileno(), 0o644)
            os.fsync(output.fileno())
    finally:
        if descriptor >= 0:
            os.close(descriptor)
    os.fsync(directory)


def _mkdirs_at(directory, parts):
    current = os.dup(directory)
    try:
        for name in parts:
            require(isinstance(name, str) and name and "/" not in name
                    and name not in (".", ".."),
                    "candidate directory name is not direct")
            os.mkdir(name, mode=0o700, dir_fd=current)
            os.fsync(current)
            following = os.open(
                name, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC
                | os.O_NOFOLLOW, dir_fd=current)
            os.close(current)
            current = following
        return current
    except BaseException:
        os.close(current)
        raise


def _safe_leaf(name):
    return (isinstance(name, str) and name and "/" not in name
            and "\\" not in name and "\x00" not in name
            and name not in (".", ".."))


def _directory_identity(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid)


def _named_directory_is_held(parent, name, descriptor, identity):
    try:
        named = os.stat(name, dir_fd=parent, follow_symlinks=False)
        held = os.fstat(descriptor)
    except OSError:
        return False
    return (stat.S_ISDIR(named.st_mode)
            and _directory_identity(named) == identity
            and _directory_identity(held) == identity)


def _rename_noreplace_at(source_parent, source_name, destination_parent,
                         destination_name):
    """Atomically publish one directory name without replacing another."""
    require(type(source_parent) is int and type(destination_parent) is int
            and _safe_leaf(source_name) and _safe_leaf(destination_name),
            "candidate publication names or descriptors are invalid")
    try:
        renameat2 = ctypes.CDLL(None, use_errno=True).renameat2
    except AttributeError as error:
        raise ValueError(
            "atomic no-replace candidate publication is unavailable") from error
    renameat2.argtypes = (
        ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p,
        ctypes.c_uint,
    )
    renameat2.restype = ctypes.c_int
    ctypes.set_errno(0)
    result = renameat2(
        source_parent, os.fsencode(source_name),
        destination_parent, os.fsencode(destination_name),
        _RENAME_NOREPLACE,
    )
    if result != 0:
        number = ctypes.get_errno()
        if number == errno.EEXIST:
            raise FileExistsError(
                number, "candidate destination already exists",
                destination_name)
        raise OSError(
            number, "atomic no-replace candidate publication failed",
            destination_name)


def _restore_cleanup_claim(parent, claimed, original):
    """Best-effort restoration after an atomic cleanup claim found a swap."""
    try:
        _rename_noreplace_at(parent, claimed, parent, original)
    except OSError:
        pass


def _claim_cleanup_name(parent, name, identity, descriptor=None):
    """Move a cleanup target to a private random name, then bind its inode."""
    require(_safe_leaf(name), "candidate cleanup name is not direct")
    claimed = ".candidate.cleanup-" + secrets.token_hex(12)
    _rename_noreplace_at(parent, name, parent, claimed)
    try:
        current = os.stat(claimed, dir_fd=parent, follow_symlinks=False)
        held = os.fstat(descriptor) if descriptor is not None else current
        require(_directory_identity(current) == identity
                and _directory_identity(held) == identity,
                "candidate cleanup name changed")
    except (OSError, ValueError):
        _restore_cleanup_claim(parent, claimed, name)
        raise
    return claimed


def _claimed_cleanup_identity(parent, name, identity, descriptor=None):
    """Recheck a private cleanup alias at its deletion boundary."""
    current = os.stat(name, dir_fd=parent, follow_symlinks=False)
    held = os.fstat(descriptor) if descriptor is not None else current
    require(_directory_identity(current) == identity
            and _directory_identity(held) == identity,
            "candidate cleanup alias changed before deletion")
    return current


def _unlink_claimed_at(parent, name, identity):
    """Delete only the non-directory still bound to one private alias."""
    current = _claimed_cleanup_identity(parent, name, identity)
    require(not stat.S_ISDIR(current.st_mode),
            "candidate cleanup alias changed before deletion")
    os.unlink(name, dir_fd=parent)


def _rmdir_claimed_at(parent, name, identity, descriptor=None):
    """Delete only the directory still bound to one private alias."""
    current = _claimed_cleanup_identity(parent, name, identity, descriptor)
    require(stat.S_ISDIR(current.st_mode),
            "candidate cleanup alias changed before deletion")
    os.rmdir(name, dir_fd=parent)


def _remove_tree_contents(directory):
    """Remove entries only after atomically claiming private random names."""
    for child in os.listdir(directory):
        require(_safe_leaf(child), "candidate cleanup member is not direct")
        info = os.stat(child, dir_fd=directory, follow_symlinks=False)
        identity = _directory_identity(info)
        if stat.S_ISDIR(info.st_mode):
            held = os.open(child, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC
                           | os.O_NOFOLLOW, dir_fd=directory)
            try:
                require(_directory_identity(os.fstat(held)) == identity,
                        "candidate cleanup member changed while opening")
                claimed = _claim_cleanup_name(
                    directory, child, identity, held)
                _remove_tree_contents(held)
                os.fsync(held)
                _rmdir_claimed_at(directory, claimed, identity, held)
            finally:
                os.close(held)
        else:
            claimed = _claim_cleanup_name(directory, child, identity)
            _unlink_claimed_at(directory, claimed, identity)


def _remove_tree_at(parent, name, identity, descriptor=None):
    """Atomically claim and remove one unpublished private staging tree."""
    owned = descriptor is None
    directory = descriptor
    if directory is None:
        directory = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC
                            | os.O_NOFOLLOW, dir_fd=parent)
    try:
        require(_directory_identity(os.fstat(directory)) == identity,
                "candidate cleanup name changed while opening")
        claimed = _claim_cleanup_name(parent, name, identity, directory)
        _remove_tree_contents(directory)
        os.fsync(directory)
        _rmdir_claimed_at(parent, claimed, identity, directory)
    finally:
        if owned:
            os.close(directory)
    os.fsync(parent)


def _remove_empty_directory_at(parent, name, identity):
    """Remove a just-created stage even when its descriptor cannot be opened."""
    claimed = _claim_cleanup_name(parent, name, identity)
    _rmdir_claimed_at(parent, claimed, identity)
    os.fsync(parent)


def _same_directory(path, info):
    try:
        current = path.lstat()
    except OSError:
        return False
    return (stat.S_ISDIR(current.st_mode)
            and (current.st_dev, current.st_ino, current.st_mode)
            == (info.st_dev, info.st_ino, info.st_mode))


def write_candidate(destination, candidate):
    destination = Path(destination)
    require(destination.is_absolute()
            and destination.resolve(strict=False) == destination
            and _safe_leaf(destination.name)
            and not destination.exists() and not destination.is_symlink()
            and destination.parent.is_dir()
            and destination.parent.resolve() == destination.parent,
            "candidate destination must be a fresh absolute direct path")
    run_id = candidate["readiness"]["preflight_run"]
    parent_path = destination.parent
    parent_info = parent_path.lstat()
    require(stat.S_ISDIR(parent_info.st_mode)
            and parent_info.st_uid == os.geteuid()
            and not parent_info.st_mode & 0o022,
            "candidate parent is not an owner-controlled directory")
    parent = os.open(parent_path, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC
                     | os.O_NOFOLLOW)
    opened = os.fstat(parent)
    require((opened.st_dev, opened.st_ino, opened.st_mode)
            == (parent_info.st_dev, parent_info.st_ino, parent_info.st_mode),
            "candidate parent changed while opening")
    staging_name = "." + destination.name + ".staging-" + secrets.token_hex(12)
    require(_safe_leaf(staging_name),
            "candidate staging name is not direct")
    created = False
    published = False
    stage = None
    stage_identity = None
    try:
        os.mkdir(staging_name, mode=0o700, dir_fd=parent)
        created = True
        created_info = os.stat(
            staging_name, dir_fd=parent, follow_symlinks=False)
        require(stat.S_ISDIR(created_info.st_mode),
                "candidate staging path is not a directory")
        stage_identity = _directory_identity(created_info)
        stage = os.open(staging_name, os.O_RDONLY | os.O_DIRECTORY
                        | os.O_CLOEXEC | os.O_NOFOLLOW, dir_fd=parent)
        require(_named_directory_is_held(
                    parent, staging_name, stage, stage_identity),
                "candidate staging identity changed while opening")
        os.fsync(parent)
        reports = _mkdirs_at(
            stage, ("docs", "security", "reports",
                    "P0-03-atomic-preflight"))
        try:
            evidence = _mkdirs_at(reports, (str(run_id),))
            try:
                for name in ("prepare", "inspect", "independent_check"):
                    _write_new_at(
                        evidence, name.replace("_", "-") + ".json",
                        candidate["report_bytes"][name])
            finally:
                os.close(evidence)
            _write_new_at(
                reports, str(run_id) + "-reconciled.json",
                (json.dumps(candidate["reconciliation"], indent=2)
                 + "\n").encode())
        finally:
            os.close(reports)
        atomic = _mkdirs_at(stage, ("image", "atomic"))
        try:
            variant = require_variant(candidate["readiness"].get("variant"))
            _write_new_at(
                atomic, preflight_lock_path(Path("."), variant).name,
                (json.dumps(candidate["readiness"], indent=2)
                 + "\n").encode())
        finally:
            os.close(atomic)
        os.fsync(stage)
        require(_same_directory(parent_path, parent_info),
                "candidate parent changed before publication")
        require(_named_directory_is_held(
                    parent, staging_name, stage, stage_identity),
                "candidate staging identity changed before publication")
        _rename_noreplace_at(
            parent, staging_name, parent, destination.name)
        created = False
        published = True
        require(_named_directory_is_held(
                    parent, destination.name, stage, stage_identity),
                "candidate destination changed during publication")
        os.fsync(parent)
        require(_same_directory(parent_path, parent_info),
                "candidate parent changed during publication")
        require(_named_directory_is_held(
                    parent, destination.name, stage, stage_identity),
                "candidate destination changed after publication")
        return destination
    except BaseException:
        if created and not published and stage_identity is not None:
            try:
                if stage is None:
                    _remove_empty_directory_at(
                        parent, staging_name, stage_identity)
                else:
                    _remove_tree_at(
                        parent, staging_name, stage_identity, descriptor=stage)
            except (OSError, ValueError):
                pass
        raise
    finally:
        if stage is not None:
            os.close(stage)
        os.close(parent)


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Validate one exact hosted preflight into a fresh review tree")
    parser.add_argument("--root", type=Path, default=Path.cwd())
    parser.add_argument("--run-id", type=int, required=True)
    parser.add_argument("--source-commit", required=True)
    parser.add_argument("--source-ref", required=True)
    parser.add_argument("--variant", choices=("generic", "nvidia"),
                        required=True)
    parser.add_argument("--run-metadata", type=Path, required=True)
    parser.add_argument("--jobs-metadata", type=Path, required=True)
    parser.add_argument("--artifact-metadata", type=Path, required=True)
    parser.add_argument("--artifact-zip", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        candidate = build_candidate(
            args.root,
            _read_direct_file(
                args.run_metadata, MAX_API_BYTES, "GitHub API response"),
            _read_direct_file(
                args.jobs_metadata, MAX_API_BYTES, "GitHub API response"),
            _read_direct_file(
                args.artifact_metadata, MAX_API_BYTES, "GitHub API response"),
            args.artifact_zip, args.run_id,
            args.source_commit, args.source_ref, variant=args.variant)
        destination = write_candidate(args.output, candidate)
        print(json.dumps({
            "candidate": str(destination),
            "preflight_run": candidate["readiness"]["preflight_run"],
            "source_commit": candidate["readiness"]["source_commit"],
            "variant": candidate["readiness"]["variant"],
            "selected": False,
            "os_qualified": False,
            "release_qualified": False,
        }, sort_keys=True))
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError,
            zipfile.BadZipFile) as error:
        parser.exit(1, "Hosted preflight candidate rejected: " + str(error) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
