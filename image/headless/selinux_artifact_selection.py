#!/usr/bin/env python3
"""Validate and stage one reviewed headless SELinux prebuilt artifact.

The committed lock is deliberately pending.  The production entry point loads
and validates that lock before it opens an archive or creates an output path.
Selecting a future hosted result requires a separately reviewed lock update.
"""
import argparse
import copy
import ctypes
import errno
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import stat
import zipfile

from image.atomic.selinux import artifact
from image.atomic.selinux.policy import validate_sesearch_evidence


ROOT = Path(__file__).resolve().parents[2]
LOCK_PATH = Path("image/headless/selinux-artifact.lock.json")
PROFILE = "headless-selinux-artifact-selection"
INSTALL_PROFILE = "symbi-atomic-update-prebuilt-install"
PENDING_SCOPE = (
    "Dormant headless SELinux artifact-selection contract awaiting fresh "
    "hosted build evidence and separate review; no artifact access, image "
    "assembly, compatibility, OS or release qualification"
)
SELECTED_SCOPE = (
    "Reviewed headless SELinux artifact selected for offline image assembly; "
    "selection does not establish image compatibility, installation, boot, OS "
    "or release qualification"
)
INSTALL_SCOPE = (
    "Hash-bound prebuilt Atomic update SELinux payload selected for the "
    "headless image build; installation, image, boot, OS and release "
    "qualification remain unproved"
)
PENDING_CLAIMS = {
    "artifacts_produced": False,
    "selected": False,
    "consumable": False,
    "installed": False,
    "compatibility_verified": False,
    "os_qualified": False,
    "release_qualified": False,
}
SELECTED_CLAIMS = {
    "artifacts_produced": True,
    "selected": True,
    "consumable": True,
    "installed": False,
    "compatibility_verified": False,
    "os_qualified": False,
    "release_qualified": False,
}
INSTALL_CLAIMS = {
    "selected": True,
    "consumable": True,
    "installed": False,
    "os_qualified": False,
    "release_qualified": False,
}
SHA256 = re.compile(r"[a-f0-9]{64}")
COMMIT = re.compile(r"[a-f0-9]{40}")
TIMESTAMP = re.compile(
    r"20[0-9]{2}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12][0-9]|3[01])T"
    r"(?:[01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9]Z")
MAX_LOCK_BYTES = 1024 * 1024
MAX_ARCHIVE_BYTES = 4 * 1024 * 1024
MAX_MANIFEST_BYTES = 1024 * 1024
RENAME_NOREPLACE = 1


def _require(condition, message):
    if not condition:
        raise ValueError(message)


def _exact(value, fields, label):
    _require(isinstance(value, dict) and set(value) == set(fields),
             label + " fields changed")


def canonical_bytes(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":"))
            + "\n").encode("utf-8")


def _unique_json(raw, label, maximum=MAX_LOCK_BYTES):
    _require(isinstance(raw, bytes) and 0 < len(raw) <= maximum,
             label + " is empty or oversized")

    def pairs(rows):
        result = {}
        for key, value in rows:
            _require(key not in result, "duplicate " + label + " key")
            result[key] = value
        return result

    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=pairs)
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise ValueError("malformed " + label) from error


def _identity(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid,
            info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _published_directory_identity(info):
    """Return controls that a same-filesystem rename does not update."""
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid,
            info.st_nlink, info.st_size, info.st_mtime_ns)


def _read_descriptor(descriptor, maximum, label):
    before = os.fstat(descriptor)
    _require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
             and 0 < before.st_size <= maximum,
             label + " controls changed")
    os.lseek(descriptor, 0, os.SEEK_SET)
    chunks = []
    count = 0
    while True:
        chunk = os.read(descriptor, min(65536, maximum + 1 - count))
        if not chunk:
            break
        count += len(chunk)
        _require(count <= maximum, label + " exceeds its byte ceiling")
        chunks.append(chunk)
    after = os.fstat(descriptor)
    _require(count == before.st_size and _identity(before) == _identity(after),
             label + " changed while reading")
    return b"".join(chunks)


def _open_relative(root, relative):
    relative = Path(relative)
    _require(not relative.is_absolute() and relative.parts
             and all(part not in ("", ".", "..") for part in relative.parts),
             "selected input path is unsafe")
    descriptor = os.open(
        root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        for part in relative.parts[:-1]:
            child = os.open(
                part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
                | os.O_CLOEXEC, dir_fd=descriptor)
            os.close(descriptor)
            descriptor = child
        return os.open(
            relative.parts[-1], os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW
            | os.O_CLOEXEC, dir_fd=descriptor)
    finally:
        os.close(descriptor)


def _hash_bound_input(root, row, label):
    _exact(row, {"path", "sha256"}, label)
    _require(isinstance(row["path"], str)
             and SHA256.fullmatch(row["sha256"] or ""),
             label + " binding is invalid")
    descriptor = _open_relative(root, row["path"])
    try:
        raw = _read_descriptor(descriptor, MAX_LOCK_BYTES, label)
    finally:
        os.close(descriptor)
    _require(hashlib.sha256(raw).hexdigest() == row["sha256"],
             label + " bytes changed")
    return raw


def _validate_artifacts(rows):
    _require(isinstance(rows, dict) and set(rows) == set(artifact.ARTIFACTS),
             "selected SELinux artifact inventory changed")
    checked = {}
    for name, (mode, maximum, _elf) in artifact.ARTIFACTS.items():
        row = rows[name]
        _exact(row, {"bytes", "sha256", "mode"}, "artifact identity")
        _require(type(row["bytes"]) is int and 0 < row["bytes"] <= maximum
                 and SHA256.fullmatch(row["sha256"] or "")
                 and row["sha256"] != "0" * 64
                 and row["mode"] == format(mode, "04o"),
                 "selected SELinux artifact identity changed")
        checked[name] = copy.deepcopy(row)
    _require(len({row["sha256"] for row in checked.values()}) == len(checked),
             "selected SELinux artifact identities overlap")
    return checked


def _validate_source_hashes(rows):
    _require(isinstance(rows, dict)
             and set(rows) == set(artifact.SOURCE_PATHS)
             and all(isinstance(path, str)
                     and SHA256.fullmatch(value or "")
                     and value != "0" * 64
                     for path, value in rows.items()),
             "selected SELinux source binding changed")
    return copy.deepcopy(rows)


def _validate_source(source):
    _exact(source, {"repository", "workflow", "run", "artifact"},
           "selected artifact source")
    _require(source["repository"] == "ThirdKeyAI/symbi-os"
             and source["workflow"] ==
             ".github/workflows/headless-selinux-artifact.yml",
             "selected artifact repository or workflow changed")
    run = source["run"]
    _exact(run, {"id", "attempt", "head_sha", "event", "conclusion"},
           "selected artifact run")
    _require(type(run["id"]) is int and run["id"] > 0
             and type(run["attempt"]) is int and run["attempt"] > 0
             and COMMIT.fullmatch(run["head_sha"] or "")
             and run["event"] == "workflow_dispatch"
             and run["conclusion"] == "success",
             "selected artifact run is invalid")
    retained = source["artifact"]
    _exact(retained, {"id", "name", "bytes", "sha256", "expires_at"},
           "selected hosted artifact")
    _require(type(retained["id"]) is int and retained["id"] > 0
             and retained["name"] == "headless-selinux-artifact-candidates"
             and type(retained["bytes"]) is int
             and 0 < retained["bytes"] <= MAX_ARCHIVE_BYTES
             and SHA256.fullmatch(retained["sha256"] or "")
             and retained["sha256"] != "0" * 64
             and TIMESTAMP.fullmatch(retained["expires_at"] or ""),
             "selected hosted artifact is invalid")
    return copy.deepcopy(source)


def validate_lock(lock, *, root):
    """Validate pending or selected state without opening any artifact."""
    root = Path(root).resolve(strict=True)
    _exact(lock, {"schema", "profile", "state", "scope", "inputs",
                  "selection", "claims"}, "headless artifact lock")
    _require(type(lock["schema"]) is int and lock["schema"] == 1
             and lock["profile"] == PROFILE,
             "headless artifact lock identity changed")
    inputs = lock["inputs"]
    _exact(inputs, {"execution_contract", "requirements", "rpm_lock"},
           "headless artifact lock inputs")
    for name in sorted(inputs):
        _hash_bound_input(root, inputs[name], "headless artifact " + name)
    if lock["state"] == "pending-selection":
        _require(lock["scope"] == PENDING_SCOPE and lock["selection"] is None
                 and lock["claims"] == PENDING_CLAIMS,
                 "pending headless artifact lock made a claim")
        return copy.deepcopy(lock)
    _require(lock["state"] == "selected" and lock["scope"] == SELECTED_SCOPE
             and lock["claims"] == SELECTED_CLAIMS,
             "headless artifact selection state changed")
    selection = lock["selection"]
    _exact(selection, {"source", "source_sha256",
                       "candidate_manifest_sha256",
                       "candidate_selection_sha256", "selected_pass",
                       "artifacts", "expected_policy_contract"},
           "headless artifact selection")
    _validate_source(selection["source"])
    _validate_source_hashes(selection["source_sha256"])
    _require(SHA256.fullmatch(selection["candidate_manifest_sha256"] or "")
             and selection["candidate_manifest_sha256"] != "0" * 64
             and SHA256.fullmatch(selection["candidate_selection_sha256"] or "")
             and selection["candidate_selection_sha256"] != "0" * 64
             and selection["selected_pass"] == "pass-a",
             "headless artifact selection binding changed")
    _validate_artifacts(selection["artifacts"])
    validate_sesearch_evidence(selection["expected_policy_contract"])
    return copy.deepcopy(lock)


def load_lock(root=ROOT):
    root = Path(root).resolve(strict=True)
    descriptor = _open_relative(root, LOCK_PATH)
    try:
        raw = _read_descriptor(descriptor, MAX_LOCK_BYTES,
                               "headless artifact lock")
    finally:
        os.close(descriptor)
    lock = _unique_json(raw, "headless artifact lock")
    _require(raw == json.dumps(lock, sort_keys=True, indent=2).encode("utf-8")
             + b"\n", "headless artifact lock is not canonical")
    return validate_lock(lock, root=root)


def load_selected_lock(root=ROOT):
    lock = load_lock(root)
    _require(lock["state"] == "selected",
             "headless SELinux artifact selection is pending hosted evidence "
             "and review")
    return lock


def _install_contract(lock):
    selected = lock["selection"]
    lock_raw = (json.dumps(lock, sort_keys=True, indent=2).encode("utf-8")
                + b"\n")
    return {
        "schema": 1,
        "profile": INSTALL_PROFILE,
        "release_profile": "headless",
        "selection_lock_sha256": hashlib.sha256(lock_raw).hexdigest(),
        "candidate_manifest_sha256": selected["candidate_manifest_sha256"],
        "candidate_selection_sha256":
            selected["candidate_selection_sha256"],
        "source": copy.deepcopy(selected["source"]),
        "source_sha256": copy.deepcopy(selected["source_sha256"]),
        "artifacts": copy.deepcopy(selected["artifacts"]),
        "expected_policy_contract": copy.deepcopy(
            selected["expected_policy_contract"]),
        "claims": copy.deepcopy(INSTALL_CLAIMS),
        "scope": INSTALL_SCOPE,
    }


def _read_archive(path, binding):
    descriptor = os.open(
        path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        before = os.fstat(descriptor)
        _require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
                 and before.st_size == binding["bytes"],
                 "selected artifact archive controls changed")
        raw = _read_descriptor(
            descriptor, MAX_ARCHIVE_BYTES, "selected artifact archive")
        _require(hashlib.sha256(raw).hexdigest() == binding["sha256"],
                 "selected artifact archive bytes changed")
        return raw
    finally:
        os.close(descriptor)


def _archive_members(raw):
    expected = {
        "candidate-manifest.json",
        *(pass_name + "/" + name
          for pass_name in ("pass-a", "pass-b")
          for name in artifact.ARTIFACTS),
    }
    from io import BytesIO
    try:
        with zipfile.ZipFile(BytesIO(raw), "r") as archive:
            rows = archive.infolist()
            names = [row.filename for row in rows]
            _require(len(names) == len(set(names)) and set(names) == expected,
                     "selected artifact archive inventory changed")
            result = {}
            for row in rows:
                _require(not row.is_dir() and not row.flag_bits & 0x1
                         and row.file_size <= MAX_MANIFEST_BYTES
                         and row.compress_size <= MAX_ARCHIVE_BYTES,
                         "selected artifact archive member is unsafe")
                maximum = (MAX_MANIFEST_BYTES if row.filename ==
                           "candidate-manifest.json" else
                           artifact.ARTIFACTS[row.filename.split("/", 1)[1]][1])
                _require(0 < row.file_size <= maximum,
                         "selected artifact archive member exceeds its bound")
                value = archive.read(row)
                _require(len(value) == row.file_size,
                         "selected artifact archive member is incomplete")
                result[row.filename] = value
            return result
    except (zipfile.BadZipFile, RuntimeError) as error:
        raise ValueError("selected artifact archive is malformed") from error


def _validate_candidate_manifest(raw, selected, *, root):
    _require(hashlib.sha256(raw).hexdigest()
             == selected["candidate_manifest_sha256"],
             "selected candidate manifest bytes changed")
    manifest = _unique_json(raw, "candidate manifest", MAX_MANIFEST_BYTES)
    _require(raw == canonical_bytes(manifest),
             "selected candidate manifest is not canonical")
    required = {
        "schema", "profile", "selection_sha256", "selection",
        "package_input", "passes", "host_execution", "artifacts",
        "byte_comparison", "semantic_comparison", "payload_boundary",
        "status", "selected", "consumable", "os_qualified",
        "release_qualified", "scope",
    }
    _exact(manifest, required, "candidate manifest")
    checked_selection = artifact.validate_selection(
        manifest["selection"], root=root)
    _require(type(manifest["schema"]) is int and manifest["schema"] == 1
             and manifest["profile"] ==
             "headless-selinux-offline-build-candidate"
             and manifest["status"] == "verified-offline-build-candidate"
             and manifest["scope"] == (
                 "Two independent offline build observations with exact "
                 "payload and expanded policy comparison; no selected output, "
                 "image, OS or release qualification")
             and manifest["selection_sha256"] ==
             selected["candidate_selection_sha256"]
             == hashlib.sha256(artifact.canonical_bytes(
                 checked_selection)).hexdigest()
             and manifest["artifacts"] == selected["artifacts"]
             and manifest["byte_comparison"] == {
                 "directories": 2, "byte_identical": True,
                 "independent_builds_verified": True}
             and manifest["semantic_comparison"] == {
                 "modules": 2, "identical": True,
                 "contract_verified": True}
             and manifest["host_execution"].get("verified") is True
             and manifest["selected"] is False
             and manifest["consumable"] is False
             and manifest["os_qualified"] is False
             and manifest["release_qualified"] is False,
             "selected candidate manifest claims changed")
    _require(checked_selection["source_sha256"] ==
             selected["source_sha256"],
             "selected candidate source binding changed")
    passes = manifest["passes"]
    _require(isinstance(passes, list) and len(passes) == 2
             and [row.get("pass") for row in passes] == ["pass-a", "pass-b"]
             and all(row.get("selection_sha256") ==
                     selected["candidate_selection_sha256"] for row in passes)
             and all(row.get("artifacts") == selected["artifacts"]
                     for row in passes)
             and all(row.get("expanded_policy") ==
                     selected["expected_policy_contract"] for row in passes)
             and all(row.get("claims") == {
                         "build_executed": True,
                         "artifacts_produced": True,
                         "selected": False,
                         "consumable": False,
                         "os_qualified": False,
                         "release_qualified": False,
                     } for row in passes),
             "selected candidate pass evidence changed")
    return manifest, checked_selection


def _payload_identity(raw, name):
    mode, maximum, elf = artifact.ARTIFACTS[name]
    _require(0 < len(raw) <= maximum
             and (not elf or raw.startswith(b"\x7fELF")),
             "selected artifact payload type changed")
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "mode": format(mode, "04o")}


def _rename_noreplace(old_name, new_name, directory):
    libc = ctypes.CDLL(None, use_errno=True)
    function = getattr(libc, "renameat2", None)
    _require(function is not None,
             "atomic no-replace rename is unavailable")
    result = function(
        ctypes.c_int(directory), ctypes.c_char_p(os.fsencode(old_name)),
        ctypes.c_int(directory), ctypes.c_char_p(os.fsencode(new_name)),
        ctypes.c_uint(RENAME_NOREPLACE))
    if result != 0:
        number = ctypes.get_errno()
        if number == errno.EEXIST:
            raise FileExistsError(number, os.strerror(number), new_name)
        raise OSError(number, os.strerror(number), new_name)


def _write_file(directory, name, raw, mode):
    descriptor = os.open(
        name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
        | os.O_CLOEXEC, mode, dir_fd=directory)
    try:
        view = memoryview(raw)
        while view:
            written = os.write(descriptor, view)
            _require(written > 0, "selected artifact staging made no progress")
            view = view[written:]
        os.fchmod(descriptor, mode)
        os.fsync(descriptor)
        observed = os.fstat(descriptor)
        _require(stat.S_ISREG(observed.st_mode) and observed.st_nlink == 1
                 and observed.st_size == len(raw)
                 and stat.S_IMODE(observed.st_mode) == mode,
                 "selected artifact staged file controls changed")
    finally:
        os.close(descriptor)


def _stage_output(output, payloads, contract):
    output = Path(output).absolute()
    _require(output.name not in ("", ".", "..")
             and output.parent != output
             and output.parent.resolve(strict=True) == output.parent,
             "selected artifact output path is unsafe")
    parent = os.open(
        output.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
        | os.O_CLOEXEC)
    candidate = "." + output.name + ".candidate-" + secrets.token_hex(16)
    created = False
    published = False
    completed = False
    candidate_identity = None
    try:
        os.mkdir(candidate, 0o700, dir_fd=parent)
        created = True
        directory = os.open(
            candidate, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
            | os.O_CLOEXEC, dir_fd=parent)
        try:
            for name in sorted(payloads):
                mode = artifact.ARTIFACTS[name][0]
                _write_file(directory, name, payloads[name], mode)
            _write_file(directory, "install-contract.json",
                        canonical_bytes(contract), 0o444)
            os.fsync(directory)
            os.fchmod(directory, 0o555)
            candidate_identity = _published_directory_identity(
                os.fstat(directory))
        finally:
            os.close(directory)
        _rename_noreplace(candidate, output.name, parent)
        published = True
        os.fsync(parent)
        completed = True
    finally:
        if created and not completed:
            try:
                directory = os.open(
                    output.name if published else candidate,
                    os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
                    | os.O_CLOEXEC, dir_fd=parent)
                try:
                    _require(candidate_identity is None
                             or _published_directory_identity(
                                 os.fstat(directory)) ==
                             candidate_identity,
                             "selected artifact staging identity changed "
                             "during cleanup")
                    os.fchmod(directory, 0o700)
                    for name in (*artifact.ARTIFACTS,
                                 "install-contract.json"):
                        try:
                            os.unlink(name, dir_fd=directory)
                        except FileNotFoundError:
                            pass
                finally:
                    os.close(directory)
                os.rmdir(output.name if published else candidate,
                         dir_fd=parent)
                os.fsync(parent)
            except FileNotFoundError:
                pass
        os.close(parent)


def stage_selected_archive(root, archive, output):
    """Stage a selected archive after validating all retained bindings.

    Loading the selected lock is intentionally the first operation.  In the
    pending state neither ``archive`` nor ``output`` is inspected.
    """
    root = Path(root).resolve(strict=True)
    lock = load_selected_lock(root)
    selected = lock["selection"]
    raw = _read_archive(archive, selected["source"]["artifact"])
    members = _archive_members(raw)
    manifest, build_selection = _validate_candidate_manifest(
        members["candidate-manifest.json"], selected, root=root)
    for pass_name in ("pass-a", "pass-b"):
        observed = {
            name: _payload_identity(members[pass_name + "/" + name], name)
            for name in artifact.ARTIFACTS}
        _require(observed == selected["artifacts"],
                 "selected artifact payload bytes changed")
    payloads = {
        name: members[selected["selected_pass"] + "/" + name]
        for name in artifact.ARTIFACTS}
    _require(build_selection["source_sha256"] == selected["source_sha256"],
             "selected candidate source binding changed")
    contract = _install_contract(lock)
    _stage_output(output, payloads, contract)
    return contract


def validate_staged_output(root, output, *, expected_uid=None,
                           expected_gid=None):
    """Bind a staged bundle to the selected lock before recipe emission."""
    root = Path(root).resolve(strict=True)
    lock = load_selected_lock(root)
    expected = _install_contract(lock)
    raw = canonical_bytes(expected)
    contract_sha256 = hashlib.sha256(raw).hexdigest()
    if expected_uid is None:
        expected_uid = os.getuid()
    if expected_gid is None:
        expected_gid = os.getgid()
    from image.atomic.selinux import prebuilt
    with prebuilt.open_bundle(
            output, release_profile="headless",
            selection_lock_sha256=expected["selection_lock_sha256"],
            install_contract_sha256=contract_sha256,
            expected_uid=expected_uid, expected_gid=expected_gid) as bundle:
        _require(bundle.contract == expected,
                 "staged SELinux contract differs from selected lock")
    return lock, contract_sha256


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--root", type=Path, default=ROOT)
    args = parser.parse_args()
    try:
        stage_selected_archive(args.root, args.archive, args.output)
    except (OSError, ValueError) as error:
        parser.exit(1, "Headless SELinux artifact staging refused: "
                    + str(error) + "\n")


if __name__ == "__main__":
    main()
