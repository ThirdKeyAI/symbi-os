#!/usr/bin/env python3
"""Prepare and run the offline hosted Landlock qualification beside Atomic boot."""
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shlex
import shutil
import stat
import subprocess
import tomllib
import uuid

from image.evidence_retention import retain_bounded_path
from image.qualification.hosted_process import TIMEOUT_SECONDS
from image.qualification.boot import (unique_json, validate_guest_report,
                                      validate_qmp_topology_record)
from image.qualification.landlock import (REQUIRED_CASES, validate_deployment,
                                          validate_os_release,
                                          validate_results)
from image.qualification.report_relay import (MAX_ARTIFACT_BYTES,
                                              MAX_REPORT_BYTES)
from image.qualification.vertical_slice import validate_vertical_slice
from image.variants import release_repository, require_variant


SOURCE_DISK_BYTES = 2 * 1024**3
QUALIFICATION_FILES = {
    "boot.py": "image/qualification/boot.py",
    "guest.py": "image/qualification/guest.py",
    "report_relay.py": "image/qualification/report_relay.py",
    "prepare.py": "image/qualification/prepare.py",
    "landlock.py": "image/qualification/landlock.py",
    "vertical_slice.py": "image/qualification/vertical_slice.py",
    "source_mount.py": "image/qualification/source_mount.py",
    "symbi_mountinfo.py": "image/qualification/symbi_mountinfo.py",
    "fstab.extra": "image/qualification/fstab.extra",
    "d.service": "image/qualification/d.service",
    "o.service": "image/qualification/o.service",
    "m.service": "image/qualification/m.service",
    "p.service": "image/qualification/p.service",
    "activate_user.py": "image/qualification/activate_user.py",
    "u.service": "image/qualification/u.service",
    "q.socket": "image/qualification/q.socket",
    "q.service": "image/qualification/q.service",
    "l.service": "image/qualification/l.service",
    "r.service": "image/qualification/r.service",
    "sysusers.conf": "image/qualification/sysusers.conf",
}
MAX_SOURCE_BYTES = 1024**3
MAX_SOURCE_ENTRIES = 200_000
DIRECT_CASES = {
    "onboarding": ("test-landlock-onboarding.py", ()),
    "files": ("test-filesystem-grants.py",
              ("granted", "undeclared", "parser", "oversize", "existing",
               "symlink", "nested", "descendant", "substitution",
               "no_read_root", "no_write_root")),
    "source": ("test-source-broker.py",
               ("read", "list", "grep", "traversal", "symlink", "hardlink",
                "no_ceiling", "denied", "scratch")),
    "git": ("test-git-source.py",
            ("log", "diff", "snapshot", "capacity", "crash")),
    "managed": ("test-landlock-managed.py", ("allowed", "denied")),
    "actions": ("test-intake-actions.py", ()),
}
EVIDENCE_SUITES = {
    "broker": ("test-containment-evidence.py", "verify-containment-evidence.py",
               "test-containment-evidence-integrity.py", 19,
               frozenset({"changed_signature", "forged_receiver_hash", "missing_trial",
                          "false_success", "incomplete_journal"}), False),
    "lifecycle": ("test-containment-lifecycle.py",
                  "verify-containment-lifecycle.py",
                  "test-containment-lifecycle-integrity.py", 11,
                  frozenset({"missing_case", "substituted_effect",
                             "substituted_approval", "incomplete_journal"}), True),
    "external-effects": ("test-external-effect-recovery.py",
                         "verify-external-effect-recovery.py",
                         "test-external-effect-integrity.py", 5,
                         frozenset({"missing_case", "receiver_substitution",
                                    "approval_substitution", "resolution_substitution",
                                    "resolution_signature"}), True),
}
RUNTIME_DRIVER_FILES = frozenset({
    "test-landlock-platform.py", "test-landlock-release.py",
    *(item[0] for item in DIRECT_CASES.values()),
    *(name for suite in EVIDENCE_SUITES.values() for name in suite[:3]),
})
REQUIRED_PUBLIC_REPORTS = frozenset({
    "bootc-before.json", "bootc-after.json", "platform.json", "platform.log",
    "release-driver.log", "release/qualification.json", "vertical-slice.json",
    *(f"release/{name}.{suffix}" for name in DIRECT_CASES
      for suffix in ("json", "log")),
    *(f"release/{name}{suffix}" for name in EVIDENCE_SUITES
      for suffix in (".log", "-verification.json", "-integrity.json")),
})
RETAINED_TOP_FILES = {
    "prepare-overlay.log": 20 * 1024 * 1024,
    "progress.jsonl": 1024 * 1024,
    "qemu.log": 20 * 1024 * 1024,
    "report.json": MAX_REPORT_BYTES,
    "result.json": 1024 * 1024,
    "serial.log": 20 * 1024 * 1024,
}
PRIVATE_OUTPUT_NAMES = frozenset({"guest.qcow2", "qmp.sock", "report.raw"})
MAX_RETAINED_BYTES = 40 * 1024 * 1024
SUCCESS_RETAINED_PATHS = frozenset({
    *RETAINED_TOP_FILES,
    "evidence/summary.json",
    *("evidence/" + name for name in REQUIRED_PUBLIC_REPORTS),
})


def sha256(path):
    with Path(path).open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def _git(source, *arguments):
    return subprocess.check_output(["git", *arguments], cwd=source, text=True,
                                   timeout=120).strip()


def _safe_link(path, root):
    target = os.readlink(path)
    value = PurePosixPath(target)
    if value.is_absolute():
        raise ValueError("source checkout contains an absolute symbolic link")
    depth = len(path.relative_to(root).parent.parts)
    for part in value.parts:
        if part == "..":
            depth -= 1
        elif part not in ("", "."):
            depth += 1
        if depth < 0:
            raise ValueError("source checkout symbolic link escapes its root")


def _source_inventory(source):
    entries = 0
    total = 0
    for path in source.rglob("*"):
        info = path.lstat()
        entries += 1
        if entries > MAX_SOURCE_ENTRIES:
            raise ValueError("source checkout has too many entries")
        if stat.S_ISREG(info.st_mode):
            total += info.st_size
        elif stat.S_ISLNK(info.st_mode):
            _safe_link(path, source)
            total += len(os.readlink(path).encode())
        elif not stat.S_ISDIR(info.st_mode):
            raise ValueError("source checkout contains a special file")
        if total > MAX_SOURCE_BYTES:
            raise ValueError("source checkout exceeds its byte bound")
    return {"entries": entries, "bytes": total}


def _reject_repository_credentials(source):
    metadata = source / ".git"
    configs = list(metadata.rglob("config*"))
    if not configs or len(configs) > 256:
        raise ValueError("unexpected Git configuration inventory")
    forbidden = ("extraheader", "credential", "authorization", "password", "token",
                 "proxy", "insteadof", "sshcommand", "askpass", "cookiefile", "include.path")
    for path in configs:
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > 1024 * 1024:
            raise ValueError("unsafe Git configuration file")
        text = path.read_text(errors="strict").lower()
        if any(word in text for word in forbidden) or re.search(r"https?://[^/\s@]+@", text):
            raise ValueError("Git checkout configuration contains credentials or routing overrides")
    sensitive_names = {"credentials", ".git-credentials", ".netrc", "cookies", "alternates"}
    for path in metadata.rglob("*"):
        if path.name.lower() in sensitive_names:
            raise ValueError("Git checkout contains external credential or object routing state")


def validate_source_checkout(source, expected_revision):
    source = Path(source).resolve(strict=True)
    if (not re.fullmatch(r"[a-f0-9]{40}", expected_revision) or source.is_symlink()
            or not (source / ".git").is_dir() or not (source / "Cargo.lock").is_file()):
        raise ValueError("invalid pinned source checkout")
    if _git(source, "rev-parse", "HEAD") != expected_revision:
        raise ValueError("runtime source revision changed")
    if _git(source, "status", "--porcelain", "--untracked-files=all"):
        raise ValueError("runtime source checkout is not clean")
    tree = _git(source, "rev-parse", "HEAD^{tree}")
    if not re.fullmatch(r"[a-f0-9]{40}", tree):
        raise ValueError("invalid source tree identity")
    submodules = []
    status = _git(source, "submodule", "status", "--recursive")
    for line in status.splitlines() if status else []:
        if not line.startswith(" "):
            raise ValueError("source submodule is missing, changed or uninitialized")
        fields = line[1:].split()
        if len(fields) < 2 or not re.fullmatch(r"[a-f0-9]{40}", fields[0]):
            raise ValueError("invalid source submodule identity")
        submodules.append({"revision": fields[0], "path": fields[1]})
    _reject_repository_credentials(source)
    inventory = _source_inventory(source)
    return {"schema": 1, "source_revision": expected_revision, "source_tree": tree,
            "cargo_lock_sha256": sha256(source / "Cargo.lock"),
            "submodules": submodules, "inventory": inventory,
            "scope": "Exact clean runtime source staged read-only for offline qualification"}


def _chown_tree(root, uid, gid):
    os.chown(root, uid, gid)
    for path in root.rglob("*"):
        os.chown(path, uid, gid, follow_symlinks=False)


def prepare_source_disk(source, expected_revision, storage, run):
    source = Path(source).resolve(strict=True)
    storage = Path(storage)
    manifest = validate_source_checkout(source, expected_revision)
    staging = storage / "landlock-source-tree"
    disk = storage / "landlock-source.raw"
    if staging.exists() or disk.exists():
        raise ValueError("qualification source staging must be new")
    staging.mkdir(mode=0o700)
    shutil.copytree(source, staging / "source", symlinks=True)
    raw = (json.dumps(manifest, sort_keys=True) + "\n").encode()
    (staging / "manifest.json").write_bytes(raw)
    _chown_tree(staging / "source", 10001, 10001)
    os.chown(staging / "manifest.json", 10001, 10001)
    descriptor = os.open(disk, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, 0o600)
    try:
        os.ftruncate(descriptor, SOURCE_DISK_BYTES)
    finally:
        os.close(descriptor)
    filesystem_uuid = str(uuid.uuid4())
    try:
        run("landlock-source-filesystem",
            ["/usr/sbin/mkfs.ext4", "-q", "-F", "-m", "0", "-L", "SYMBIQUAL",
             "-U", filesystem_uuid, "-E", "lazy_itable_init=0,lazy_journal_init=0",
             "-d", str(staging), str(disk)], 600)
        probe = run("landlock-source-filesystem-identity",
                    ["/usr/sbin/blkid", "-p", "-o", "export", str(disk)], 30)
        fields = {}
        for line in probe.stdout.splitlines():
            key, value = line.split("=", 1)
            if key in fields:
                raise ValueError("duplicate source filesystem identity")
            fields[key] = value
        if (fields.get("TYPE") != "ext4" or fields.get("LABEL") != "SYMBIQUAL"
                or fields.get("UUID") != filesystem_uuid):
            raise ValueError("source filesystem identity differs from the fixed input")
        os.chmod(disk, 0o444)
        result = {"bytes": disk.stat().st_size, "sha256": sha256(disk),
                  "filesystem": "ext4", "label": "SYMBIQUAL", "uuid": filesystem_uuid,
                  "source_manifest": manifest,
                  "source_manifest_sha256": hashlib.sha256(raw).hexdigest()}
    finally:
        shutil.rmtree(staging)
    return disk, result


def _retained_maximum(relative):
    if relative in RETAINED_TOP_FILES:
        return RETAINED_TOP_FILES[relative]
    if relative.startswith("evidence/"):
        return MAX_ARTIFACT_BYTES
    raise ValueError("unexpected retained Landlock evidence path")


def _binding(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def _validate_retention_bindings(bindings, *, exact=None):
    if (not isinstance(bindings, dict)
            or exact is not None and set(bindings) != set(exact)):
        raise ValueError("Landlock retained-byte binding inventory differs")
    total = 0
    for relative, binding in bindings.items():
        path = PurePosixPath(relative)
        maximum = _retained_maximum(relative)
        if (path.is_absolute() or not path.parts
                or any(part in ("", ".", "..") for part in path.parts)
                or not isinstance(binding, dict)
                or set(binding) != {"bytes", "sha256"}
                or type(binding["bytes"]) is not int
                or not 0 <= binding["bytes"] <= maximum
                or not _digest_value(binding["sha256"])):
            raise ValueError("Landlock retained-byte binding differs")
        total += binding["bytes"]
    if total > MAX_RETAINED_BYTES:
        raise ValueError("Landlock retained-byte bindings exceed their bound")
    return total


def _retain_bounded_output(source, destination, expected_bindings=None):
    """Retain fixed public paths through descriptors after outer absence."""
    source, destination = Path(source), Path(destination)
    expected = None
    if expected_bindings is not None:
        expected = dict(expected_bindings)
        _validate_retention_bindings(expected)
    retained = retain_bounded_path(
        source, destination,
        max_files=128, max_directories=16, max_depth=4,
        max_file_bytes=20 * 1024 * 1024,
        max_total_bytes=MAX_RETAINED_BYTES,
        file_mode=0o600, directory_mode=0o700,
        exclude_top_level=PRIVATE_OUTPUT_NAMES,
        allowed_files=SUCCESS_RETAINED_PATHS,
        expected_files=expected)
    return {"bytes": retained["bytes"],
            "cleanup_residue": retained["excluded"],
            "public_files": retained["retained_files"]}


def _digest_value(value, length=64):
    return (isinstance(value, str)
            and re.fullmatch(rf"[a-f0-9]{{{length}}}", value) is not None)


def _read_output_file(root, relative, maximum, *, allow_empty=False):
    """Read one stable regular output without following an untrusted link."""
    root = Path(root)
    relative = PurePosixPath(relative)
    if (relative.is_absolute() or not relative.parts
            or any(part in ("", ".", "..") for part in relative.parts)):
        raise ValueError("unsafe hosted qualification output path")
    info = root.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_mode & 0o022:
        raise ValueError("unsafe hosted qualification output root")
    descriptor = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
                         | os.O_CLOEXEC)
    try:
        for index, part in enumerate(relative.parts):
            flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC
            if index < len(relative.parts) - 1:
                flags |= os.O_DIRECTORY
            try:
                child = os.open(part, flags, dir_fd=descriptor)
            except OSError as error:
                raise ValueError("missing or unsafe hosted qualification output") from error
            os.close(descriptor)
            descriptor = child
            if index < len(relative.parts) - 1:
                directory = os.fstat(descriptor)
                if (not stat.S_ISDIR(directory.st_mode)
                        or directory.st_mode & 0o022):
                    raise ValueError("unsafe hosted qualification output directory")
        before = os.fstat(descriptor)
        if (not stat.S_ISREG(before.st_mode) or before.st_nlink != 1
                or before.st_mode & 0o022 or before.st_size > maximum
                or before.st_size == 0 and not allow_empty):
            raise ValueError("unsafe hosted qualification output file")
        chunks = []
        total = 0
        while chunk := os.read(descriptor, min(64 * 1024, maximum + 1 - total)):
            chunks.append(chunk)
            total += len(chunk)
            if total > maximum:
                raise ValueError("hosted qualification output exceeded its bound")
        after = os.fstat(descriptor)
        identity = lambda value: (value.st_dev, value.st_ino, value.st_size,
                                  value.st_mtime_ns, value.st_ctime_ns)
        if total != before.st_size or identity(before) != identity(after):
            raise ValueError("hosted qualification output changed while reading")
        return b"".join(chunks)
    finally:
        os.close(descriptor)


def _read_output_json(root, relative, maximum=MAX_ARTIFACT_BYTES):
    return unique_json(_read_output_file(root, relative, maximum))


def _runtime_driver_hashes(source):
    scripts = Path(source) / "scripts"
    return {name: sha256(scripts / name) for name in sorted(RUNTIME_DRIVER_FILES)}


def _parse_os_release(raw, variant):
    if not isinstance(raw, str) or not 0 < len(raw.encode()) <= 128 * 1024:
        raise ValueError("platform OS release evidence differs")
    release = {}
    for line in raw.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if "=" not in line:
            raise ValueError("platform OS release evidence differs")
        name, value = line.split("=", 1)
        if (not re.fullmatch(r"[A-Z][A-Z0-9_]*", name)
                or name in release):
            raise ValueError("platform OS release evidence differs")
        try:
            values = shlex.split(value, comments=True, posix=True)
        except ValueError as error:
            raise ValueError("platform OS release evidence differs") from error
        if len(values) != 1:
            raise ValueError("platform OS release evidence differs")
        release[name] = values[0]
    validate_os_release(release, variant)
    return release


def _required_evidence_inventory(output, expanded):
    evidence = Path(output) / "evidence"
    root = evidence.lstat()
    if not stat.S_ISDIR(root.st_mode) or root.st_mode & 0o022:
        raise ValueError("unsafe hosted qualification evidence root")
    files = set()
    directories = set()
    for path in evidence.rglob("*"):
        relative = path.relative_to(evidence).as_posix()
        info = path.lstat()
        if stat.S_ISDIR(info.st_mode):
            if info.st_mode & 0o022:
                raise ValueError("unsafe hosted qualification evidence directory")
            directories.add(relative)
        elif stat.S_ISREG(info.st_mode) and info.st_nlink == 1:
            files.add(relative)
        else:
            raise ValueError("unsafe hosted qualification evidence entry")
    expected_files = set(expanded) | {"summary.json"}
    expected_directories = {str(PurePosixPath(name).parent)
                            for name in expected_files
                            if PurePosixPath(name).parent != PurePosixPath(".")}
    if files != expected_files or directories != expected_directories:
        raise ValueError("hosted qualification evidence inventory differs")
    retained = {}
    for name, raw in expanded.items():
        observed = _read_output_file(
            output, "evidence/" + name, MAX_ARTIFACT_BYTES)
        if observed != raw:
            raise ValueError("expanded hosted qualification report differs")
        retained["evidence/" + name] = observed
    return retained


def _case_rows(report, expected_names, label):
    rows = report.get("cases") if isinstance(report, dict) else None
    if (not isinstance(rows, list) or len(rows) != len(expected_names)
            or [row.get("name") if isinstance(row, dict) else None for row in rows]
            != list(expected_names)
            or any(row.get("passed") is not True for row in rows)):
        raise ValueError(label + " detailed case outcomes differ")
    return rows


def _validate_direct_report(name, report, binary_sha256, driver_sha256):
    if not isinstance(report, dict):
        raise ValueError(name + " public report is not an object")
    if name == "onboarding":
        checks = report.get("checks")
        if (report.get("success") is not True or report.get("sha256") != binary_sha256
                or not isinstance(checks, list) or len(checks) != 13
                or not all(isinstance(item, str) and item for item in checks)
                or len(set(checks)) != len(checks)
                or "error" in report or "cleanup_error" in report):
            raise ValueError("onboarding detailed outcomes differ")
        return
    if name == "actions":
        checks, runs = report.get("checks"), report.get("runs")
        expected_runs = ("acceptance", "approved", "denied", "unattended",
                         "pending", "crashed", "recovered")
        if (report.get("status") != "completed"
                or report.get("binary_sha256") != binary_sha256
                or report.get("driver_sha256") != driver_sha256
                or report.get("synthetic_provider") is not True
                or not isinstance(checks, list) or len(checks) != 8
                or not all(isinstance(item, str) and item for item in checks)
                or len(set(checks)) != len(checks)
                or [row.get("name") if isinstance(row, dict) else None for row in
                    (runs if isinstance(runs, list) else [])] != list(expected_runs)
                or report.get("proxy_errors") != []
                or "cleanup_error" in report or "retained_pool" in report):
            raise ValueError("actions detailed outcomes differ")
        return
    if (report.get("passed") is not True
            or report.get("binary_sha256") != binary_sha256
            or report.get("driver_sha256") != driver_sha256
            or "error" in report or "cleanup_error" in report):
        raise ValueError(name + " detailed binding differs")
    _case_rows(report, DIRECT_CASES[name][1], name)
    if name in ("source", "git") and (report.get("remaining_workers") != []
                                       or report.get("remaining_leases") != []):
        raise ValueError(name + " detailed cleanup differs")


def _validate_evidence_suite(name, verification, integrity, row,
                             source_revision, binary_sha256):
    driver, verifier, checker, count, rejected, optimization = EVIDENCE_SUITES[name]
    if (not isinstance(verification, dict)
            or verification.get("passed") is not True
            or verification.get("complete_suite") is not True
            or verification.get("cases") != count
            or verification.get("binary_sha256") != binary_sha256
            or verification.get("manifest_sha256") != row.get("manifest_sha256")):
        raise ValueError(name + " independently verified outcomes differ")
    if name == "broker" and verification.get("runtime_source") != source_revision:
        raise ValueError("broker verification source revision differs")
    if name == "external-effects" and verification.get("receiver_effects") != count:
        raise ValueError("external-effects receiver count differs")
    if name == "lifecycle" and (type(verification.get("runs")) is not int
                                or verification["runs"] < count
                                or type(verification.get("provider_requests")) is not int
                                or verification["provider_requests"] <= 0):
        raise ValueError("lifecycle verification counts differ")
    rejected_outcomes = integrity.get("rejected") if isinstance(integrity, dict) else None
    if (not isinstance(integrity, dict) or integrity.get("passed") is not True
            or integrity.get("original_cases") != count
            or not isinstance(rejected_outcomes, list)
            or not all(isinstance(item, str) for item in rejected_outcomes)
            or len(rejected_outcomes) != len(rejected)
            or set(rejected_outcomes) != rejected
            or (optimization and integrity.get("optimization_refused") is not True)):
        raise ValueError(name + " integrity outcomes differ")


def _validate_public_landlock_reports(expanded, expected, runtime_hashes, abi):
    if set(expanded) != REQUIRED_PUBLIC_REPORTS:
        raise ValueError("required hosted Landlock public report inventory differs")
    reports = {name: unique_json(raw) for name, raw in expanded.items()
               if name.endswith(".json")}
    image_ref = expected["image_ref"]
    validate_deployment(reports["bootc-before.json"], image_ref)
    validate_deployment(reports["bootc-after.json"], image_ref)
    platform = reports["platform.json"]
    release = reports["release/qualification.json"]
    if (platform.get("driver_sha256") != runtime_hashes["test-landlock-platform.py"]
            or platform.get("machine") != "x86_64"):
        raise ValueError("platform driver or architecture differs")
    _parse_os_release(platform.get("distribution"), expected["variant"])
    if release.get("driver_sha256") != runtime_hashes["test-landlock-release.py"]:
        raise ValueError("release driver differs from pinned source")
    rows = release.get("cases")
    if not isinstance(rows, list) or len(rows) != len(REQUIRED_CASES):
        raise ValueError("release case inventory differs")
    indexed = {}
    for row in rows:
        name = row.get("name") if isinstance(row, dict) else None
        if not isinstance(name, str) or name in indexed:
            raise ValueError("release case inventory differs")
        indexed[name] = row
    if set(indexed) != set(REQUIRED_CASES):
        raise ValueError("release case inventory differs")
    validate_results(platform, release, expected["binary_sha256"],
                     expected["source_revision"], abi)
    for name, (driver, _) in DIRECT_CASES.items():
        row = indexed[name]
        raw = expanded[f"release/{name}.json"]
        if (row.get("driver") != driver
                or row.get("driver_sha256") != runtime_hashes[driver]
                or row.get("report_sha256") != hashlib.sha256(raw).hexdigest()):
            raise ValueError(name + " release driver or report binding differs")
        _validate_direct_report(name, reports[f"release/{name}.json"],
                                expected["binary_sha256"], runtime_hashes[driver])
    for name, suite in EVIDENCE_SUITES.items():
        driver, verifier, checker = suite[:3]
        row = indexed[name]
        if (row.get("driver") != driver
                or row.get("driver_sha256") != runtime_hashes[driver]
                or row.get("verifier_sha256") != runtime_hashes[verifier]
                or row.get("integrity_sha256") != runtime_hashes[checker]):
            raise ValueError(name + " evidence driver bindings differ")
        _validate_evidence_suite(
            name, reports[f"release/{name}-verification.json"],
            reports[f"release/{name}-integrity.json"], row,
            expected["source_revision"], expected["binary_sha256"])
    drivers = {
        "managed": runtime_hashes["test-landlock-managed.py"],
        "external_effects": runtime_hashes["test-external-effect-recovery.py"],
        "external_effects_verifier": runtime_hashes["verify-external-effect-recovery.py"],
        "external_effects_integrity": runtime_hashes["test-external-effect-integrity.py"],
    }
    vertical = validate_vertical_slice(
        release, reports["release/managed.json"],
        reports["release/external-effects-verification.json"],
        reports["release/external-effects-integrity.json"],
        expected["binary_sha256"], drivers)
    if reports["vertical-slice.json"] != vertical:
        raise ValueError("vertical-slice claim differs from detailed reports")


def validate_landlock_controller_result(exit_code, output, expected,
                                        input_hashes, runtime_hashes):
    """Independently derive qualification from the bound controller evidence."""
    if type(exit_code) is not int or exit_code != 0:
        raise ValueError("hosted Landlock controller did not exit successfully")
    expected_keys = {"schema", "variant", "nonce", "source_revision", "source_manifest_sha256",
                     "binary_sha256", "image_ref", "minimum_landlock_abi", "source_disk"}
    if not isinstance(expected, dict) or set(expected) != expected_keys:
        raise ValueError("hosted Landlock expectation schema differs")
    required_inputs = set(QUALIFICATION_FILES) | {"expected.json"}
    if (not isinstance(input_hashes, dict) or set(input_hashes) != required_inputs
            or not all(_digest_value(value) for value in input_hashes.values())):
        raise ValueError("hosted Landlock input hash inventory differs")
    expected_raw = (json.dumps(expected, sort_keys=True) + "\n").encode()
    if hashlib.sha256(expected_raw).hexdigest() != input_hashes["expected.json"]:
        raise ValueError("hosted Landlock expectation hash differs")
    if (not isinstance(runtime_hashes, dict)
            or set(runtime_hashes) != RUNTIME_DRIVER_FILES
            or not all(_digest_value(value) for value in runtime_hashes.values())):
        raise ValueError("pinned runtime driver hash inventory differs")
    output = Path(output)
    controller_raw = _read_output_file(output, "result.json", 1024 * 1024)
    controller = unique_json(controller_raw)
    controller_inputs = {name: input_hashes[name] for name in
                         ("guest.py", "landlock.py", "vertical_slice.py",
                          "expected.json")}
    cleanup = (controller.get("child_cleanup"), controller.get("qmp_cleanup"),
               controller.get("overlay_cleanup"))
    if (controller.get("schema") != 1 or controller.get("passed") is not True
            or controller.get("guest_booted") is not True
            or controller.get("qualification_qualified") is not True
            or controller.get("os_qualified") is not False
            or controller.get("release_qualified") is not False
            or controller.get("source_revision") != expected["source_revision"]
            or controller.get("binary_sha256") != expected["binary_sha256"]
            or controller.get("inputs") != controller_inputs
            or controller.get("source_disk") != expected["source_disk"]
            or controller.get("exit_code") != 0
            or not isinstance(cleanup[0], dict)
            or cleanup[0].get("exit_proven") is not True
            or cleanup[0].get("errors") != []
            or any(not isinstance(item, dict) or item.get("removed") is not True
                   or item.get("errors") != [] for item in cleanup[1:])):
        raise ValueError("hosted Landlock controller result differs")
    validate_qmp_topology_record(controller.get("block_topology"))
    report_raw = _read_output_file(output, "report.json", MAX_REPORT_BYTES)
    report = unique_json(report_raw)
    if report_raw != (json.dumps(report, sort_keys=True) + "\n").encode():
        raise ValueError("hosted Landlock relay report is not canonical")
    expanded = validate_guest_report(
        report, expected, input_hashes["expected.json"], input_hashes["guest.py"],
        input_hashes["landlock.py"], input_hashes["vertical_slice.py"])
    if set(expanded) != REQUIRED_PUBLIC_REPORTS:
        raise ValueError("required hosted Landlock public report inventory differs")
    public_reports = {name: hashlib.sha256(raw).hexdigest()
                      for name, raw in expanded.items()}
    if (controller.get("landlock_abi") != report.get("landlock_abi")
            or controller.get("public_reports") != public_reports):
        raise ValueError("hosted Landlock controller claims differ from relay evidence")
    summary_raw = _read_output_file(
        output, "evidence/summary.json", MAX_ARTIFACT_BYTES)
    summary = unique_json(summary_raw)
    if summary != report["summary"] or summary.get("public_reports") != public_reports:
        raise ValueError("hosted Landlock retained summary differs")
    retained = _required_evidence_inventory(output, expanded)
    _validate_public_landlock_reports(
        expanded, expected, runtime_hashes, report["landlock_abi"])
    retained.update({
        "result.json": controller_raw,
        "report.json": report_raw,
        "evidence/summary.json": summary_raw,
    })
    for name in set(RETAINED_TOP_FILES) - {"result.json", "report.json"}:
        retained[name] = _read_output_file(
            output, name, RETAINED_TOP_FILES[name], allow_empty=True)
    if set(retained) != SUCCESS_RETAINED_PATHS:
        raise ValueError("validated Landlock retained-byte inventory differs")
    retention_bindings = {name: _binding(raw)
                          for name, raw in retained.items()}
    _validate_retention_bindings(
        retention_bindings, exact=SUCCESS_RETAINED_PATHS)
    return {"landlock_abi": report["landlock_abi"],
            "public_reports": public_reports,
            "retention_bindings": retention_bindings}


def _write_landlock_result(path, result):
    path = Path(path)
    raw = (json.dumps(result, indent=2) + "\n").encode()
    if len(raw) > 1024 * 1024:
        raise ValueError("Landlock parent result exceeded its bound")
    parent = os.open(
        path.parent,
        os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    temporary = "." + path.name + "." + uuid.uuid4().hex + ".tmp"
    descriptor = None
    try:
        parent_info = os.fstat(parent)
        if (not stat.S_ISDIR(parent_info.st_mode)
                or parent_info.st_uid != os.geteuid()
                or parent_info.st_mode & 0o022):
            raise ValueError("unsafe Landlock parent result directory")
        existing = os.stat(path.name, dir_fd=parent, follow_symlinks=False)
        if (not stat.S_ISREG(existing.st_mode) or existing.st_nlink != 1
                or existing.st_uid != os.geteuid()):
            raise ValueError("unsafe Landlock parent result path")
        descriptor = os.open(
            temporary,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
            | os.O_CLOEXEC,
            0o600, dir_fd=parent)
        view = memoryview(raw)
        while view:
            written = os.write(descriptor, view)
            if written <= 0:
                raise OSError("Landlock result write made no progress")
            view = view[written:]
        os.fsync(descriptor)
        os.close(descriptor)
        descriptor = None
        os.replace(temporary, path.name, src_dir_fd=parent, dst_dir_fd=parent)
        os.fsync(parent)
    except BaseException:
        if descriptor is not None:
            os.close(descriptor)
        try:
            os.unlink(temporary, dir_fd=parent)
        except FileNotFoundError:
            pass
        raise
    finally:
        os.close(parent)


def retain_deferred_landlock_output(output, evidence, outer_cleanup):
    """Finalize a candidate only after absence and exact-byte retention."""
    output, evidence = Path(output), Path(evidence)
    result_path = evidence / "result.json"
    result = unique_json(result_path.read_bytes())
    if result.get("retention_deferred_until_outer_container_absence") is not True:
        if (result.get("passed") is not False
                or result.get("qualified") is not False):
            result["passed"] = False
            result["qualified"] = False
            _write_landlock_result(result_path, result)
            raise ValueError(
                "Landlock qualification lacks a pending retention gate")
        return {"attempted": False}
    premature_claim = (result.get("passed") is not False
                       or result.get("qualified") is not False)
    result["passed"] = False
    result["qualified"] = False
    _write_landlock_result(result_path, result)
    try:
        cleanup = (outer_cleanup.get("symbi-landlock-qemu")
                   if isinstance(outer_cleanup, dict) else None)
        if cleanup != {"removed": True, "absent": True}:
            raise ValueError("outer Landlock container absence is not proven")
        if premature_claim:
            raise ValueError("Landlock qualification was claimed before retention")
        if not output.is_dir() or (evidence / "guest").exists():
            raise ValueError("deferred Landlock evidence boundary changed")
        candidate = result.get("candidate_validated") is True
        expected = result.get("retention_bindings") if candidate else None
        if candidate:
            _validate_retention_bindings(
                expected, exact=SUCCESS_RETAINED_PATHS)
        elif "retention_bindings" in result:
            raise ValueError("unvalidated Landlock result has retained-byte claims")
        retained = _retain_bounded_output(
            output, evidence / "guest", expected)
        result.update(
            retained_bytes=retained["bytes"],
            retained_public_files=retained["public_files"],
            outer_cleanup_residue=retained["cleanup_residue"],
            outer_container_absence_proven=True,
            retention_deferred_until_outer_container_absence=False,
        )
        if candidate:
            if retained["public_files"] != expected:
                raise ValueError(
                    "retained Landlock bytes differ from validated bytes")
            if retained["cleanup_residue"]:
                raise ValueError(
                    "qualified controller left private cleanup residue")
            result["passed"] = True
            result["qualified"] = True
        result.pop("retention_failure", None)
        _write_landlock_result(result_path, result)
        return {"attempted": True, "candidate_validated": candidate,
                "passed": result["passed"], "qualified": result["qualified"],
                **retained}
    except Exception as error:
        result["passed"] = False
        result["qualified"] = False
        result["retention_failure"] = type(error).__name__ + ": " + str(error)
        _write_landlock_result(result_path, result)
        raise


def run_landlock(root, group, podman, image_id, atomic_disk, storage, containers,
                 run, atomic_expected, atomic_record):
    root = Path(root)
    evidence = root / ".cache/landlock-qualification-evidence"
    evidence.mkdir(mode=0o700, parents=True, exist_ok=False)
    variant = require_variant(atomic_record.get("variant"))
    result = {"schema": 1, "card": "P0-04", "passed": False,
              "qualified": False, "variant": variant,
              "source_commit": os.environ["GITHUB_SHA"],
              "image_source_commit": atomic_record["image_source_commit"],
              "scope": "Offline Landlock qualification on the exact installed development image"}
    (evidence / "result.json").write_text(json.dumps(result, indent=2) + "\n")
    output = None
    try:
        pin = tomllib.loads((root / "upstream/symbiont.toml").read_text())["revision"]
        source = root / ".cache/runtime-source"
        disk, source_disk = prepare_source_disk(source, pin, storage, run)
        runtime = json.loads((root / "image/assembly/runtime-development.lock.json").read_text())
        binary_hash = runtime["binaries"]["symbi"]["sha256"]
        payload = atomic_expected.get("payload", {}).get("usr/bin/symbi", {})
        if (runtime.get("source_revision") != pin or runtime.get("qualified") is not False
                or payload.get("sha256") != binary_hash):
            raise ValueError("installed runtime and hosted source bindings differ")
        release_trust = unique_json(
            (root / "image/release-trust.json").read_bytes())
        image_ref = (release_repository(release_trust, variant) + "@"
                     + atomic_expected["manifest_digest"])
        inputs = storage / "landlock-input"
        inputs.mkdir(mode=0o755)
        files = QUALIFICATION_FILES
        for name, relative in files.items():
            shutil.copyfile(root / relative, inputs / name)
            (inputs / name).chmod(0o644)
        expected = {"schema": 1, "variant": variant,
                    "nonce": uuid.uuid4().hex, "source_revision": pin,
                    "source_manifest_sha256": source_disk["source_manifest_sha256"],
                    "binary_sha256": binary_hash, "image_ref": image_ref,
                    "minimum_landlock_abi": 6, "source_disk": {key: source_disk[key]
                    for key in ("bytes", "sha256", "filesystem", "label", "uuid")}}
        raw = (json.dumps(expected, sort_keys=True) + "\n").encode()
        if len(raw) > 128 * 1024:
            raise ValueError("qualification expectation exceeded its bound")
        (inputs / "expected.json").write_bytes(raw)
        (inputs / "expected.json").chmod(0o644)
        input_hashes = {name: sha256(inputs / name)
                        for name in (*files, "expected.json")}
        runtime_hashes = _runtime_driver_hashes(source)
        output = storage / "landlock-output"
        output.mkdir(mode=0o700)
        os.chown(output, 10001, 10001)
        name = "symbi-landlock-qemu"
        containers.append(name)
        common = ["--pull=never", "--network=none", "--pid=private",
                  "--cgroup-parent=/" + str(group.relative_to("/sys/fs/cgroup")),
                  "--env=LANG=C.UTF-8", "--env=PYTHONDONTWRITEBYTECODE=1"]
        command = podman + ["run", "--rm", "--name=" + name, *common, "--read-only",
                            "--user=10001:10001", "--cap-drop=ALL", "--security-opt=no-new-privileges",
                            "--memory=3g", "--memory-swap=3g", "--cpus=2", "--pids-limit=64",
                            "--mount", f"type=bind,src={inputs},dst=/inputs,ro",
                            "--mount", f"type=bind,src={atomic_disk},dst=/inputs/atomic.raw,ro",
                            "--mount", f"type=bind,src={disk},dst=/inputs/source.raw,ro",
                            "--mount", f"type=bind,src={output},dst=/output",
                            "--entrypoint=/usr/bin/python3", image_id, "/inputs/boot.py"]
        result.update(source_revision=pin, source_disk=source_disk,
                      binary_sha256=binary_hash, image_ref=image_ref,
                      inputs=input_hashes, runtime_driver_hashes=runtime_hashes)
        shutil.copyfile(inputs / "expected.json", evidence / "expected.json")
        (evidence / "source-manifest.json").write_text(
            json.dumps(source_disk["source_manifest"], indent=2) + "\n")
        (evidence / "result.json").write_text(json.dumps(result, indent=2) + "\n")
        status = run("landlock-qualification", command, TIMEOUT_SECONDS, check=False)
        result["container_exit_code"] = status.returncode
        proof = validate_landlock_controller_result(
            status.returncode, output, expected, input_hashes, runtime_hashes)
        if sha256(disk) != source_disk["sha256"]:
            raise ValueError("read-only qualification source disk changed")
        if sha256(atomic_disk) != atomic_record["disk_sha256"]:
            raise ValueError("read-only installed Atomic disk changed during qualification")
        if _runtime_driver_hashes(source) != runtime_hashes:
            raise ValueError("runtime qualification drivers changed during qualification")
        result.update(candidate_validated=True,
                      landlock_abi=proof["landlock_abi"],
                      public_reports=proof["public_reports"],
                      retention_bindings=proof["retention_bindings"],
                      retention_deferred_until_outer_container_absence=True)
        return result
    except Exception as error:
        result["failure"] = type(error).__name__ + ": " + str(error)
        raise
    finally:
        if output is not None and output.is_dir():
            result["retention_deferred_until_outer_container_absence"] = True
        result["passed"] = False
        result["qualified"] = False
        _write_landlock_result(evidence / "result.json", result)
