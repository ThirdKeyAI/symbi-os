#!/usr/bin/env python3
"""Relay one strictly bound qualification result to the host channel."""
import base64
import errno
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import select
import stat
import sys
import time

UID = 10001
RUNTIME = Path("/run/symbi-qualification")
REPORT_NAME = "report.json"
CHANNEL_DIRECTORY = Path("/dev/virtio-ports")
CHANNEL = CHANNEL_DIRECTORY / "org.symbi.qualification"
PRODUCT = "Symbi-Hosted-Landlock-Probe"
MAX_REPORT_BYTES = 20 * 1024 * 1024
MAX_ARTIFACT_BYTES = 2 * 1024 * 1024
MAX_TOTAL_ARTIFACT_BYTES = 12 * 1024 * 1024
MAX_EXPECTED_BYTES = 128 * 1024
MAX_MOUNTINFO_LINES = 4096
FAILURE_MISSING_REPORT = "qualification-runner-report-missing"
FAILURE_INVALID_REPORT = "qualification-runner-report-invalid"
FAILURE_RUNNER = "qualification-runner-failed"
FAILURES = frozenset({FAILURE_MISSING_REPORT, FAILURE_INVALID_REPORT, FAILURE_RUNNER})
FAILURE_DIAGNOSTIC_PAIRS = frozenset({
    ("spool", "runtime-open"),
    ("spool", "runtime-metadata"),
    ("spool", "directory-open"),
    ("spool", "directory-metadata"),
    ("spool", "report-missing"),
    ("spool", "file-metadata"),
    ("spool", "file-changed"),
    ("spool", "read-io"),
    ("syntax", "size"),
    ("syntax", "json"),
    ("syntax", "duplicate-key"),
    ("syntax", "noncanonical"),
    ("binding", "base"),
    ("success", "schema"),
    ("success", "result"),
    ("success", "abi"),
    ("success", "source-device"),
    ("success", "source-mount"),
    ("success", "public-schema"),
    ("success", "artifact-path"),
    ("success", "artifact-schema"),
    ("success", "artifact-encoding"),
    ("success", "artifact-size"),
    ("success", "driver-metadata"),
    ("success", "driver-result"),
    ("failure", "schema"),
    ("relay", "internal"),
})
MISSING_REPORT_DIAGNOSTIC = ("spool", "report-missing")
INVALID_REPORT_DIAGNOSTICS = FAILURE_DIAGNOSTIC_PAIRS - {MISSING_REPORT_DIAGNOSTIC}
EXPECTED_KEYS = {"schema", "variant", "nonce", "source_revision",
                 "source_manifest_sha256", "binary_sha256", "image_ref",
                 "minimum_landlock_abi", "source_disk"}
SOURCE_DISK_KEYS = {"bytes", "sha256", "filesystem", "label", "uuid"}
SUCCESS_KEYS = {"landlock_abi", "source_device", "source_mount_observation", "summary",
                "artifacts", "driver_exit_code", "driver_stdout_bytes",
                "driver_stdout_sha256", "driver_stderr_bytes", "driver_stderr_sha256"}
SOURCE_DEVICE_KEYS = {"link", "link_target", "path", "sysfs_name", "serial",
                      "major_minor", "read_only", "transport_subsystem",
                      "transport_driver", "root_path", "root_sysfs_name", "root_serial",
                      "root_major_minor", "root_read_only", "root_transport_subsystem",
                      "root_transport_driver", "TYPE", "LABEL", "UUID"}
MOUNT_KEYS = {"path_match_count", "selected_match_count", "visible_mount_id",
              "selected_mount_id", "mountpoint", "root", "fstype", "source",
              "major_minor", "options", "super_options", "mountinfo_sha256"}
SUMMARY_KEYS = {"passed", "qualified", "public_reports"}
ARTIFACT_KEYS = {"bytes", "sha256", "zlib_bytes", "zlib_base64"}


def require(condition, message):
    if not condition:
        raise ValueError(message)


class RelayDiagnosticError(ValueError):
    """Carry one closed relay predicate without retaining untrusted detail."""

    def __init__(self, stage, code, message):
        if (stage, code) not in FAILURE_DIAGNOSTIC_PAIRS:
            raise ValueError("unknown qualification relay diagnostic")
        super().__init__(message)
        self.failure_stage = stage
        self.failure_code = code


def _relay_require(condition, stage, code, message):
    if not condition:
        raise RelayDiagnosticError(stage, code, message)


def _relay_error(stage, code, message, error):
    raise RelayDiagnosticError(stage, code, message) from error


def identity(info):
    return (info.st_dev, info.st_ino, stat.S_IFMT(info.st_mode), stat.S_IMODE(info.st_mode),
            info.st_uid, info.st_gid, info.st_nlink, info.st_size, info.st_mtime_ns,
            info.st_ctime_ns)


def unique_json(raw):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            _relay_require(key not in result, "syntax", "duplicate-key",
                           "duplicate qualification report key")
            result[key] = value
        return result

    def reject_constant(_value):
        raise RelayDiagnosticError(
            "syntax", "json", "qualification report contains a non-RFC JSON constant")

    try:
        result = json.loads(raw, object_pairs_hook=unique,
                            parse_constant=reject_constant)
    except RelayDiagnosticError:
        raise
    except (json.JSONDecodeError, UnicodeError, RecursionError, TypeError) as error:
        _relay_error("syntax", "json", "qualification report is not valid JSON", error)
    _relay_require(isinstance(result, dict), "syntax", "json",
                   "qualification report must be an object")
    return result


def _digest(value, length=64):
    return isinstance(value, str) and re.fullmatch(rf"[a-f0-9]{{{length}}}", value) is not None


def _canonical(raw, maximum, label):
    _relay_require(isinstance(raw, bytes) and 0 < len(raw) <= maximum,
                   "syntax", "size", label + " has an invalid size")
    value = unique_json(raw)
    _relay_require(raw == (json.dumps(value, sort_keys=True) + "\n").encode(),
                   "syntax", "noncanonical", label + " is not canonical JSON")
    return value


def build_bindings(expected, expected_hash, runner_hash, driver_hash, validator_hash):
    require(isinstance(expected, dict), "qualification expectation is not an object")
    variant = expected.get("variant")
    require(variant in ("generic", "nvidia"),
            "qualification image variant differs")
    source = expected.get("source_disk")
    require(isinstance(source, dict), "qualification source expectation is missing")
    for value in (expected_hash, runner_hash, driver_hash, validator_hash):
        require(_digest(value), "qualification credential digest differs")
    require(_digest(expected.get("nonce"), 32), "qualification nonce differs")
    require(_digest(expected.get("source_revision"), 40), "qualification revision differs")
    require(_digest(expected.get("source_manifest_sha256")), "qualification manifest differs")
    require(_digest(expected.get("binary_sha256")), "qualification binary differs")
    repository = ("ghcr.io/thirdkeyai/symbiont-os" if variant == "generic"
                  else "ghcr.io/thirdkeyai/symbiont-os-nvidia")
    require(re.fullmatch(re.escape(repository) + r"@sha256:[a-f0-9]{64}",
                         expected.get("image_ref", "")) is not None,
            "qualification image differs")
    require(source.get("filesystem") == "ext4" and source.get("label") == "SYMBIQUAL"
            and isinstance(source.get("uuid"), str), "qualification source disk differs")
    minimum = expected.get("minimum_landlock_abi", 6)
    require(type(minimum) is int and minimum >= 6, "qualification ABI minimum differs")
    base = {"schema": 1, "variant": variant,
            "guest_booted": True, "os_qualified": False,
            "release_qualified": False, "product": PRODUCT,
            "nonce": expected["nonce"], "expected_sha256": expected_hash,
            "runner_sha256": runner_hash, "driver_sha256": driver_hash,
            "validator_sha256": validator_hash,
            "source_revision": expected["source_revision"],
            "source_manifest_sha256": expected["source_manifest_sha256"],
            "binary_sha256": expected["binary_sha256"], "image_ref": expected["image_ref"]}
    return {"base": base,
            "source_disk": {"filesystem": source["filesystem"], "label": source["label"],
                            "uuid": source["uuid"]},
            "minimum_landlock_abi": minimum}


def _safe_artifact_name(name):
    try:
        encoded = name.encode() if isinstance(name, str) else b""
    except UnicodeError as error:
        _relay_error("success", "artifact-path", "invalid public report name", error)
    _relay_require(isinstance(name, str) and 0 < len(encoded) <= 240,
                   "success", "artifact-path", "invalid public report name")
    path = PurePosixPath(name)
    _relay_require(not path.is_absolute()
                   and all(part not in ("", ".", "..") for part in path.parts),
                   "success", "artifact-path", "unsafe public report path")
    _relay_require("private-actions" not in path.parts
                   and not any(part.lower().endswith((".pem", ".key", ".p12"))
                               for part in path.parts),
                   "success", "artifact-path",
                   "private qualification material cannot be retained")
    _relay_require(path.parts[0] in {
        "bootc-before.json", "bootc-after.json", "platform.json",
        "platform.log", "release-driver.log", "vertical-slice.json", "release"},
        "success", "artifact-path", "unexpected public report path")


def _validate_success(report, bindings):
    base = bindings["base"]
    _relay_require(set(report) == set(base) | {"passed", "qualified"} | SUCCESS_KEYS,
                   "success", "schema", "qualification success schema differs")
    _relay_require(report["passed"] is True and report["qualified"] is True,
                   "success", "result", "qualification success result differs")
    _relay_require(type(report["landlock_abi"]) is int
                   and report["landlock_abi"] >= bindings["minimum_landlock_abi"],
                   "success", "abi", "qualification ABI differs")
    device = report["source_device"]
    _relay_require(isinstance(device, dict) and set(device) == SOURCE_DEVICE_KEYS,
                   "success", "source-device",
                   "qualification source device schema differs")
    name, root_name = device.get("sysfs_name", ""), device.get("root_sysfs_name", "")
    _relay_require(isinstance(name, str) and isinstance(root_name, str)
            and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.!-]{0,127}", name) is not None
            and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.!-]{0,127}", root_name) is not None
            and device.get("link") == "/dev/disk/by-id/virtio-SYMBIQUAL"
            and device.get("link_target") == "../../" + name
            and device.get("path") == "/dev/" + name
            and device.get("root_path") == "/dev/" + root_name
            and device.get("path") != device.get("root_path")
            and device.get("serial") == "SYMBIQUAL" and device.get("root_serial") == "SYMBIROOT"
            and device.get("read_only") is True and device.get("root_read_only") is False
            and device.get("transport_subsystem") == "virtio"
            and device.get("transport_driver") == "virtio_blk"
            and device.get("root_transport_subsystem") == "virtio"
            and device.get("root_transport_driver") == "virtio_blk"
            and isinstance(device.get("major_minor"), str)
            and re.fullmatch(r"(?:0|[1-9][0-9]*):(?:0|[1-9][0-9]*)",
                             device.get("major_minor", ""))
            and isinstance(device.get("root_major_minor"), str)
            and re.fullmatch(r"(?:0|[1-9][0-9]*):(?:0|[1-9][0-9]*)",
                             device.get("root_major_minor", ""))
            and device.get("major_minor") != device.get("root_major_minor")
            and {key: device.get(key) for key in ("TYPE", "LABEL", "UUID")}
            == {"TYPE": bindings["source_disk"]["filesystem"],
                "LABEL": bindings["source_disk"]["label"],
                "UUID": bindings["source_disk"]["uuid"]},
                   "success", "source-device", "qualification source device differs")
    mount = report["source_mount_observation"]
    options = mount.get("options") if isinstance(mount, dict) else None
    super_options = mount.get("super_options") if isinstance(mount, dict) else None
    valid_options = lambda values: (
        isinstance(values, list) and 1 <= len(values) <= 128
        and all(isinstance(item, str)
                and re.fullmatch(r"[A-Za-z0-9_.:=+-]{1,256}", item) is not None
                for item in values)
        and len(values) == len(set(values)) and values == sorted(values))
    _relay_require(isinstance(mount, dict) and set(mount) == MOUNT_KEYS
            and type(mount.get("path_match_count")) is int
            and 1 <= mount["path_match_count"] <= MAX_MOUNTINFO_LINES
            and type(mount.get("selected_match_count")) is int
            and mount["selected_match_count"] == 1
            and type(mount.get("visible_mount_id")) is int
            and 1 <= mount["visible_mount_id"] <= 9999999999
            and type(mount.get("selected_mount_id")) is int
            and mount["selected_mount_id"] == mount["visible_mount_id"]
            and mount.get("mountpoint") == "/run/symbi-qualification/source"
            and mount.get("root") == "/" and mount.get("fstype") == "ext4"
            and mount.get("source") == device["path"]
            and mount.get("major_minor") == device["major_minor"]
            and isinstance(mount.get("major_minor"), str)
            and re.fullmatch(r"(?:0|[1-9][0-9]{0,6}):(?:0|[1-9][0-9]{0,6})",
                             mount.get("major_minor", "")) is not None
            and valid_options(options) and "rw" not in options
            and {"ro", "nosuid", "nodev", "noexec"}.issubset(options)
            and valid_options(super_options)
            and _digest(mount.get("mountinfo_sha256")),
                   "success", "source-mount", "qualification source mount differs")
    summary, artifacts = report["summary"], report["artifacts"]
    _relay_require(isinstance(summary, dict) and set(summary) == SUMMARY_KEYS
            and summary["passed"] is True and summary["qualified"] is True
            and isinstance(summary["public_reports"], dict)
            and isinstance(artifacts, dict) and artifacts
            and set(artifacts) == set(summary["public_reports"]),
                   "success", "public-schema",
                   "qualification public report schema differs")
    total = 0
    for name, item in artifacts.items():
        _safe_artifact_name(name)
        _relay_require(_digest(summary["public_reports"].get(name))
                       and isinstance(item, dict) and set(item) == ARTIFACT_KEYS
                       and type(item["bytes"]) is int
                       and 0 <= item["bytes"] <= MAX_ARTIFACT_BYTES
                       and type(item["zlib_bytes"]) is int
                       and 0 <= item["zlib_bytes"] <= MAX_ARTIFACT_BYTES
                       and _digest(item["sha256"])
                       and item["sha256"] == summary["public_reports"][name]
                       and isinstance(item["zlib_base64"], str),
                       "success", "artifact-schema",
                       "qualification public artifact schema differs")
        try:
            encoded = base64.b64decode(item["zlib_base64"], validate=True)
        except (ValueError, TypeError, UnicodeError) as error:
            _relay_error("success", "artifact-encoding",
                         "qualification public artifact encoding differs", error)
        _relay_require(len(encoded) == item["zlib_bytes"],
                       "success", "artifact-size",
                       "qualification public artifact size differs")
        total += item["bytes"]
        _relay_require(total <= MAX_TOTAL_ARTIFACT_BYTES,
                       "success", "artifact-size",
                       "qualification public artifacts exceed their bound")
    for prefix in ("driver_stdout", "driver_stderr"):
        _relay_require(type(report[prefix + "_bytes"]) is int
                       and 0 <= report[prefix + "_bytes"] <= 128 * 1024
                       and _digest(report[prefix + "_sha256"]),
                       "success", "driver-metadata",
                       "qualification driver metadata differs")
    _relay_require(type(report["driver_exit_code"]) is int
                   and report["driver_exit_code"] == 0,
                   "success", "driver-result", "qualification driver result differs")


def validate_report(raw, bindings, *, allow_synthetic_failures=True):
    report = _canonical(raw, MAX_REPORT_BYTES, "qualification report")
    base = bindings.get("base") if isinstance(bindings, dict) else None
    _relay_require(isinstance(base, dict)
                   and all(report.get(key) == value for key, value in base.items()),
                   "binding", "base", "qualification report binding differs")
    if report.get("passed") is True:
        _validate_success(report, bindings)
    else:
        failure = report.get("failure")
        ordinary = set(base) | {"passed", "qualified", "failure"}
        synthetic = ordinary | {"failure_stage", "failure_code"}
        pair = (report.get("failure_stage"), report.get("failure_code"))
        valid_schema = (
            report.get("passed") is False
            and report.get("qualified") is False
            and ((failure == FAILURE_RUNNER and set(report) == ordinary)
                 or (allow_synthetic_failures
                     and failure == FAILURE_MISSING_REPORT and set(report) == synthetic
                     and pair == MISSING_REPORT_DIAGNOSTIC)
                 or (allow_synthetic_failures
                     and failure == FAILURE_INVALID_REPORT and set(report) == synthetic
                     and pair in INVALID_REPORT_DIAGNOSTICS)))
        _relay_require(valid_schema, "failure", "schema",
                       "qualification failure schema differs")
    return report


def failure_report(bindings, failure, stage, code):
    pair = (stage, code)
    require((failure == FAILURE_MISSING_REPORT and pair == MISSING_REPORT_DIAGNOSTIC)
            or (failure == FAILURE_INVALID_REPORT and pair in INVALID_REPORT_DIAGNOSTICS),
            "unknown qualification relay failure")
    return {**bindings["base"], "passed": False, "qualified": False,
            "failure": failure, "failure_stage": stage, "failure_code": code}


def read_report():
    _relay_require(getattr(os, "O_NOFOLLOW", 0) != 0, "relay", "internal",
                   "kernel no-follow open is unavailable")
    _relay_require(getattr(os, "O_PATH", 0) != 0, "relay", "internal",
                   "kernel path-only open is unavailable")
    runtime_fd = directory_fd = report_fd = None
    try:
        try:
            runtime_fd = os.open(
                RUNTIME, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        except OSError as error:
            _relay_error("spool", "runtime-open",
                         "qualification runtime directory could not be opened", error)
        try:
            runtime = os.fstat(runtime_fd)
        except OSError as error:
            _relay_error("spool", "runtime-metadata",
                         "qualification runtime metadata is unavailable", error)
        _relay_require(stat.S_ISDIR(runtime.st_mode) and runtime.st_uid == 0
                       and runtime.st_gid == 0 and stat.S_IMODE(runtime.st_mode) == 0o755,
                       "spool", "runtime-metadata",
                       "unsafe qualification runtime directory")
        try:
            directory_fd = os.open(
                "report", os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                dir_fd=runtime_fd)
        except OSError as error:
            _relay_error("spool", "directory-open",
                         "qualification report directory could not be opened", error)
        try:
            directory = os.fstat(directory_fd)
        except OSError as error:
            _relay_error("spool", "directory-metadata",
                         "qualification report directory metadata is unavailable", error)
        _relay_require(stat.S_ISDIR(directory.st_mode) and directory.st_uid == UID
                       and directory.st_gid == UID
                       and stat.S_IMODE(directory.st_mode) == 0o711,
                       "spool", "directory-metadata",
                       "unsafe qualification report directory")
        try:
            report_fd = os.open(
                REPORT_NAME, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC,
                dir_fd=directory_fd)
        except FileNotFoundError as error:
            _relay_error("spool", "report-missing",
                         "qualification report is missing", error)
        except OSError as error:
            _relay_error("spool", "file-metadata",
                         "qualification report could not be opened", error)
        try:
            before = os.fstat(report_fd)
        except OSError as error:
            _relay_error("spool", "file-metadata",
                         "qualification report metadata is unavailable", error)
        _relay_require(stat.S_ISREG(before.st_mode) and before.st_uid == UID
                       and before.st_gid == UID and before.st_nlink == 1
                       and stat.S_IMODE(before.st_mode) == 0o644
                       and 0 < before.st_size <= MAX_REPORT_BYTES,
                       "spool", "file-metadata", "unsafe qualification report file")
        raw = b""
        while len(raw) <= MAX_REPORT_BYTES:
            try:
                chunk = os.read(
                    report_fd, min(64 * 1024, MAX_REPORT_BYTES + 1 - len(raw)))
            except OSError as error:
                _relay_error("spool", "read-io",
                             "qualification report could not be read", error)
            _relay_require(isinstance(chunk, bytes), "spool", "read-io",
                           "qualification report read returned an invalid result")
            if not chunk:
                break
            raw += chunk
        try:
            after = os.fstat(report_fd)
            named = os.stat(REPORT_NAME, dir_fd=directory_fd, follow_symlinks=False)
        except OSError as error:
            _relay_error("spool", "file-changed",
                         "qualification report changed while reading", error)
        _relay_require(len(raw) == before.st_size and identity(before) == identity(after)
                       and identity(after) == identity(named),
                       "spool", "file-changed",
                       "qualification report changed while reading")
        return raw
    finally:
        if report_fd is not None:
            os.close(report_fd)
        if directory_fd is not None:
            os.close(directory_fd)
        if runtime_fd is not None:
            os.close(runtime_fd)


def _read_credential(path, maximum):
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        before = os.fstat(descriptor)
        require(stat.S_ISREG(before.st_mode) and before.st_uid == 0 and before.st_gid == 0
                and before.st_nlink == 1 and 0 < before.st_size <= maximum,
                "unsafe qualification credential")
        raw = b""
        while len(raw) <= maximum:
            chunk = os.read(descriptor, min(64 * 1024, maximum + 1 - len(raw)))
            if not chunk:
                break
            raw += chunk
        after = os.fstat(descriptor)
        named = os.stat(path, follow_symlinks=False)
        require(len(raw) == before.st_size and identity(before) == identity(after)
                and identity(after) == identity(named),
                "qualification credential changed while reading")
        return raw
    finally:
        os.close(descriptor)


def load_bindings(expected_path, runner_path, driver_path, validator_path):
    expected_raw = _read_credential(expected_path, MAX_EXPECTED_BYTES)
    expected = _canonical(expected_raw, MAX_EXPECTED_BYTES, "qualification expectation")
    require(set(expected) == EXPECTED_KEYS and expected.get("schema") == 1
            and isinstance(expected.get("source_disk"), dict)
            and set(expected["source_disk"]) == SOURCE_DISK_KEYS
            and type(expected["source_disk"].get("bytes")) is int
            and expected["source_disk"]["bytes"] > 0
            and _digest(expected["source_disk"].get("sha256")),
            "qualification expectation schema differs")
    credentials = [_read_credential(path, MAX_REPORT_BYTES)
                   for path in (runner_path, driver_path, validator_path)]
    digests = [hashlib.sha256(raw).hexdigest() for raw in credentials]
    return build_bindings(expected, hashlib.sha256(expected_raw).hexdigest(), *digests)


def channel_identity(info):
    return (info.st_dev, info.st_ino, info.st_rdev, stat.S_IFMT(info.st_mode),
            stat.S_IMODE(info.st_mode), info.st_uid, info.st_gid, info.st_nlink,
            info.st_ctime_ns)


def open_channel():
    parent = CHANNEL_DIRECTORY.lstat()
    require(stat.S_ISDIR(parent.st_mode) and parent.st_uid == 0 and parent.st_gid == 0
            and not parent.st_mode & 0o022, "unsafe qualification channel directory")
    before = CHANNEL.lstat()
    target = os.readlink(CHANNEL)
    require(stat.S_ISLNK(before.st_mode) and before.st_uid == 0 and before.st_gid == 0
            and before.st_nlink == 1
            and re.fullmatch(r"\.\./vport[0-9]{1,4}p[0-9]{1,4}", target) is not None,
            "unsafe qualification channel link")
    node = Path("/dev") / target.removeprefix("../")
    node_before = node.lstat()
    require(stat.S_ISCHR(node_before.st_mode) and node_before.st_uid == 0
            and node_before.st_gid == 0 and node_before.st_nlink == 1
            and not node_before.st_mode & 0o022, "unsafe qualification channel device")
    descriptor = os.open(node, os.O_WRONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        opened, link_after, node_after = os.fstat(descriptor), CHANNEL.lstat(), node.lstat()
        require(channel_identity(node_before) == channel_identity(opened)
                and channel_identity(opened) == channel_identity(node_after)
                and identity(before) == identity(link_after) and os.readlink(CHANNEL) == target,
                "qualification channel changed while opening")
    except Exception:
        os.close(descriptor)
        raise
    return descriptor


def write_channel(descriptor, raw):
    poller = select.poll()
    poller.register(descriptor, select.POLLOUT | select.POLLERR | select.POLLHUP)
    deadline, offset = time.monotonic() + 15, 0
    while offset < len(raw):
        try:
            written = os.write(descriptor, raw[offset:offset + 64 * 1024])
        except BlockingIOError:
            written = 0
        except OSError as error:
            if error.errno != errno.EINTR:
                raise
            written = 0
        if written:
            offset += written
            continue
        remaining = deadline - time.monotonic()
        require(remaining > 0, "qualification channel write timed out")
        events = poller.poll(max(1, int(remaining * 1000)))
        require(events and not events[0][1] & (select.POLLERR | select.POLLHUP),
                "qualification channel stopped accepting data")


def relay_once(bindings, reader=read_report, opener=open_channel,
               writer=write_channel, closer=os.close):
    try:
        raw = reader()
        report = validate_report(raw, bindings, allow_synthetic_failures=False)
    except Exception as error:
        if isinstance(error, RelayDiagnosticError):
            pair = (error.failure_stage, error.failure_code)
        elif isinstance(error, FileNotFoundError):
            pair = MISSING_REPORT_DIAGNOSTIC
        else:
            pair = ("relay", "internal")
        failure = (FAILURE_MISSING_REPORT if pair == MISSING_REPORT_DIAGNOSTIC
                   else FAILURE_INVALID_REPORT)
        report = failure_report(bindings, failure, *pair)
        raw = (json.dumps(report, sort_keys=True) + "\n").encode()
    descriptor = opener()
    try:
        writer(descriptor, raw)
    finally:
        closer(descriptor)
    return report


def main():
    if (os.geteuid() != 0 or Path("/run/.containerenv").exists()
            or Path("/sys/class/dmi/id/product_name").read_text().strip() != PRODUCT):
        raise SystemExit("Use only the disposable hosted qualification report relay")
    if len(sys.argv) != 5:
        raise SystemExit("Expected the fixed expectation, runner, driver and validator credentials")
    bindings = load_bindings(*map(Path, sys.argv[1:]))
    report = relay_once(bindings)
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
