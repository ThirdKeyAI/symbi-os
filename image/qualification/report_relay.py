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
EXPECTED_KEYS = {"schema", "nonce", "source_revision", "source_manifest_sha256",
                 "binary_sha256", "image_ref", "minimum_landlock_abi", "source_disk"}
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


def identity(info):
    return (info.st_dev, info.st_ino, stat.S_IFMT(info.st_mode), stat.S_IMODE(info.st_mode),
            info.st_uid, info.st_gid, info.st_nlink, info.st_size, info.st_mtime_ns,
            info.st_ctime_ns)


def unique_json(raw):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            require(key not in result, "duplicate qualification report key")
            result[key] = value
        return result
    result = json.loads(raw, object_pairs_hook=unique)
    require(isinstance(result, dict), "qualification report must be an object")
    return result


def _digest(value, length=64):
    return isinstance(value, str) and re.fullmatch(rf"[a-f0-9]{{{length}}}", value) is not None


def _canonical(raw, maximum, label):
    require(isinstance(raw, bytes) and 0 < len(raw) <= maximum,
            label + " has an invalid size")
    value = unique_json(raw)
    require(raw == (json.dumps(value, sort_keys=True) + "\n").encode(),
            label + " is not canonical JSON")
    return value


def build_bindings(expected, expected_hash, runner_hash, driver_hash, validator_hash):
    require(isinstance(expected, dict), "qualification expectation is not an object")
    source = expected.get("source_disk")
    require(isinstance(source, dict), "qualification source expectation is missing")
    for value in (expected_hash, runner_hash, driver_hash, validator_hash):
        require(_digest(value), "qualification credential digest differs")
    require(_digest(expected.get("nonce"), 32), "qualification nonce differs")
    require(_digest(expected.get("source_revision"), 40), "qualification revision differs")
    require(_digest(expected.get("source_manifest_sha256")), "qualification manifest differs")
    require(_digest(expected.get("binary_sha256")), "qualification binary differs")
    require(re.fullmatch(r"ghcr\.io/thirdkeyai/symbiont-os@sha256:[a-f0-9]{64}",
                         expected.get("image_ref", "")) is not None,
            "qualification image differs")
    require(source.get("filesystem") == "ext4" and source.get("label") == "SYMBIQUAL"
            and isinstance(source.get("uuid"), str), "qualification source disk differs")
    minimum = expected.get("minimum_landlock_abi", 6)
    require(type(minimum) is int and minimum >= 6, "qualification ABI minimum differs")
    base = {"schema": 1, "guest_booted": True, "os_qualified": False,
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
    require(isinstance(name, str) and 0 < len(name.encode()) <= 240,
            "invalid public report name")
    path = PurePosixPath(name)
    require(not path.is_absolute() and all(part not in ("", ".", "..") for part in path.parts),
            "unsafe public report path")
    require("private-actions" not in path.parts
            and not any(part.lower().endswith((".pem", ".key", ".p12")) for part in path.parts),
            "private qualification material cannot be retained")
    require(path.parts[0] in {"bootc-before.json", "bootc-after.json", "platform.json",
                              "platform.log", "release-driver.log", "vertical-slice.json",
                              "release"}, "unexpected public report path")


def _validate_success(report, bindings):
    base = bindings["base"]
    require(set(report) == set(base) | {"passed", "qualified"} | SUCCESS_KEYS,
            "qualification success schema differs")
    require(report["passed"] is True and report["qualified"] is True,
            "qualification success result differs")
    require(type(report["landlock_abi"]) is int
            and report["landlock_abi"] >= bindings["minimum_landlock_abi"],
            "qualification ABI differs")
    device = report["source_device"]
    require(isinstance(device, dict) and set(device) == SOURCE_DEVICE_KEYS,
            "qualification source device schema differs")
    name, root_name = device.get("sysfs_name", ""), device.get("root_sysfs_name", "")
    require(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.!-]{0,127}", name) is not None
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
            and re.fullmatch(r"(?:0|[1-9][0-9]*):(?:0|[1-9][0-9]*)",
                             device.get("major_minor", ""))
            and re.fullmatch(r"(?:0|[1-9][0-9]*):(?:0|[1-9][0-9]*)",
                             device.get("root_major_minor", ""))
            and device.get("major_minor") != device.get("root_major_minor")
            and {key: device.get(key) for key in ("TYPE", "LABEL", "UUID")}
            == {"TYPE": bindings["source_disk"]["filesystem"],
                "LABEL": bindings["source_disk"]["label"],
                "UUID": bindings["source_disk"]["uuid"]},
            "qualification source device differs")
    mount = report["source_mount_observation"]
    options = mount.get("options") if isinstance(mount, dict) else None
    super_options = mount.get("super_options") if isinstance(mount, dict) else None
    valid_options = lambda values: (
        isinstance(values, list) and 1 <= len(values) <= 128
        and all(isinstance(item, str)
                and re.fullmatch(r"[A-Za-z0-9_.:=+-]{1,256}", item) is not None
                for item in values)
        and len(values) == len(set(values)) and values == sorted(values))
    require(isinstance(mount, dict) and set(mount) == MOUNT_KEYS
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
            and re.fullmatch(r"(?:0|[1-9][0-9]{0,6}):(?:0|[1-9][0-9]{0,6})",
                             mount.get("major_minor", "")) is not None
            and valid_options(options) and "rw" not in options
            and {"ro", "nosuid", "nodev", "noexec"}.issubset(options)
            and valid_options(super_options)
            and _digest(mount.get("mountinfo_sha256")),
            "qualification source mount differs")
    summary, artifacts = report["summary"], report["artifacts"]
    require(isinstance(summary, dict) and set(summary) == SUMMARY_KEYS
            and summary["passed"] is True and summary["qualified"] is True
            and isinstance(summary["public_reports"], dict)
            and isinstance(artifacts, dict) and artifacts
            and set(artifacts) == set(summary["public_reports"]),
            "qualification public report schema differs")
    total = 0
    for name, item in artifacts.items():
        _safe_artifact_name(name)
        require(_digest(summary["public_reports"].get(name))
                and isinstance(item, dict) and set(item) == ARTIFACT_KEYS
                and type(item["bytes"]) is int and 0 <= item["bytes"] <= MAX_ARTIFACT_BYTES
                and type(item["zlib_bytes"]) is int
                and 0 <= item["zlib_bytes"] <= MAX_ARTIFACT_BYTES
                and _digest(item["sha256"])
                and item["sha256"] == summary["public_reports"][name]
                and isinstance(item["zlib_base64"], str),
                "qualification public artifact schema differs")
        try:
            encoded = base64.b64decode(item["zlib_base64"], validate=True)
        except (ValueError, TypeError) as error:
            raise ValueError("qualification public artifact encoding differs") from error
        require(len(encoded) == item["zlib_bytes"],
                "qualification public artifact size differs")
        total += item["bytes"]
        require(total <= MAX_TOTAL_ARTIFACT_BYTES,
                "qualification public artifacts exceed their bound")
    for prefix in ("driver_stdout", "driver_stderr"):
        require(type(report[prefix + "_bytes"]) is int
                and 0 <= report[prefix + "_bytes"] <= 128 * 1024
                and _digest(report[prefix + "_sha256"]),
                "qualification driver metadata differs")
    require(type(report["driver_exit_code"]) is int and report["driver_exit_code"] == 0,
            "qualification driver result differs")


def validate_report(raw, bindings):
    report = _canonical(raw, MAX_REPORT_BYTES, "qualification report")
    base = bindings.get("base") if isinstance(bindings, dict) else None
    require(isinstance(base, dict)
            and all(report.get(key) == value for key, value in base.items()),
            "qualification report binding differs")
    if report.get("passed") is True:
        _validate_success(report, bindings)
    else:
        require(set(report) == set(base) | {"passed", "qualified", "failure"}
                and report.get("passed") is False and report.get("qualified") is False
                and report.get("failure") in FAILURES,
                "qualification failure schema differs")
    return report


def failure_report(bindings, failure):
    require(failure in FAILURES, "unknown qualification failure")
    return {**bindings["base"], "passed": False, "qualified": False, "failure": failure}


def read_report():
    require(getattr(os, "O_NOFOLLOW", 0) != 0, "kernel no-follow open is unavailable")
    runtime_fd = os.open(RUNTIME, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    directory_fd = report_fd = None
    try:
        runtime = os.fstat(runtime_fd)
        require(stat.S_ISDIR(runtime.st_mode) and runtime.st_uid == 0 and runtime.st_gid == 0
                and stat.S_IMODE(runtime.st_mode) == 0o755,
                "unsafe qualification runtime directory")
        directory_fd = os.open("report", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
                               | os.O_CLOEXEC, dir_fd=runtime_fd)
        directory = os.fstat(directory_fd)
        require(stat.S_ISDIR(directory.st_mode) and directory.st_uid == UID
                and directory.st_gid == UID and stat.S_IMODE(directory.st_mode) == 0o711,
                "unsafe qualification report directory")
        report_fd = os.open(REPORT_NAME, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC,
                            dir_fd=directory_fd)
        before = os.fstat(report_fd)
        require(stat.S_ISREG(before.st_mode) and before.st_uid == UID and before.st_gid == UID
                and before.st_nlink == 1 and stat.S_IMODE(before.st_mode) == 0o644
                and 0 < before.st_size <= MAX_REPORT_BYTES,
                "unsafe qualification report file")
        raw = b""
        while len(raw) <= MAX_REPORT_BYTES:
            chunk = os.read(report_fd, min(64 * 1024, MAX_REPORT_BYTES + 1 - len(raw)))
            if not chunk:
                break
            raw += chunk
        after = os.fstat(report_fd)
        named = os.stat(REPORT_NAME, dir_fd=directory_fd, follow_symlinks=False)
        require(len(raw) == before.st_size and identity(before) == identity(after)
                and identity(after) == identity(named),
                "qualification report changed while reading")
        return raw
    finally:
        if report_fd is not None:
            os.close(report_fd)
        if directory_fd is not None:
            os.close(directory_fd)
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
        report = validate_report(raw, bindings)
    except FileNotFoundError:
        report = failure_report(bindings, FAILURE_MISSING_REPORT)
        raw = (json.dumps(report, sort_keys=True) + "\n").encode()
    except (OSError, UnicodeError, ValueError):
        report = failure_report(bindings, FAILURE_INVALID_REPORT)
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
