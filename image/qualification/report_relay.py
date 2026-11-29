#!/usr/bin/env python3
"""Relay one bounded unprivileged qualification report to the host channel."""
import errno
import json
import os
from pathlib import Path
import re
import select
import stat
import time


UID = 10001
RUNTIME = Path("/run/symbi-qualification")
REPORT_DIRECTORY = RUNTIME / "report"
REPORT_NAME = "report.json"
CHANNEL_DIRECTORY = Path("/dev/virtio-ports")
CHANNEL = CHANNEL_DIRECTORY / "org.symbi.qualification"
PRODUCT = "Symbi-Hosted-Landlock-Probe"
MAX_REPORT_BYTES = 20 * 1024 * 1024
MAX_FAILURE_BYTES = 4096


def require(condition, message):
    if not condition:
        raise ValueError(message)


def identity(info):
    return (info.st_dev, info.st_ino, stat.S_IFMT(info.st_mode),
            stat.S_IMODE(info.st_mode), info.st_uid, info.st_gid,
            info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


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


def validate_report(raw):
    require(isinstance(raw, bytes) and 0 < len(raw) <= MAX_REPORT_BYTES,
            "qualification report has an invalid size")
    report = unique_json(raw)
    canonical = (json.dumps(report, sort_keys=True) + "\n").encode()
    require(raw == canonical, "qualification report is not canonical JSON")
    required = {
        "schema": 1,
        "guest_booted": True,
        "os_qualified": False,
        "release_qualified": False,
        "product": PRODUCT,
    }
    require(all(report.get(key) == value for key, value in required.items()),
            "qualification report identity differs")
    require(type(report.get("passed")) is bool
            and type(report.get("qualified")) is bool
            and report["passed"] is report["qualified"],
            "qualification report result differs")
    for key, length in (("nonce", 32), ("expected_sha256", 64),
                        ("runner_sha256", 64), ("driver_sha256", 64),
                        ("validator_sha256", 64),
                        ("source_manifest_sha256", 64),
                        ("binary_sha256", 64)):
        require(re.fullmatch(rf"[a-f0-9]{{{length}}}", report.get(key, "")) is not None,
                "qualification report binding differs: " + key)
    require(re.fullmatch(r"[a-f0-9]{40,64}", report.get("source_revision", "")) is not None,
            "qualification source revision differs")
    require(re.fullmatch(r"ghcr\.io/thirdkeyai/symbiont-os@sha256:[a-f0-9]{64}",
                         report.get("image_ref", "")) is not None,
            "qualification image binding differs")
    if report["passed"]:
        require("failure" not in report, "passing report contains a failure")
    else:
        failure = report.get("failure")
        require(isinstance(failure, str) and 0 < len(failure.encode()) <= MAX_FAILURE_BYTES,
                "failing report has no bounded failure")
    return report


def read_report():
    require(getattr(os, "O_NOFOLLOW", 0) != 0, "kernel no-follow open is unavailable")
    runtime_fd = os.open(RUNTIME, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    directory_fd = None
    report_fd = None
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
        chunks = []
        total = 0
        while total <= MAX_REPORT_BYTES:
            chunk = os.read(report_fd, min(64 * 1024, MAX_REPORT_BYTES + 1 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        after = os.fstat(report_fd)
        named = os.stat(REPORT_NAME, dir_fd=directory_fd, follow_symlinks=False)
        require(total == before.st_size and identity(before) == identity(after)
                and identity(after) == identity(named),
                "qualification report changed while reading")
        raw = b"".join(chunks)
        return raw, validate_report(raw)
    finally:
        if report_fd is not None:
            os.close(report_fd)
        if directory_fd is not None:
            os.close(directory_fd)
        os.close(runtime_fd)


def channel_identity(info):
    return (info.st_dev, info.st_ino, info.st_rdev, stat.S_IFMT(info.st_mode),
            stat.S_IMODE(info.st_mode), info.st_uid, info.st_gid, info.st_nlink,
            info.st_ctime_ns)


def open_channel():
    parent = CHANNEL_DIRECTORY.lstat()
    require(stat.S_ISDIR(parent.st_mode) and parent.st_uid == 0 and parent.st_gid == 0
            and not parent.st_mode & 0o022,
            "unsafe qualification channel directory")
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
            and not node_before.st_mode & 0o022,
            "unsafe qualification channel device")
    descriptor = os.open(node, os.O_WRONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        opened = os.fstat(descriptor)
        link_after = CHANNEL.lstat()
        node_after = node.lstat()
        require(channel_identity(node_before) == channel_identity(opened)
                and channel_identity(opened) == channel_identity(node_after)
                and identity(before) == identity(link_after)
                and os.readlink(CHANNEL) == target,
                "qualification channel changed while opening")
    except Exception:
        os.close(descriptor)
        raise
    return descriptor


def write_channel(descriptor, raw):
    poller = select.poll()
    poller.register(descriptor, select.POLLOUT | select.POLLERR | select.POLLHUP)
    deadline = time.monotonic() + 15
    offset = 0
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


def main():
    if (os.geteuid() != 0 or Path("/run/.containerenv").exists()
            or Path("/sys/class/dmi/id/product_name").read_text().strip() != PRODUCT):
        raise SystemExit("Use only the disposable hosted qualification report relay")
    raw, report = read_report()
    channel = open_channel()
    try:
        write_channel(channel, raw)
    finally:
        os.close(channel)
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
