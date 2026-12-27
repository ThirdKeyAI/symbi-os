"""Write one bounded, source-bound desktop-preview guest report frame."""
import errno
import hashlib
import json
import os
from pathlib import Path
import re
import select
import stat
import time


CHANNEL = Path("/dev/virtio-ports/org.symbi.preview")
MAX_FRAME_BYTES = 4096
FAILURE_CODES = {
    "provisioner": {
        "provision-input", "provision-account", "sddm-policy",
        "network-policy", "unexpected",
    },
    "verifier": {
        "provision-input", "desktop-not-ready", "desktop-not-observed",
        "sddm-not-active", "hyprland-not-observed", "account-policy",
        "sddm-policy", "network-policy", "unexpected",
    },
}


def digest(path):
    with Path(path).open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def unique_json(raw):
    def unique(pairs):
        value = {}
        for key, item in pairs:
            if key in value:
                raise ValueError("Duplicate JSON key")
            value[key] = item
        return value
    value = json.loads(raw, object_pairs_hook=unique)
    if not isinstance(value, dict):
        raise ValueError("Expected one JSON object")
    return value


def _root_regular(path, maximum):
    path = Path(path)
    info = path.lstat()
    if (path.is_symlink() or not stat.S_ISREG(info.st_mode) or info.st_uid != 0
            or info.st_nlink != 1 or not 0 < info.st_size <= maximum):
        raise ValueError("Invalid desktop-preview report binding")
    return path


def load_binding(expected_path, reporter_path, writer_path, reporter):
    """Load the immutable inputs needed to bind a report to this guest run."""
    if reporter not in FAILURE_CODES:
        raise ValueError("Unknown desktop-preview reporter")
    expected_path = _root_regular(expected_path, 128 * 1024)
    reporter_path = _root_regular(reporter_path, 256 * 1024)
    writer_path = _root_regular(writer_path, 256 * 1024)
    expected = unique_json(expected_path.read_bytes())
    if (not re.fullmatch(r"[0-9a-f]{32}", expected.get("nonce", ""))
            or not isinstance(expected.get("source_binding"), dict)):
        raise ValueError("Incomplete desktop-preview report binding")
    return {
        "nonce": expected["nonce"],
        "source_binding": expected["source_binding"],
        "expected_sha256": digest(expected_path),
        "reporter": reporter,
        "reporter_sha256": digest(reporter_path),
        "writer_sha256": digest(writer_path),
    }


def frame(binding, kind, payload):
    if (not isinstance(binding, dict)
            or set(binding) != {
                "nonce", "source_binding", "expected_sha256", "reporter",
                "reporter_sha256", "writer_sha256",
            }
            or not isinstance(kind, str) or kind not in {"failure", "success"}
            or not isinstance(payload, dict)
            or ({"schema", "kind"} | set(binding)) & set(payload)):
        raise ValueError("Invalid desktop-preview report frame")
    value = {"schema": 1, "kind": kind, **binding, **payload}
    if kind == "failure":
        if (set(payload) != {"code"} or not isinstance(payload["code"], str)
                or not isinstance(binding["reporter"], str)
                or binding["reporter"] not in FAILURE_CODES
                or payload["code"] not in FAILURE_CODES[binding["reporter"]]):
            raise ValueError("Unreviewed desktop-preview failure code")
    elif binding["reporter"] != "verifier":
        raise ValueError("Only the verifier may report success")
    return value


def canonical(value):
    raw = (json.dumps(
        value, sort_keys=True, separators=(",", ":"), allow_nan=False,
    ) + "\n").encode()
    if not 0 < len(raw) <= MAX_FRAME_BYTES:
        raise ValueError("Desktop-preview report frame exceeded its bound")
    return raw


def write_frame(value, deadline):
    """Attempt exactly one bounded write; never replay a partial frame."""
    raw = canonical(value)
    channel = os.fspath(CHANNEL)
    info = os.lstat(channel)
    if stat.S_ISLNK(info.st_mode):
        target = os.readlink(channel)
        match = re.fullmatch(r"\.\./(vport[0-9]+p[0-9]+)", target)
        if match is None:
            raise ValueError("Preview report channel link changed")
        channel = os.fspath(Path("/dev") / match.group(1))
    elif not stat.S_ISCHR(info.st_mode):
        raise ValueError("Preview report channel is not a character device")
    descriptor = os.open(
        channel, os.O_WRONLY | os.O_NONBLOCK | os.O_CLOEXEC | os.O_NOFOLLOW,
    )
    try:
        if not stat.S_ISCHR(os.fstat(descriptor).st_mode):
            raise ValueError("Preview report descriptor changed")
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("Preview report write timed out")
        poller = select.poll()
        poller.register(descriptor, select.POLLOUT | select.POLLERR | select.POLLHUP)
        events = poller.poll(max(1, int(remaining * 1000)))
        if not events or any(
                mask & (select.POLLERR | select.POLLHUP) for _, mask in events):
            raise ValueError("Preview report channel closed")
        try:
            written = os.write(descriptor, raw)
        except BlockingIOError as error:
            if error.errno in {errno.EAGAIN, errno.EWOULDBLOCK}:
                raise TimeoutError("Preview report write made no progress") from None
            raise
        if written != len(raw):
            raise ValueError("Preview report frame was only partially written")
    finally:
        os.close(descriptor)


def emit_failure(binding, code, deadline):
    write_frame(frame(binding, "failure", {"code": code}), deadline)
