"""Provision, observe, compress, and hash one offline desktop preview."""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import socket
import stat
import struct
import subprocess
import time

try:
    from .contract import (
        ARTIFACT_NAME, FAILURE_CHECKPOINT_NAME, GUEST_BOOT_TIMEOUT_SECONDS,
        GUEST_REPORT_MAX_BYTES, HOST_BOOT_BUDGET_SECONDS, SCOPE,
        VIRTUAL_DISK_BYTES, build_failure_checkpoint, classify_guest_report,
        exact_hex, guest_diagnostic, qemu_arguments,
        qualification_claims, unique_json, validate_guest_report,
        validate_shutdown_evidence, validate_source_binding,
    )
except ImportError:
    from contract import (
        ARTIFACT_NAME, FAILURE_CHECKPOINT_NAME, GUEST_BOOT_TIMEOUT_SECONDS,
        GUEST_REPORT_MAX_BYTES, HOST_BOOT_BUDGET_SECONDS, SCOPE,
        VIRTUAL_DISK_BYTES, build_failure_checkpoint, classify_guest_report,
        exact_hex, guest_diagnostic, qemu_arguments,
        qualification_claims, unique_json, validate_guest_report,
        validate_shutdown_evidence, validate_source_binding,
    )


LIMITS = {
    "memory.max": str(4 * 1024**3), "memory.swap.max": "0",
    "cpu.max": "200000 100000", "pids.max": "64",
}
MAX_QMP_MESSAGE_BYTES = 16 * 1024
MAX_QMP_MESSAGES = 64
MAX_QMP_TOTAL_BYTES = 512 * 1024
QMP_STARTUP_SECONDS = 30
QMP_EXIT_GRACE_SECONDS = 30
QMP_SOCKET_MODE = 0o700
QMP_CREDENTIALS = struct.Struct("=iII")
FATAL_QMP_EVENTS = {"GUEST_PANICKED", "RESET", "STOP", "WATCHDOG"}
MAX_COMMAND_LOG_BYTES = 4 * 1024**2


class GuestReportedFailure(RuntimeError):
    """The bound guest frame reported a closed failure code."""


def canonical_failure_class(error):
    """Reduce private exception detail to the reviewed public-safe classes."""
    if isinstance(error, GuestReportedFailure):
        return "RuntimeError"
    if isinstance(error, subprocess.TimeoutExpired):
        return "TimeoutExpired"
    if isinstance(error, subprocess.CalledProcessError):
        return "CalledProcessError"
    if isinstance(error, json.JSONDecodeError):
        return "JSONDecodeError"
    if isinstance(error, FileNotFoundError):
        return "FileNotFoundError"
    if isinstance(error, TimeoutError):
        return "TimeoutError"
    if isinstance(error, MemoryError):
        return "MemoryError"
    if isinstance(error, OSError):
        return "OSError"
    if isinstance(error, (EOFError, RuntimeError)):
        return "RuntimeError"
    if isinstance(error, ValueError):
        return "ValueError"
    return "UnknownFailure"


def write_failure_checkpoint(output, checkpoint):
    """Durably create one compact checkpoint before fallible cleanup begins."""
    output = Path(output)
    raw = (json.dumps(checkpoint, sort_keys=True, separators=(",", ":")) + "\n").encode()
    if not 0 < len(raw) <= 64 * 1024:
        raise ValueError("Desktop-preview failure checkpoint exceeded its bound")
    parent = output.lstat()
    if (output.is_symlink() or not stat.S_ISDIR(parent.st_mode)
            or stat.S_IMODE(parent.st_mode) != 0o700
            or parent.st_uid != os.geteuid() or parent.st_gid != os.getegid()):
        raise ValueError("Unsafe desktop-preview checkpoint directory")
    flags = os.O_RDONLY | os.O_CLOEXEC | os.O_DIRECTORY | os.O_NOFOLLOW
    directory = os.open(output, flags)
    descriptor = None
    try:
        opened = os.fstat(directory)
        current = output.lstat()
        if (path_identity(opened) != path_identity(parent)
                or path_identity(current) != path_identity(parent)):
            raise ValueError("Desktop-preview checkpoint directory changed")
        descriptor = os.open(
            FAILURE_CHECKPOINT_NAME,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | os.O_NOFOLLOW,
            0o600, dir_fd=directory,
        )
        os.fchmod(descriptor, 0o600)
        created = os.fstat(descriptor)
        checkpoint_identity = path_identity(created)
        if (not stat.S_ISREG(created.st_mode) or created.st_nlink != 1
                or created.st_size != 0 or stat.S_IMODE(created.st_mode) != 0o600
                or created.st_uid != os.geteuid()
                or created.st_gid != os.getegid()):
            raise ValueError("Unsafe desktop-preview failure checkpoint")
        written = 0
        while written < len(raw):
            count = os.write(descriptor, raw[written:])
            if count <= 0:
                raise OSError("Desktop-preview checkpoint write made no progress")
            written += count
        os.fsync(descriptor)
        info = os.fstat(descriptor)
        named = os.stat(
            FAILURE_CHECKPOINT_NAME, dir_fd=directory, follow_symlinks=False,
        )
        if (path_identity(info) != checkpoint_identity
                or path_identity(named) != checkpoint_identity
                or not stat.S_ISREG(info.st_mode)
                or stat.S_IMODE(info.st_mode) != 0o600
                or info.st_uid != os.geteuid() or info.st_gid != os.getegid()
                or info.st_nlink != 1 or info.st_size != len(raw)):
            raise ValueError("Desktop-preview failure checkpoint changed")
        os.fsync(directory)
    finally:
        if descriptor is not None:
            os.close(descriptor)
        os.close(directory)


def digest(path):
    with Path(path).open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def qemu_environment(display):
    """Return the fixed software-GL environment for the hosted Xvfb display."""
    if not isinstance(display, str) or re.fullmatch(r":[0-9]{1,5}", display) is None:
        raise ValueError("Desktop-preview Xvfb display is invalid")
    return {
        "PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C.UTF-8",
        "HOME": "/output", "XDG_RUNTIME_DIR": "/output/private/runtime",
        "DISPLAY": display, "XAUTHORITY": "/inputs/xauthority",
        "SDL_VIDEODRIVER": "x11", "LIBGL_ALWAYS_SOFTWARE": "1",
        "GALLIUM_DRIVER": "llvmpipe", "LP_NUM_THREADS": "1",
        "OMP_NUM_THREADS": "1",
    }


def bounded_regular(path, maximum):
    info = path.lstat()
    if (path.is_symlink() or not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
            or not 0 < info.st_size <= maximum):
        raise ValueError("Desktop-preview input or output is not a bounded regular file")
    return info


def classify_guest_report_path(path, expected, reporter_hashes,
                               expected_sha256, writer_sha256):
    """Read one private QEMU output without retaining any guest-controlled text."""
    path = Path(path)
    try:
        before = path.lstat()
    except FileNotFoundError:
        return guest_diagnostic("absent")
    except OSError:
        return guest_diagnostic("malformed")
    if (not stat.S_ISREG(before.st_mode) or before.st_nlink != 1
            or before.st_uid != os.geteuid() or before.st_gid != os.getegid()
            or stat.S_IMODE(before.st_mode) != 0o600
            or before.st_size > GUEST_REPORT_MAX_BYTES):
        return guest_diagnostic("malformed")
    before_identity = report_file_identity(before)
    descriptor = None
    close_failed = False
    try:
        descriptor = os.open(
            path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
        opened = os.fstat(descriptor)
        if (not stat.S_ISREG(opened.st_mode)
                or report_file_identity(opened) != before_identity):
            raise ValueError("Desktop-preview report descriptor changed")
        raw = b""
        while len(raw) <= GUEST_REPORT_MAX_BYTES:
            block = os.read(
                descriptor, GUEST_REPORT_MAX_BYTES + 1 - len(raw))
            if not block:
                break
            raw += block
        after_descriptor = os.fstat(descriptor)
        after_path = path.lstat()
    except (OSError, ValueError):
        return guest_diagnostic("malformed")
    finally:
        if descriptor is not None:
            try:
                os.close(descriptor)
            except OSError:
                close_failed = True
    if (close_failed or len(raw) > GUEST_REPORT_MAX_BYTES
            or report_file_identity(after_descriptor) != before_identity
            or report_file_identity(after_path) != before_identity
            or len(raw) != after_descriptor.st_size):
        return guest_diagnostic("malformed")
    return classify_guest_report(
        raw, expected, reporter_hashes, expected_sha256, writer_sha256)


def path_identity(info):
    return (info.st_dev, info.st_ino, stat.S_IFMT(info.st_mode),
            stat.S_IMODE(info.st_mode), info.st_uid, info.st_gid, info.st_nlink)


def report_file_identity(info):
    """Bind report reads to one unchanged regular-file snapshot."""
    return (
        info.st_dev, info.st_ino, stat.S_IFMT(info.st_mode),
        stat.S_IMODE(info.st_mode), info.st_uid, info.st_gid, info.st_nlink,
        info.st_size, info.st_mtime_ns, info.st_ctime_ns,
    )


def _exact_keys(value, keys, description):
    if not isinstance(value, dict) or set(value) != set(keys):
        raise ValueError("Unexpected " + description + " schema")


def _validate_qmp_greeting(greeting):
    _exact_keys(greeting, {"QMP"}, "QMP greeting")
    qmp = greeting["QMP"]
    _exact_keys(qmp, {"version", "capabilities"}, "QMP greeting")
    version = qmp["version"]
    _exact_keys(version, {"qemu", "package"}, "QMP version")
    qemu = version["qemu"]
    _exact_keys(qemu, {"major", "minor", "micro"}, "QMP version")
    if (any(type(qemu[name]) is not int or not 0 <= qemu[name] <= 2**31 - 1
            for name in ("major", "minor", "micro"))
            or not isinstance(version["package"], str)
            or len(version["package"].encode()) > 1024
            or not isinstance(qmp["capabilities"], list)
            or any(not isinstance(item, str) or not item
                   or len(item.encode()) > 128 for item in qmp["capabilities"])
            or len(qmp["capabilities"]) != len(set(qmp["capabilities"]))):
        raise ValueError("Invalid QMP greeting values")


def _validate_qmp_event(message):
    keys = set(message) if isinstance(message, dict) else set()
    if keys not in ({"event", "timestamp"}, {"event", "data", "timestamp"}):
        raise ValueError("Unexpected QMP event schema")
    timestamp = message["timestamp"]
    _exact_keys(timestamp, {"seconds", "microseconds"}, "QMP timestamp")
    if (not isinstance(message["event"], str)
            or re.fullmatch(r"[A-Z][A-Z0-9_]{0,127}", message["event"]) is None
            or ("data" in message and not isinstance(message["data"], dict))
            or type(timestamp["seconds"]) is not int
            or not 0 <= timestamp["seconds"] <= 2**63 - 1
            or type(timestamp["microseconds"]) is not int
            or not 0 <= timestamp["microseconds"] <= 999999):
        raise ValueError("Invalid QMP event values")
    return message


def terminal_shutdown_evidence(events):
    """Accept exactly one terminal guest poweroff, never a reset or panic."""
    if not isinstance(events, list) or not events:
        raise ValueError("Desktop-preview QMP shutdown evidence is missing")
    accepted = None
    for message in events:
        _validate_qmp_event(message)
        name = message["event"]
        if name in FATAL_QMP_EVENTS:
            raise ValueError("Desktop-preview QMP observed a fatal terminal event")
        if name == "SHUTDOWN":
            data = message.get("data")
            if (accepted is not None or not isinstance(data, dict)
                    or set(data) != {"guest", "reason"}
                    or data.get("guest") is not True
                    or data.get("reason") != "guest-shutdown"):
                raise ValueError("Desktop-preview QMP did not observe guest poweroff")
            accepted = validate_shutdown_evidence({
                "event": name, "guest": data["guest"], "reason": data["reason"],
            })
    if accepted is None:
        raise ValueError("Desktop-preview QMP shutdown evidence is missing")
    return accepted


class _QmpReader:
    def __init__(self, channel):
        self.channel = channel
        self.buffer = b""
        self.messages = 0
        self.total = 0

    def read(self, deadline):
        while b"\n" not in self.buffer:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("Desktop-preview QMP deadline expired")
            self.channel.settimeout(min(0.5, remaining))
            try:
                block = self.channel.recv(4096)
            except socket.timeout:
                return None
            if not block:
                if self.buffer:
                    raise ValueError("Desktop-preview QMP ended with a partial message")
                raise EOFError("Desktop-preview QMP closed")
            self.buffer += block
            if len(self.buffer) > MAX_QMP_MESSAGE_BYTES and b"\n" not in self.buffer:
                raise ValueError("Desktop-preview QMP message exceeded its bound")
        raw, self.buffer = self.buffer.split(b"\n", 1)
        raw += b"\n"
        self.messages += 1
        self.total += len(raw)
        if (not raw or len(raw) > MAX_QMP_MESSAGE_BYTES
                or self.messages > MAX_QMP_MESSAGES
                or self.total > MAX_QMP_TOTAL_BYTES):
            raise ValueError("Desktop-preview QMP transcript exceeded its bound")
        return unique_json(raw)


def _next_qmp(reader, child, deadline):
    while True:
        message = reader.read(deadline)
        if message is not None:
            return message
        if child.poll() is not None:
            raise EOFError("QEMU exited before completing the QMP handshake")


def _send_qmp(channel, reader, child, name, request_id, events, deadline):
    expected_ids = {
        "qmp_capabilities": "symbi-preview-capabilities",
        "cont": "symbi-preview-cont",
    }
    if expected_ids.get(name) != request_id:
        raise ValueError("Unexpected desktop-preview QMP command")
    raw = (json.dumps({"execute": name, "id": request_id},
                      separators=(",", ":")) + "\n").encode()
    if len(raw) > 1024:
        raise ValueError("Desktop-preview QMP request exceeded its bound")
    channel.sendall(raw)
    while True:
        response = _next_qmp(reader, child, deadline)
        if isinstance(response, dict) and "event" in response:
            event = _validate_qmp_event(response)
            events.append(event)
            if event["event"] in FATAL_QMP_EVENTS or event["event"] == "SHUTDOWN":
                terminal_shutdown_evidence(events)
                raise ValueError("QMP reached a terminal event before guest start")
            continue
        _exact_keys(response, {"return", "id"}, "QMP response")
        if response["id"] != request_id or response["return"] != {}:
            raise ValueError("Unexpected desktop-preview QMP response")
        return


def _socket_identity(path, directory_identity, uid, gid, expected=None):
    if path_identity(path.parent.lstat()) != directory_identity:
        raise ValueError("Desktop-preview QMP private directory changed")
    info = path.lstat()
    identity = path_identity(info)
    if (not stat.S_ISSOCK(info.st_mode)
            or stat.S_IMODE(info.st_mode) != QMP_SOCKET_MODE
            or info.st_uid != uid or info.st_gid != gid or info.st_nlink != 1
            or (expected is not None and identity != expected)):
        raise ValueError("Unsafe or replaced desktop-preview QMP socket")
    return identity


class _QmpSocketPin:
    """Keep the observed pathname socket inode live until exact cleanup."""

    def __init__(self):
        self._descriptor = None
        self._identity = None

    @property
    def active(self):
        return self._descriptor is not None

    def capture(self, path, directory_identity, uid, gid):
        if self._descriptor is not None or self._identity is not None:
            raise ValueError("Desktop-preview QMP socket was already pinned")
        expected = _socket_identity(path, directory_identity, uid, gid)
        if not hasattr(os, "O_PATH"):
            raise ValueError("Desktop-preview QMP path pinning is unavailable")
        try:
            descriptor = os.open(
                path, os.O_PATH | os.O_CLOEXEC | os.O_NOFOLLOW)
        except FileNotFoundError:
            raise
        except OSError as error:
            raise ValueError("Desktop-preview QMP socket could not be pinned") from error
        try:
            opened = path_identity(os.fstat(descriptor))
            current = _socket_identity(
                path, directory_identity, uid, gid, expected)
            if opened != expected or current != expected:
                raise ValueError("Desktop-preview QMP socket changed while pinning")
        except Exception:
            try:
                os.close(descriptor)
            except OSError as error:
                raise ValueError("Desktop-preview QMP socket pin did not close") from error
            raise
        self._descriptor = descriptor
        self._identity = expected
        return expected

    def identity(self, required_nlink=None):
        if self._descriptor is None or self._identity is None:
            raise ValueError("Desktop-preview QMP socket pin is unavailable")
        try:
            current = path_identity(os.fstat(self._descriptor))
        except OSError as error:
            raise ValueError("Desktop-preview QMP socket pin is invalid") from error
        # The retained descriptor keeps the inode live after its one pathname is
        # removed. That expected transition changes only st_nlink from one to zero.
        if (current[:-1] != self._identity[:-1]
                or current[-1] not in (0, 1)):
            raise ValueError("Desktop-preview QMP socket pin changed")
        if required_nlink is not None and current[-1] != required_nlink:
            raise ValueError("Desktop-preview QMP socket link state is unsafe")
        return self._identity

    def fileno(self):
        self.identity()
        return self._descriptor

    def close(self):
        descriptor = self._descriptor
        self._descriptor = None
        self._identity = None
        if descriptor is None:
            return False
        try:
            os.close(descriptor)
        except OSError as error:
            raise ValueError("Desktop-preview QMP socket pin did not close") from error
        return True


def unlink_exact_qmp(path, directory_identity, uid, gid, pin):
    """Remove only the captured QEMU socket; absence after QEMU exit is valid."""
    if not isinstance(pin, _QmpSocketPin):
        raise ValueError("Desktop-preview QMP socket pin is invalid")
    expected = pin.identity()
    try:
        _socket_identity(path, directory_identity, uid, gid, expected)
    except FileNotFoundError:
        pin.identity(required_nlink=0)
        if path_identity(path.parent.lstat()) != directory_identity:
            raise ValueError("Desktop-preview QMP private directory changed")
        try:
            path.lstat()
        except FileNotFoundError:
            return False
        raise ValueError("Desktop-preview QMP path reappeared during cleanup")
    pin.identity(required_nlink=1)
    path.unlink()
    pin.identity(required_nlink=0)
    if path_identity(path.parent.lstat()) != directory_identity:
        raise ValueError("Desktop-preview QMP private directory changed")
    try:
        path.lstat()
    except FileNotFoundError:
        return True
    raise ValueError("Desktop-preview QMP path reappeared during cleanup")


def observe_guest_shutdown(child, qmp_path, directory_identity, qmp_pin, deadline,
                           check_outputs=lambda: None):
    """Observe the direct QEMU peer through QMP without issuing power controls."""
    startup_deadline = min(deadline, time.monotonic() + QMP_STARTUP_SECONDS)
    uid, gid = os.geteuid(), os.getegid()
    while True:
        if child.poll() is not None:
            raise RuntimeError("QEMU exited before its QMP socket was ready")
        try:
            socket_identity = qmp_pin.capture(
                qmp_path, directory_identity, uid, gid)
            break
        except FileNotFoundError:
            if time.monotonic() >= startup_deadline:
                raise TimeoutError("Desktop-preview QMP socket was not ready")
            check_outputs()
            time.sleep(0.05)
    events = []
    channel = None
    while channel is None:
        candidate = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        candidate.settimeout(min(2, max(0.01, startup_deadline - time.monotonic())))
        try:
            candidate.connect(str(qmp_path))
        except (ConnectionRefusedError, FileNotFoundError):
            candidate.close()
            if child.poll() is not None:
                raise RuntimeError("QEMU exited before QMP was connectable")
            if time.monotonic() >= startup_deadline:
                raise TimeoutError("Desktop-preview QMP was not connectable")
            time.sleep(0.05)
            continue
        channel = candidate
    with channel:
        if not hasattr(socket, "SO_PEERCRED"):
            raise ValueError("Desktop-preview QMP peer credentials are unavailable")
        peer = QMP_CREDENTIALS.unpack(channel.getsockopt(
            socket.SOL_SOCKET, socket.SO_PEERCRED, QMP_CREDENTIALS.size))
        if peer != (child.pid, uid, gid):
            raise ValueError("Desktop-preview QMP peer is not the launched QEMU")
        _socket_identity(qmp_path, directory_identity, uid, gid, socket_identity)
        reader = _QmpReader(channel)
        _validate_qmp_greeting(_next_qmp(reader, child, startup_deadline))
        _send_qmp(channel, reader, child, "qmp_capabilities",
                  "symbi-preview-capabilities", events, startup_deadline)
        _send_qmp(channel, reader, child, "cont", "symbi-preview-cont",
                  events, startup_deadline)
        accepted = None
        exit_deadline = deadline
        while True:
            check_outputs()
            if time.monotonic() >= exit_deadline:
                raise TimeoutError("Desktop-preview guest exceeded its eight-minute deadline")
            try:
                message = reader.read(exit_deadline)
            except EOFError:
                if accepted is None:
                    raise RuntimeError("QMP closed before guest poweroff") from None
                break
            if message is None:
                if child.poll() is not None:
                    if accepted is None:
                        raise RuntimeError("QEMU exited before guest poweroff")
                    break
                continue
            event = _validate_qmp_event(message)
            events.append(event)
            if event["event"] in FATAL_QMP_EVENTS or event["event"] == "SHUTDOWN":
                accepted = terminal_shutdown_evidence(events)
                exit_deadline = min(deadline, time.monotonic() + QMP_EXIT_GRACE_SECONDS)
        evidence = terminal_shutdown_evidence(events)
    remaining = max(0.01, exit_deadline - time.monotonic())
    try:
        returncode = child.wait(timeout=remaining)
    except subprocess.TimeoutExpired as error:
        raise TimeoutError("QEMU did not exit after guest poweroff") from error
    if returncode != 0:
        raise RuntimeError("QEMU exited unsuccessfully after guest poweroff")
    return evidence, socket_identity


def run(command, log, timeout):
    """Run one fixed command with a new, identity-bound bounded log."""
    log = Path(log)
    try:
        parent = log.parent.lstat()
    except OSError as error:
        raise ValueError("Desktop-preview command log parent is unavailable") from error
    if not stat.S_ISDIR(parent.st_mode):
        raise ValueError("Desktop-preview command log parent is unsafe")
    parent_identity = path_identity(parent)
    directory_flags = os.O_RDONLY | os.O_CLOEXEC | os.O_DIRECTORY | os.O_NOFOLLOW
    try:
        directory = os.open(log.parent, directory_flags)
    except OSError as error:
        raise ValueError("Desktop-preview command log parent is unsafe") from error
    try:
        try:
            opened_parent = os.fstat(directory)
            current_parent = log.parent.lstat()
        except OSError as error:
            raise ValueError("Desktop-preview command log parent changed") from error
        if (path_identity(opened_parent) != parent_identity
                or path_identity(current_parent) != parent_identity):
            raise ValueError("Desktop-preview command log parent changed")
        flags = (os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC
                 | os.O_NOFOLLOW)
        descriptor = os.open(log.name, flags, 0o600, dir_fd=directory)
        try:
            os.fchmod(descriptor, 0o600)
            created = os.fstat(descriptor)
            if (not stat.S_ISREG(created.st_mode) or created.st_nlink != 1
                    or created.st_size != 0 or stat.S_IMODE(created.st_mode) != 0o600
                    or created.st_uid != os.geteuid()
                    or created.st_gid != os.getegid()):
                raise ValueError("Desktop-preview command log was not created safely")
            log_identity = path_identity(created)
            with os.fdopen(descriptor, "wb", closefd=False) as stream:
                try:
                    subprocess.run(
                        command, stdin=subprocess.DEVNULL, stdout=stream,
                        stderr=subprocess.STDOUT, check=True, timeout=timeout,
                        env={
                            "PATH": "/usr/sbin:/usr/bin:/sbin:/bin",
                            "LANG": "C.UTF-8", "HOME": "/output",
                        },
                    )
                finally:
                    stream.flush()
                    try:
                        before = os.fstat(descriptor)
                        named = os.stat(
                            log.name, dir_fd=directory, follow_symlinks=False)
                        after = os.fstat(descriptor)
                        final_parent = log.parent.lstat()
                    except OSError as error:
                        raise ValueError("Desktop-preview command log changed") from error
                    if (path_identity(os.fstat(directory)) != parent_identity
                            or path_identity(final_parent) != parent_identity):
                        raise ValueError("Desktop-preview command log parent changed")
                    if (path_identity(before) != log_identity
                            or path_identity(named) != log_identity
                            or path_identity(after) != log_identity
                            or not stat.S_ISREG(after.st_mode) or after.st_nlink != 1
                            or not 0 <= after.st_size <= MAX_COMMAND_LOG_BYTES
                            or before.st_size != named.st_size
                            or named.st_size != after.st_size):
                        raise ValueError("Desktop-preview command log changed")
        finally:
            os.close(descriptor)
    finally:
        os.close(directory)


def main():
    if os.geteuid() != 10001 or not Path("/run/.containerenv").exists():
        raise SystemExit("Use only the unprivileged hosted desktop-preview producer")
    group = Path("/sys/fs/cgroup") / Path(
        Path("/proc/self/cgroup").read_text().strip().split("::", 1)[1]
    ).relative_to("/")
    limits = {name: (group / name).read_text().strip() for name in LIMITS}
    process = {
        key: value.strip() for key, value in (
            line.split(":", 1) for line in Path("/proc/self/status").read_text().splitlines()
            if ":" in line
        )
    }
    if (limits != LIMITS or process.get("CapEff") != "0000000000000000"
            or process.get("NoNewPrivs") != "1"
            or not os.statvfs("/").f_flag & os.ST_RDONLY
            or not os.statvfs("/inputs/atomic.raw").f_flag & os.ST_RDONLY
            or sorted(path.name for path in Path("/sys/class/net").iterdir()) != ["lo"]):
        raise ValueError("Desktop-preview producer isolation changed")
    inputs, output = Path("/inputs"), Path("/output")
    if output.is_symlink() or not output.is_dir() or any(output.iterdir()):
        raise ValueError("Desktop-preview producer needs a new empty output directory")
    expected = unique_json((inputs / "expected.json").read_bytes())
    source = validate_source_binding(expected.get("source_binding"))
    if (set(expected) != {
            "schema", "nonce", "username", "source_binding", "installed_raw_sha256",
            "oci_manifest_digest", "sddm_config_sha256",
    } or expected.get("schema") != 1
            or not exact_hex(expected.get("nonce"), 32)
            or not exact_hex(expected.get("installed_raw_sha256"), 64)
            or not isinstance(expected.get("oci_manifest_digest"), str)
            or not expected["oci_manifest_digest"].startswith("sha256:")
            or not exact_hex(expected["oci_manifest_digest"][7:], 64)
            or not exact_hex(expected.get("sddm_config_sha256"), 64)):
        raise ValueError("Desktop-preview expected input is incomplete")
    expected_sha256 = digest(inputs / "expected.json")
    raw = inputs / "atomic.raw"
    work, private, public = output / "work", output / "private", output / "public"
    private_identity = None
    qmp_path = private / "qmp.sock"
    stage = "source-intake"
    child = None
    qmp_pin = _QmpSocketPin()
    reporter_hashes = None
    writer_sha256 = None
    result = {
        "schema": 1, "preview_passed": False, "source_binding": source,
        "qualification": qualification_claims(), "scope": SCOPE,
        "guest_diagnostic": guest_diagnostic("not-applicable"),
    }
    try:
        bounded_regular(raw, VIRTUAL_DISK_BYTES)
        if (raw.stat().st_size != VIRTUAL_DISK_BYTES
                or digest(raw) != expected["installed_raw_sha256"]):
            raise ValueError("Installed preview disk changed")
        for name in (
                "contract.py", "p.service", "v.service", "provision.py", "verify.py",
                "guest_report.py"):
            bounded_regular(inputs / name, 256 * 1024)
        authority = bounded_regular(inputs / "xauthority", 4096)
        if (authority.st_uid != os.geteuid() or authority.st_gid != os.getegid()
                or stat.S_IMODE(authority.st_mode) != 0o600):
            raise ValueError("Desktop-preview Xauthority changed")
        reporter_hashes = {
            "provisioner": digest(inputs / "provision.py"),
            "verifier": digest(inputs / "verify.py"),
        }
        writer_sha256 = digest(inputs / "guest_report.py")
        for path in (work, private, public):
            path.mkdir(mode=0o700)
        (private / "runtime").mkdir(mode=0o700)
        private_identity = path_identity(private.lstat())
        if qmp_path.exists() or qmp_path.is_symlink():
            raise ValueError("Desktop-preview QMP path already exists")
        stage = "guest-preparation"
        run([
            "/usr/bin/qemu-img", "convert", "-f", "raw", "-O", "qcow2",
            str(raw), str(work / "preview.qcow2"),
        ], private / "convert.log", 1200)
        stage = "guest-boot"
        boot_started = time.monotonic()
        boot_deadline = boot_started + GUEST_BOOT_TIMEOUT_SECONDS
        result["guest_diagnostic"] = guest_diagnostic("absent")

        def check_guest_outputs():
            for path, maximum in (
                    (private / "qemu.log", 2 * 1024**2),
                    (private / "guest-serial.log", 4 * 1024**2),
                    (private / "guest-report.json", GUEST_REPORT_MAX_BYTES)):
                if path.exists() and path.stat().st_size > maximum:
                    raise ValueError("Desktop-preview guest output exceeded its bound")
            diagnostic = classify_guest_report_path(
                private / "guest-report.json", expected, reporter_hashes,
                expected_sha256, writer_sha256)
            result["guest_diagnostic"] = diagnostic
            if diagnostic["state"] == "validated-failure":
                raise GuestReportedFailure("Desktop-preview guest reported failure")

        with (private / "qemu.log").open("x") as log:
            previous_umask = os.umask(0o077)
            try:
                child = subprocess.Popen(
                    qemu_arguments(), stdin=subprocess.DEVNULL, stdout=log,
                    stderr=subprocess.STDOUT,
                    env=qemu_environment(os.environ.get("DISPLAY")),
                )
            finally:
                os.umask(previous_umask)
            shutdown, _ = observe_guest_shutdown(
                child, qmp_path, private_identity, qmp_pin, boot_deadline,
                check_guest_outputs,
            )
        boot_elapsed = time.monotonic() - boot_started
        if child.returncode != 0 or boot_elapsed >= GUEST_BOOT_TIMEOUT_SECONDS:
            raise RuntimeError("Desktop-preview QEMU did not shut down cleanly")
        unlink_exact_qmp(
            qmp_path, private_identity, os.geteuid(), os.getegid(),
            qmp_pin,
        )
        qmp_pin.close()
        stage = "guest-report"
        report_path = private / "guest-report.json"
        bounded_regular(report_path, GUEST_REPORT_MAX_BYTES)
        diagnostic = classify_guest_report_path(
            report_path, expected, reporter_hashes, expected_sha256, writer_sha256)
        result["guest_diagnostic"] = diagnostic
        if diagnostic["state"] == "validated-failure":
            raise GuestReportedFailure("Desktop-preview guest reported failure")
        if diagnostic["state"] != "validated-success":
            raise ValueError("Desktop-preview guest report was not validated success")
        report = unique_json(report_path.read_bytes())
        validate_guest_report(
            report, expected, reporter_hashes["verifier"], expected_sha256,
            writer_sha256,
        )
        stage = "artifact-compression"
        artifact_path = public / ARTIFACT_NAME
        run([
            "/usr/bin/qemu-img", "convert", "-f", "qcow2", "-O", "qcow2", "-c",
            str(work / "preview.qcow2"), str(artifact_path),
        ], private / "compress.log", 1200)
        stage = "artifact-check"
        run([
            "/usr/bin/qemu-img", "check", "-f", "qcow2", str(artifact_path),
        ], private / "check.log", 300)
        info = unique_json(subprocess.check_output(
            ["/usr/bin/qemu-img", "info", "--output=json", str(artifact_path)],
            text=False, timeout=30,
        ))
        bounded_regular(artifact_path, VIRTUAL_DISK_BYTES)
        if info.get("format") != "qcow2" or info.get("virtual-size") != VIRTUAL_DISK_BYTES:
            raise ValueError("Compressed desktop-preview qcow2 identity changed")
        artifact_path.chmod(0o644)
        artifact = {
            "name": ARTIFACT_NAME, "bytes": artifact_path.stat().st_size,
            "sha256": digest(artifact_path), "format": "qcow2",
            "virtual_bytes": VIRTUAL_DISK_BYTES,
        }
        result = {
            "schema": 1, "preview_passed": True, "guest_booted": True,
            "sddm_active": True, "hyprland_uid_1000": True,
            "source_binding": source, "qualification": qualification_claims(),
            "artifact": artifact, "guest_report_sha256": digest(report_path),
            "boot_elapsed_seconds": boot_elapsed,
            "guest_boot_timeout_seconds": GUEST_BOOT_TIMEOUT_SECONDS,
            "host_boot_budget_seconds": HOST_BOOT_BUDGET_SECONDS,
            "installed_raw_sha256": expected["installed_raw_sha256"],
            "oci_manifest_digest": expected["oci_manifest_digest"],
            "shutdown": shutdown, "scope": SCOPE,
            "guest_diagnostic": diagnostic,
        }
    except Exception as error:
        failure_class = canonical_failure_class(error)
        if (stage in {"guest-boot", "guest-report"}
                and reporter_hashes is not None and writer_sha256 is not None):
            try:
                result["guest_diagnostic"] = classify_guest_report_path(
                    private / "guest-report.json", expected, reporter_hashes,
                    expected_sha256, writer_sha256)
            except Exception:
                result["guest_diagnostic"] = guest_diagnostic("malformed")
        result.update({
            "failure_stage": stage,
            "failure_class": failure_class,
        })
        try:
            write_failure_checkpoint(output, build_failure_checkpoint(
                source, expected["nonce"], expected_sha256, stage, failure_class,
                result["guest_diagnostic"],
            ))
        except Exception:
            # A diagnostic must never replace the primary production failure.
            pass
        raise
    finally:
        if child is not None and child.poll() is None:
            child.terminate()
            try:
                child.wait(timeout=10)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait(timeout=10)
            result["preview_passed"] = False
        if (child is not None and child.poll() is not None
                and private_identity is not None and qmp_pin.active):
            try:
                unlink_exact_qmp(
                    qmp_path, private_identity, os.geteuid(), os.getegid(),
                    qmp_pin,
                )
            except (OSError, ValueError):
                result["preview_passed"] = False
        if qmp_pin.active:
            try:
                qmp_pin.close()
            except ValueError:
                result["preview_passed"] = False
        if work.exists() and not work.is_symlink():
            shutil.rmtree(work)
        final = {name: (group / name).read_text().strip()
                 for name in (*LIMITS, "memory.peak", "memory.events", "cpu.stat")}
        events = dict(line.split() for line in final["memory.events"].splitlines())
        result["limits"] = limits
        result["cgroup_final"] = final
        if (any(final[name] != value for name, value in LIMITS.items())
                or any(events.get(name) != "0" for name in ("oom", "oom_kill", "oom_group_kill"))):
            result["preview_passed"] = False
        (output / "result.json").write_text(json.dumps(result, sort_keys=True) + "\n")
    if result.get("preview_passed") is not True:
        raise RuntimeError("Desktop-preview production did not pass")


if __name__ == "__main__":
    main()
