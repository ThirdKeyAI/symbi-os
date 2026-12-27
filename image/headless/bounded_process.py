#!/usr/bin/env python3
"""Stream subprocess output into exact byte-capped evidence files."""
import hashlib
import os
from pathlib import Path
import re
import selectors
import signal
import stat
import subprocess
import time


class BoundedResult:
    def __init__(self, command, returncode, stdout_path, stderr_path, failure,
                 duration_ms, pid, stdout_limit, stderr_limit):
        self.command = command
        self.returncode = returncode
        self.stdout_path = stdout_path
        self.stderr_path = stderr_path
        self.failure = failure
        self.duration_ms = duration_ms
        self.pid = pid
        self.stdout_limit = stdout_limit
        self.stderr_limit = stderr_limit

    def _bytes(self, path, limit):
        if path.is_symlink() or not path.is_file() or path.stat().st_size > limit:
            raise ValueError("bounded process evidence changed")
        return path.read_bytes()

    def stdout_bytes(self):
        return self._bytes(self.stdout_path, self.stdout_limit)

    def stderr_bytes(self):
        return self._bytes(self.stderr_path, self.stderr_limit)

    def stdout_text(self):
        return self.stdout_bytes().decode("utf-8", errors="strict")

    def stderr_text(self):
        return self.stderr_bytes().decode("utf-8", errors="strict")

    @property
    def stdout(self):
        return self.stdout_text()

    @property
    def stderr(self):
        return self.stderr_text()

    def check_returncode(self):
        if self.failure is not None:
            raise ValueError("bounded command failed: " + self.failure)
        if self.returncode != 0:
            raise subprocess.CalledProcessError(self.returncode, self.command)

    def record(self):
        return {"command": self.command, "exit_code": self.returncode,
                "failure": self.failure, "duration_ms": self.duration_ms,
                "stdout_bytes": self.stdout_path.stat().st_size,
                "stdout_sha256": _digest(self.stdout_path),
                "stderr_bytes": self.stderr_path.stat().st_size,
                "stderr_sha256": _digest(self.stderr_path)}


def _digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def _kill_group(process):
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired as error:
        raise ValueError("killed process group did not terminate") from error


def _input(path, maximum):
    if path is None:
        return subprocess.DEVNULL, None
    value = Path(path)
    info = value.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_size > maximum
            or info.st_size == 0):
        raise ValueError("bounded command stdin must be a nonempty regular file")
    return value.open("rb"), value


def run_bounded(command, evidence, name, timeout, *, stdout_limit=2 * 1024**2,
                stderr_limit=2 * 1024**2, stdin_path=None,
                stdin_limit=128 * 1024, env=None):
    """Run one process group and kill it on the first timeout or byte excess."""
    if (not isinstance(command, list) or not command
            or any(type(item) is not str or not item for item in command)
            or not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,63}", name)
            or type(timeout) not in (int, float) or not 0 < timeout <= 1800
            or type(stdout_limit) is not int or not 0 <= stdout_limit <= 16 * 1024**2
            or type(stderr_limit) is not int or not 0 <= stderr_limit <= 16 * 1024**2):
        raise ValueError("invalid bounded command contract")
    output = Path(evidence)
    if output.is_symlink() or not output.is_dir():
        raise ValueError("bounded evidence directory must be direct")
    stdout_path = output / (name + "-stdout.log")
    stderr_path = output / (name + "-stderr.log")
    if any(path.exists() or path.is_symlink() for path in (stdout_path, stderr_path)):
        raise ValueError("bounded evidence output must start absent")
    stdin, opened_input = _input(stdin_path, stdin_limit)
    started = time.monotonic()
    failure = None
    process = None
    try:
        with stdout_path.open("xb", buffering=0) as stdout_file, \
                stderr_path.open("xb", buffering=0) as stderr_file:
            stdout_path.chmod(0o600)
            stderr_path.chmod(0o600)
            process = subprocess.Popen(command, stdin=stdin, stdout=subprocess.PIPE,
                                       stderr=subprocess.PIPE, env=env,
                                       start_new_session=True, close_fds=True)
            streams = {process.stdout: (stdout_file, stdout_limit, "stdout"),
                       process.stderr: (stderr_file, stderr_limit, "stderr")}
            counts = {"stdout": 0, "stderr": 0}
            selector = selectors.DefaultSelector()
            try:
                for stream in streams:
                    os.set_blocking(stream.fileno(), False)
                    selector.register(stream, selectors.EVENT_READ)
                deadline = started + timeout
                while selector.get_map():
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        failure = "timeout"
                        _kill_group(process)
                        break
                    events = selector.select(min(remaining, 0.25))
                    for key, _ in events:
                        stream = key.fileobj
                        destination, limit, label = streams[stream]
                        try:
                            chunk = os.read(stream.fileno(), 65536)
                        except BlockingIOError:
                            continue
                        if not chunk:
                            selector.unregister(stream)
                            stream.close()
                            continue
                        remaining_bytes = limit - counts[label]
                        if len(chunk) > remaining_bytes:
                            if remaining_bytes:
                                destination.write(chunk[:remaining_bytes])
                                counts[label] += remaining_bytes
                            failure = label + "-limit"
                            _kill_group(process)
                            break
                        destination.write(chunk)
                        counts[label] += len(chunk)
                    if failure is not None:
                        break
            except BaseException:
                if process.poll() is None:
                    _kill_group(process)
                raise
            finally:
                selector.close()
                for stream in streams:
                    if not stream.closed:
                        stream.close()
            if process.poll() is None:
                try:
                    process.wait(timeout=max(0.1, deadline - time.monotonic()))
                except subprocess.TimeoutExpired:
                    failure = failure or "timeout"
                    _kill_group(process)
    finally:
        if opened_input is not None:
            stdin.close()
    if process is None:
        raise ValueError("bounded process did not start")
    return BoundedResult(command, process.returncode, stdout_path, stderr_path,
                         failure, int((time.monotonic() - started) * 1000),
                         process.pid, stdout_limit, stderr_limit)
