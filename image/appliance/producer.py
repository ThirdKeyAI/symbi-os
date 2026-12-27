"""Convert one installed raw disk into a provisioned compressed qcow2."""
import json
import os
from pathlib import Path
import shutil
import socket
import stat
import subprocess
import threading
import time

try:
    from .contract import (APPLIANCE_CONTAINER_LIMITS, ARTIFACT_NAME,
                           FAILURE_STATUS_SENTINELS, FIRST_BOOT_TIMEOUT_SECONDS,
                           GUEST_LIFECYCLE_BUFFER_BYTES,
                           GUEST_FAILURE_STATUS_SENTINELS, SCOPE,
                           PRODUCER_LIFECYCLE_STATES,
                           PRODUCER_INITIALIZATION_FAILURE_TYPES,
                           PRODUCER_INITIALIZATION_PHASES,
                           VIRTUAL_DISK_BYTES, failure_record,
                           failure_status_sentinels,
                           provision_qemu_arguments, sha256, unique_json,
                           validate_guest_report, validate_lifecycle_capture,
                           validate_source_binding)
except ImportError:  # Copied as a standalone hosted-container program.
    from contract import (APPLIANCE_CONTAINER_LIMITS, ARTIFACT_NAME,
                          FAILURE_STATUS_SENTINELS, FIRST_BOOT_TIMEOUT_SECONDS,
                          GUEST_LIFECYCLE_BUFFER_BYTES,
                          GUEST_FAILURE_STATUS_SENTINELS, SCOPE,
                          PRODUCER_LIFECYCLE_STATES,
                          PRODUCER_INITIALIZATION_FAILURE_TYPES,
                          PRODUCER_INITIALIZATION_PHASES,
                          VIRTUAL_DISK_BYTES, failure_record,
                          failure_status_sentinels,
                          provision_qemu_arguments, sha256, unique_json,
                          validate_guest_report, validate_lifecycle_capture,
                          validate_source_binding)


def bounded(path, maximum):
    if path.exists() and (path.is_symlink() or not path.is_file() or path.stat().st_size > maximum):
        raise ValueError("Appliance output exceeded its bound: " + path.name)


def empty_lifecycle_capture():
    return {
        "connected": False, "bytes": 0, "overflow": False,
        "reader_error": False,
    }


class BoundedLifecycleCapture:
    """Drain one guest socket into a fixed in-memory prefix, discarding overflow."""

    def __init__(self, path, maximum):
        if (not isinstance(path, Path) or not path.is_absolute()
                or type(maximum) is not int or maximum <= 0):
            raise ValueError("Invalid lifecycle capture boundary")
        self.path = path
        self.maximum = maximum
        self._buffer = bytearray()
        self._connected = False
        self._overflow = False
        self._reader_error = False
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._listener = None
        self._connection = None
        self._thread = None
        self._socket_identity = None

    def start(self):
        if self._thread is not None or self.path.exists() or self.path.is_symlink():
            raise ValueError("Lifecycle capture path is not new")
        parent = self.path.parent.lstat()
        if (self.path.parent.is_symlink() or not stat.S_ISDIR(parent.st_mode)
                or parent.st_uid != os.geteuid()
                or stat.S_IMODE(parent.st_mode) != 0o700):
            raise ValueError("Lifecycle capture parent is unsafe")
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            listener.bind(os.fspath(self.path))
            info = self.path.lstat()
            if (self.path.is_symlink() or not stat.S_ISSOCK(info.st_mode)
                    or info.st_uid != os.geteuid() or info.st_nlink != 1):
                raise ValueError("Lifecycle capture socket is unsafe")
            self._socket_identity = (info.st_dev, info.st_ino)
            listener.listen(1)
            listener.settimeout(0.1)
            self._listener = listener
            self._thread = threading.Thread(
                target=self._drain, name="appliance-lifecycle-reader",
                daemon=True,
            )
            self._thread.start()
        except Exception:
            listener.close()
            self._listener = None
            self._thread = None
            self._remove_socket()
            raise

    def _drain(self):
        connection = None
        try:
            while not self._stop.is_set():
                try:
                    connection, _ = self._listener.accept()
                    break
                except TimeoutError:
                    continue
            if connection is None:
                return
            with self._lock:
                self._connected = True
                self._connection = connection
            connection.settimeout(0.1)
            while True:
                try:
                    raw = connection.recv(4096)
                except TimeoutError:
                    if self._stop.is_set():
                        break
                    continue
                if not raw:
                    break
                with self._lock:
                    remaining = self.maximum - len(self._buffer)
                    if remaining > 0:
                        self._buffer.extend(raw[:remaining])
                    if len(raw) > remaining:
                        self._overflow = True
        except Exception:
            if not self._stop.is_set():
                with self._lock:
                    self._reader_error = True
        finally:
            if connection is not None:
                try:
                    connection.close()
                except OSError:
                    pass
            with self._lock:
                self._connection = None

    def _remove_socket(self):
        try:
            info = self.path.lstat()
        except OSError:
            return
        if (self._socket_identity is not None
                and stat.S_ISSOCK(info.st_mode)
                and (info.st_dev, info.st_ino) == self._socket_identity):
            try:
                self.path.unlink()
            except OSError:
                pass

    def finish(self):
        self._stop.set()
        if self._listener is not None:
            try:
                self._listener.close()
            except OSError:
                pass
        if self._thread is not None:
            self._thread.join(timeout=2)
            if self._thread.is_alive():
                with self._lock:
                    connection = self._connection
                    self._reader_error = True
                if connection is not None:
                    try:
                        connection.shutdown(socket.SHUT_RDWR)
                    except OSError:
                        pass
                self._thread.join(timeout=1)
            if self._thread.is_alive():
                with self._lock:
                    self._reader_error = True
        self._remove_socket()
        with self._lock:
            raw = bytes(self._buffer)
            summary = {
                "connected": self._connected, "bytes": len(raw),
                "overflow": self._overflow, "reader_error": self._reader_error,
            }
        return raw, summary


def load_guest_report(path):
    """Read the final bounded report without turning its absence into a JSON error."""
    if (not path.exists() or path.is_symlink() or not path.is_file()
            or not 0 < path.stat().st_size <= 128*1024):
        raise RuntimeError("Graphical fixture guest emitted no bounded guest report")
    return unique_json(path.read_bytes())


def producer_failure_status(phase, error, child):
    """Return bounded process state without retaining exception text or arguments."""
    qemu_exit = child.returncode if child is not None else None
    if type(qemu_exit) is not int or not -255 <= qemu_exit <= 255:
        qemu_exit = None
    failed_phase = phase
    exit_code = None
    timeout = None
    if isinstance(error, subprocess.TimeoutExpired):
        kind = "subprocess-timeout"
        timeout = error.timeout if type(error.timeout) in {int, float} else None
    elif isinstance(error, TimeoutError):
        kind = "controller-timeout"
        timeout = FIRST_BOOT_TIMEOUT_SECONDS
    elif isinstance(error, subprocess.CalledProcessError):
        kind = "subprocess-exit"
        exit_code = error.returncode
    elif phase == "first-boot" and qemu_exit not in {None, 0}:
        kind = "qemu-exit"
        exit_code = qemu_exit
    else:
        kind = "exception"
        if phase == "first-boot" and qemu_exit == 0:
            failed_phase = "guest-report"
    if type(exit_code) is not int or not -255 <= exit_code <= 255:
        exit_code = None
    if type(timeout) not in {int, float} or not 0 < timeout <= FIRST_BOOT_TIMEOUT_SECONDS:
        timeout = None
    return {
        "phase": failed_phase, "kind": kind, "exit_code": exit_code,
        "timeout_seconds": timeout, "qemu_exit_code": qemu_exit,
    }


def emit_status_sentinel(sentinel):
    """Emit one fixed parent-visible marker without exception or guest content."""
    if sentinel not in FAILURE_STATUS_SENTINELS:
        return False
    raw = ("SYMBI_APPLIANCE_STATUS:" + sentinel + "\n").encode("ascii")
    written = 0
    try:
        while written < len(raw):
            count = os.write(2, raw[written:])
            if count <= 0:
                return False
            written += count
    except OSError:
        return False
    return True


def emit_progress(outcome, operation, kind=None):
    """Construct and emit one reviewed producer-operation marker."""
    if outcome == "failure":
        sentinel = f"producer-operation-failure:{operation}:{kind}"
    elif kind is None:
        sentinel = f"producer-operation-{outcome}:{operation}"
    else:
        return False
    return emit_status_sentinel(sentinel)


def lifecycle_failure_state(summary):
    """Reduce the bounded reader summary to one fixed content-free state."""
    if not validate_lifecycle_capture(summary):
        raise ValueError("Invalid appliance lifecycle capture summary")
    if summary["reader_error"]:
        state = "reader-error"
    elif summary["overflow"]:
        state = "overflow"
    elif summary["bytes"] > 0:
        state = "connected-data"
    elif summary["connected"]:
        state = "connected-empty"
    else:
        state = "disconnected"
    if state not in PRODUCER_LIFECYCLE_STATES:
        raise ValueError("Unknown appliance lifecycle capture state")
    return state


def emit_lifecycle_failure_state(summary):
    """Emit only the allowlisted state, never captured bytes or their count."""
    state = lifecycle_failure_state(summary)
    return emit_status_sentinel("producer-lifecycle-state:" + state)


def replay_guest_progress_bytes(raw):
    """Forward only exact guest markers from one already bounded byte buffer."""
    if not isinstance(raw, bytes):
        return ()
    sentinels = tuple(
        sentinel for sentinel in failure_status_sentinels(raw)
        if sentinel in GUEST_FAILURE_STATUS_SENTINELS
    )
    for sentinel in sentinels:
        emit_status_sentinel(sentinel)
    return sentinels


def replay_guest_progress(path, maximum=4 * 1024**2):
    """Forward only exact guest markers after QEMU has stopped writing its log."""
    if type(maximum) is not int or maximum <= 0:
        return ()
    try:
        before = path.lstat()
        if (path.is_symlink() or not stat.S_ISREG(before.st_mode)
                or before.st_nlink != 1 or not 0 < before.st_size <= maximum):
            return ()
        raw = path.read_bytes()
        after = path.lstat()
        if (len(raw) != before.st_size
                or (after.st_dev, after.st_ino, after.st_size,
                    after.st_mtime_ns, after.st_ctime_ns)
                != (before.st_dev, before.st_ino, before.st_size,
                    before.st_mtime_ns, before.st_ctime_ns)):
            return ()
    except OSError:
        return ()
    return replay_guest_progress_bytes(raw)


def producer_failure_progress(operation, phase, error, child):
    """Classify a producer failure and emit only its fixed allowlisted identity."""
    status = producer_failure_status(phase, error, child)
    if status["phase"] == "guest-report":
        operation = "guest-report"
    emit_progress("failure", operation, status["kind"])
    return status


def _write_initialization_failure(output, phase, error):
    """Write one fixed early-failure marker without retaining exception content."""
    failure_type = type(error).__name__
    if failure_type not in PRODUCER_INITIALIZATION_FAILURE_TYPES:
        failure_type = "Exception"
    if phase not in PRODUCER_INITIALIZATION_PHASES:
        return False
    raw = (json.dumps({
        "schema": 1, "phase": phase, "failure_type": failure_type,
    }, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")
    directory = descriptor = None
    created = False
    name = "initialization-failure.json"
    try:
        parent = output.lstat()
        if output.is_symlink() or not stat.S_ISDIR(parent.st_mode):
            return False
        directory = os.open(
            output, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW,
        )
        opened = os.fstat(directory)
        if ((opened.st_dev, opened.st_ino) != (parent.st_dev, parent.st_ino)
                or not stat.S_ISDIR(opened.st_mode)
                or stat.S_IMODE(opened.st_mode) != 0o700
                or opened.st_uid != os.geteuid() or opened.st_gid != os.getegid()
                or os.listdir(directory)):
            return False
        descriptor = os.open(
            name,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | os.O_NOFOLLOW,
            0o600,
            dir_fd=directory,
        )
        created = True
        written = 0
        while written < len(raw):
            count = os.write(descriptor, raw[written:])
            if count <= 0:
                raise OSError("Early appliance diagnostic write did not progress")
            written += count
        os.fsync(descriptor)
        info = os.fstat(descriptor)
        if (not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o600
                or info.st_uid != os.geteuid() or info.st_gid != os.getegid()
                or info.st_nlink != 1 or info.st_size != len(raw)):
            raise ValueError("Invalid early appliance diagnostic")
        os.fsync(directory)
        return True
    except (OSError, ValueError):
        if created and directory is not None:
            try:
                os.unlink(name, dir_fd=directory)
            except OSError:
                pass
        return False
    finally:
        if descriptor is not None:
            try:
                os.close(descriptor)
            except OSError:
                pass
        if directory is not None:
            try:
                os.close(directory)
            except OSError:
                pass


def _initialize_producer():
    """Apply every early guard and leave only a fixed diagnostic on failure."""
    inputs, output = Path("/inputs"), Path("/output")
    phase = "identity"
    try:
        if os.geteuid() != 10001 or not Path("/run/.containerenv").exists():
            raise ValueError("Use only the unprivileged hosted appliance container")
        phase = "cgroup-path"
        group = Path("/sys/fs/cgroup") / Path(
            Path("/proc/self/cgroup").read_text().strip().split("::", 1)[1]
        ).relative_to("/")
        phase = "resource-limits"
        limits = {name: (group / name).read_text().strip()
                  for name in ("memory.max", "memory.swap.max", "cpu.max", "pids.max")}
        if limits != APPLIANCE_CONTAINER_LIMITS:
            raise ValueError("Appliance producer resource limits changed")
        phase = "process-isolation"
        process = {
            key: value.strip()
            for key, value in (
                line.split(":", 1)
                for line in Path("/proc/self/status").read_text().splitlines()
                if ":" in line
            )
        }
        if (process.get("CapEff") != "0000000000000000"
                or process.get("NoNewPrivs") != "1"):
            raise ValueError("Appliance producer process isolation changed")
        phase = "mount-isolation"
        if (not os.statvfs("/").f_flag & os.ST_RDONLY
                or not os.statvfs("/inputs/atomic.raw").f_flag & os.ST_RDONLY):
            raise ValueError("Appliance producer mount isolation changed")
        phase = "network-isolation"
        if sorted(path.name for path in Path("/sys/class/net").iterdir()) != ["lo"]:
            raise ValueError("Appliance producer network isolation changed")
        phase = "source-input"
        expected = unique_json((inputs / "expected.json").read_bytes())
        source = validate_source_binding(expected.get("source_binding"))
        return group, limits, inputs, output, expected, source
    except Exception as error:
        try:
            _write_initialization_failure(output, phase, error)
        except Exception:
            # Diagnostic creation is best-effort and must never replace the
            # original identity, isolation, or source-validation failure.
            pass
        raise


def await_first_boot_report(child, start, evidence):
    """Accept a report only after one timely, clean, success-triggered QEMU exit."""
    while child.poll() is None:
        for name, maximum in (("provision-qemu.log", 2*1024**2),
                              ("provision-serial.log", 4*1024**2),
                              ("guest-report.json", 128*1024)):
            bounded(evidence / name, maximum)
        if time.monotonic() - start >= FIRST_BOOT_TIMEOUT_SECONDS:
            raise TimeoutError("Graphical fixture boot did not finish in 20 minutes")
        time.sleep(0.5)
    elapsed = time.monotonic() - start
    if elapsed >= FIRST_BOOT_TIMEOUT_SECONDS:
        raise TimeoutError("Graphical fixture boot did not finish in 20 minutes")
    if child.returncode != 0:
        raise RuntimeError("Graphical fixture QEMU failed")
    return elapsed, load_guest_report(evidence / "guest-report.json")


def main():
    group, limits, inputs, output, expected, source = _initialize_producer()
    result = failure_record(source, "producer-incomplete")
    lifecycle_summary = empty_lifecycle_capture()
    result.update({
        "limits": limits, "command": provision_qemu_arguments(),
        "lifecycle_capture": lifecycle_summary,
    })
    child = None
    lifecycle = None
    lifecycle_raw = b""
    phase = "initialization"
    operation = "initialization"
    work, evidence, public = output / "work", output / "evidence", output / "public"
    try:
        if output.is_symlink() or not output.is_dir() or any(output.iterdir()):
            raise ValueError("Appliance producer requires a new empty output directory")
        for path in (work, evidence, public):
            path.mkdir(mode=0o700)
        phase = "input-validation"
        operation = phase
        emit_progress("start", operation)
        raw = inputs / "atomic.raw"
        if (raw.is_symlink() or not raw.is_file() or raw.stat().st_size != VIRTUAL_DISK_BYTES
                or sha256(raw) != source["installed_raw_sha256"]):
            raise ValueError("Installed raw disk differs from its source binding")
        for name in ("contract.py", "p.service", "v.service", "provision.py", "verify.py", "expected.json"):
            path = inputs / name
            if path.is_symlink() or not path.is_file() or not 0 < path.stat().st_size <= 256*1024:
                raise ValueError("Missing bounded appliance fixture input: " + name)
        result["qemu_version"] = subprocess.check_output(
            ["/usr/bin/qemu-system-x86_64", "--version"], text=True, timeout=15)
        result["tools"] = {name: sha256(Path("/usr/bin") / name)
                           for name in ("qemu-system-x86_64", "qemu-img")}
        emit_progress("complete", operation)
        phase = "raw-conversion"
        operation = phase
        emit_progress("start", operation)
        with (evidence / "convert-raw.log").open("x") as log:
            subprocess.run(["/usr/bin/qemu-img", "convert", "-f", "raw", "-O", "qcow2",
                            str(raw), str(work / "provisioned.qcow2")],
                           stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT,
                           check=True, timeout=1200)
        emit_progress("complete", operation)
        command = provision_qemu_arguments()
        start = time.monotonic()
        phase = "first-boot"
        operation = phase
        emit_progress("start", operation)
        lifecycle = BoundedLifecycleCapture(
            work / "guest-lifecycle.sock", GUEST_LIFECYCLE_BUFFER_BYTES,
        )
        lifecycle.start()
        with (evidence / "provision-qemu.log").open("x") as log:
            child = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=log,
                                     stderr=subprocess.STDOUT,
                                     env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8",
                                          "HOME": "/output"})
            elapsed, report = await_first_boot_report(child, start, evidence)
        lifecycle_raw, lifecycle_summary = lifecycle.finish()
        lifecycle = None
        emit_progress("complete", operation)
        result["provision_exit_code"] = child.returncode
        result["provision_elapsed_seconds"] = elapsed
        operation = "guest-report"
        emit_progress("start", operation)
        report_path = evidence / "guest-report.json"
        validate_guest_report(report, expected, sha256(inputs / "verify.py"),
                              sha256(inputs / "expected.json"))
        if report.get("autologin_sha256") != expected.get("sddm_config_sha256"):
            raise ValueError("Development-only SDDM configuration changed")
        emit_progress("complete", operation)
        artifact_path = public / ARTIFACT_NAME
        phase = "artifact-compression"
        operation = phase
        emit_progress("start", operation)
        with (evidence / "compress-qcow2.log").open("x") as log:
            subprocess.run(["/usr/bin/qemu-img", "convert", "-f", "qcow2", "-O", "qcow2", "-c",
                            str(work / "provisioned.qcow2"), str(artifact_path)],
                           stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT,
                           check=True, timeout=1200)
            emit_progress("complete", operation)
            operation = "artifact-check"
            emit_progress("start", operation)
            subprocess.run(["/usr/bin/qemu-img", "check", "-f", "qcow2", str(artifact_path)],
                           stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT,
                           check=True, timeout=300)
        emit_progress("complete", operation)
        phase = "artifact-validation"
        operation = phase
        emit_progress("start", operation)
        info = json.loads(subprocess.check_output(
            ["/usr/bin/qemu-img", "info", "--output=json", str(artifact_path)],
            timeout=30, text=True))
        if (info.get("format") != "qcow2" or info.get("virtual-size") != VIRTUAL_DISK_BYTES
                or artifact_path.is_symlink() or not artifact_path.is_file()
                or not 0 < artifact_path.stat().st_size <= VIRTUAL_DISK_BYTES):
            raise ValueError("Compressed qcow2 identity changed")
        artifact = {
            "name": ARTIFACT_NAME, "bytes": artifact_path.stat().st_size,
            "sha256": sha256(artifact_path), "format": "qcow2",
            "compression": "qcow2-zlib-clusters", "virtual_bytes": VIRTUAL_DISK_BYTES,
        }
        emit_progress("complete", operation)
        result = {
            "schema": 1, "passed": True, "guest_booted": True,
            "graphical_desktop_observed": True, "artifact_retained": True,
            "independent_reboot_passed": False, "os_qualified": False,
            "release_qualified": False, "signature_qualified": False,
            "source_binding": source, "artifact": artifact,
            "guest_report_sha256": sha256(report_path), "limits": limits,
            "command": command, "qemu_version": result["qemu_version"],
            "tools": result["tools"], "scope": SCOPE,
            "lifecycle_capture": lifecycle_summary,
        }
    except Exception as error:
        result = failure_record(source, type(error).__name__ + ": " + str(error)) | {
            "limits": limits,
            "lifecycle_capture": lifecycle_summary,
            "producer_status": producer_failure_progress(
                operation, phase, error, child),
        }
        raise
    finally:
        if child is not None and child.poll() is None:
            child.terminate()
            try:
                child.wait(timeout=10)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait(timeout=10)
            result.update({"passed": False, "guest_booted": False,
                           "graphical_desktop_observed": False, "artifact_retained": False})
        if lifecycle is not None:
            lifecycle_raw, lifecycle_summary = lifecycle.finish()
            if phase == "first-boot" and result.get("passed") is not True:
                try:
                    emit_lifecycle_failure_state(lifecycle_summary)
                except (TypeError, ValueError):
                    # A diagnostic must never replace the original boot failure.
                    pass
        result["lifecycle_capture"] = lifecycle_summary
        if result.get("passed") is not True:
            replay_guest_progress_bytes(lifecycle_raw)
            replay_guest_progress(evidence / "provision-serial.log")
        if work.exists() and not work.is_symlink():
            shutil.rmtree(work)
        result["cgroup_final"] = {name: (group / name).read_text().strip()
                                  for name in (*limits, "memory.peak", "memory.events", "cpu.stat")}
        events = dict(line.split() for line in result["cgroup_final"]["memory.events"].splitlines())
        if any(events.get(name) != "0" for name in ("oom", "oom_kill", "oom_group_kill")):
            result.update({"passed": False, "guest_booted": False,
                           "graphical_desktop_observed": False, "artifact_retained": False})
        (output / "result.json").write_text(json.dumps(result, indent=2) + "\n")
    if not result["passed"]:
        raise RuntimeError("Interactive appliance production did not pass")


if __name__ == "__main__":
    main()
