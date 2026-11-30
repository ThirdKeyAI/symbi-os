"""Convert one installed raw disk into a provisioned compressed qcow2."""
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import time

try:
    from .contract import (APPLIANCE_CONTAINER_LIMITS, ARTIFACT_NAME,
                           FAILURE_STATUS_SENTINELS, FIRST_BOOT_TIMEOUT_SECONDS,
                           GUEST_FAILURE_STATUS_SENTINELS, SCOPE,
                           PRODUCER_INITIALIZATION_FAILURE_TYPES,
                           PRODUCER_INITIALIZATION_PHASES,
                           VIRTUAL_DISK_BYTES, failure_record,
                           failure_status_sentinels,
                           provision_qemu_arguments, sha256, unique_json,
                           validate_guest_report, validate_source_binding)
except ImportError:  # Copied as a standalone hosted-container program.
    from contract import (APPLIANCE_CONTAINER_LIMITS, ARTIFACT_NAME,
                          FAILURE_STATUS_SENTINELS, FIRST_BOOT_TIMEOUT_SECONDS,
                          GUEST_FAILURE_STATUS_SENTINELS, SCOPE,
                          PRODUCER_INITIALIZATION_FAILURE_TYPES,
                          PRODUCER_INITIALIZATION_PHASES,
                          VIRTUAL_DISK_BYTES, failure_record,
                          failure_status_sentinels,
                          provision_qemu_arguments, sha256, unique_json,
                          validate_guest_report, validate_source_binding)


def bounded(path, maximum):
    if path.exists() and (path.is_symlink() or not path.is_file() or path.stat().st_size > maximum):
        raise ValueError("Appliance output exceeded its bound: " + path.name)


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


def replay_guest_progress(path):
    """Forward only exact guest markers after QEMU has stopped writing its log."""
    try:
        before = path.lstat()
        if (path.is_symlink() or not stat.S_ISREG(before.st_mode)
                or before.st_nlink != 1 or not 0 < before.st_size <= 4 * 1024**2):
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
    sentinels = tuple(
        sentinel for sentinel in failure_status_sentinels(raw)
        if sentinel in GUEST_FAILURE_STATUS_SENTINELS
    )
    for sentinel in sentinels:
        emit_status_sentinel(sentinel)
    return sentinels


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
    result.update({"limits": limits, "command": provision_qemu_arguments()})
    child = None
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
        with (evidence / "provision-qemu.log").open("x") as log:
            child = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=log,
                                     stderr=subprocess.STDOUT,
                                     env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8",
                                          "HOME": "/output"})
            elapsed, report = await_first_boot_report(child, start, evidence)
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
        }
    except Exception as error:
        result = failure_record(source, type(error).__name__ + ": " + str(error)) | {
            "limits": limits,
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
        if result.get("passed") is not True:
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
