"""Provision, observe, compress, and hash one offline desktop preview."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import time

try:
    from .contract import (
        ARTIFACT_NAME, GUEST_BOOT_TIMEOUT_SECONDS, HOST_BOOT_BUDGET_SECONDS,
        SCOPE, VIRTUAL_DISK_BYTES, exact_hex, qemu_arguments,
        qualification_claims, unique_json, validate_guest_report,
        validate_source_binding,
    )
except ImportError:
    from contract import (
        ARTIFACT_NAME, GUEST_BOOT_TIMEOUT_SECONDS, HOST_BOOT_BUDGET_SECONDS,
        SCOPE, VIRTUAL_DISK_BYTES, exact_hex, qemu_arguments,
        qualification_claims, unique_json, validate_guest_report,
        validate_source_binding,
    )


LIMITS = {
    "memory.max": str(4 * 1024**3), "memory.swap.max": "0",
    "cpu.max": "200000 100000", "pids.max": "64",
}


def digest(path):
    with Path(path).open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def bounded_regular(path, maximum):
    info = path.lstat()
    if (path.is_symlink() or not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
            or not 0 < info.st_size <= maximum):
        raise ValueError("Desktop-preview input or output is not a bounded regular file")
    return info


def run(command, log, timeout):
    with log.open("x") as stream:
        subprocess.run(
            command, stdin=subprocess.DEVNULL, stdout=stream,
            stderr=subprocess.STDOUT, check=True, timeout=timeout,
            env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C.UTF-8",
                 "HOME": "/output"},
        )
    bounded_regular(log, 4 * 1024**2)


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
    raw = inputs / "atomic.raw"
    bounded_regular(raw, VIRTUAL_DISK_BYTES)
    if raw.stat().st_size != VIRTUAL_DISK_BYTES or digest(raw) != expected["installed_raw_sha256"]:
        raise ValueError("Installed preview disk changed")
    for name in ("contract.py", "p.service", "v.service", "provision.py", "verify.py"):
        bounded_regular(inputs / name, 256 * 1024)
    work, private, public = output / "work", output / "private", output / "public"
    for path in (work, private, public):
        path.mkdir(mode=0o700)
    stage = "guest-preparation"
    child = None
    result = {
        "schema": 1, "preview_passed": False, "source_binding": source,
        "qualification": qualification_claims(), "scope": SCOPE,
    }
    try:
        run([
            "/usr/bin/qemu-img", "convert", "-f", "raw", "-O", "qcow2",
            str(raw), str(work / "preview.qcow2"),
        ], private / "convert.log", 1200)
        stage = "guest-boot"
        boot_started = time.monotonic()
        with (private / "qemu.log").open("x") as log:
            child = subprocess.Popen(
                qemu_arguments(), stdin=subprocess.DEVNULL, stdout=log,
                stderr=subprocess.STDOUT,
                env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C.UTF-8",
                     "HOME": "/output"},
            )
            while child.poll() is None:
                for path, maximum in (
                    (private / "qemu.log", 2 * 1024**2),
                    (private / "guest-serial.log", 4 * 1024**2),
                    (private / "guest-report.json", 64 * 1024),
                ):
                    if path.exists() and path.stat().st_size > maximum:
                        raise ValueError("Desktop-preview guest output exceeded its bound")
                if time.monotonic() - boot_started >= GUEST_BOOT_TIMEOUT_SECONDS:
                    raise TimeoutError("Desktop-preview guest exceeded its eight-minute deadline")
                time.sleep(0.5)
        boot_elapsed = time.monotonic() - boot_started
        if child.returncode != 0 or boot_elapsed >= GUEST_BOOT_TIMEOUT_SECONDS:
            raise RuntimeError("Desktop-preview QEMU did not shut down cleanly")
        stage = "guest-report"
        report_path = private / "guest-report.json"
        bounded_regular(report_path, 64 * 1024)
        report = unique_json(report_path.read_bytes())
        validate_guest_report(
            report, expected, digest(inputs / "verify.py"), digest(inputs / "expected.json"),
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
            "oci_manifest_digest": expected["oci_manifest_digest"], "scope": SCOPE,
        }
    except Exception as error:
        result.update({
            "failure_stage": stage,
            "failure_class": type(error).__name__,
        })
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
