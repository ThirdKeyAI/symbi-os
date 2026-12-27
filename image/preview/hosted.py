"""Hosted integration and compact receipt finalization for the desktop preview."""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import socket
import stat
import subprocess
import sys

from image.boot.inputs import require_desktop_image
from image.atomic.contract import publish_controller_inputs
from image.preview.contract import (
    ARTIFACT_NAME, FAILURE_CHECKPOINT_NAME, FAILURE_CLASSES, FAILURE_STAGES,
    GUEST_BOOT_TIMEOUT_SECONDS, HOST_BOOT_BUDGET_SECONDS,
    PRODUCER_TIMEOUT_SECONDS, SCOPE, SDDM_CONFIGURATION, VIRTUAL_DISK_BYTES,
    build_failure_receipt, build_success_receipt, guest_diagnostic,
    qualification_claims, unique_json, validate_artifact,
    validate_receipt, validate_failure_checkpoint, validate_shutdown_evidence,
    validate_source_binding,
)
from image.preview.producer import LIMITS
from image.toolchain.reuse import digest


PRODUCER_NAME = "symbi-desktop-preview-producer"
SAFE_FAILURE = ".cache/desktop-preview-safe-failure.json"
ARTIFACT_DIRECTORY = ".cache/desktop-preview-artifact"
EVIDENCE_DIRECTORY = ".cache/desktop-preview-evidence"
ATOMIC_FAILURE_OPERATIONS = {
    "load-image": (0, "image-load"),
    "inspect-image": (0, "image-load"),
    "sign-source": (0, "source-authentication"),
    "install": (0, "installation"),
    "disk-loops-after-install": (0, "installation"),
    "desktop-preview-producer": (0, "guest-boot"),
    "cleanup-symbi-atomic-signer": (0, "cleanup"),
    "absent-symbi-atomic-signer": (1, "cleanup"),
    "cleanup-symbi-atomic-installer": (0, "cleanup"),
    "absent-symbi-atomic-installer": (1, "cleanup"),
    "cleanup-symbi-desktop-preview-producer": (0, "cleanup"),
    "absent-symbi-desktop-preview-producer": (1, "cleanup"),
    "disk-loops-cleanup": (0, "cleanup"),
    "disk-loops-absent": (0, "cleanup"),
    "remove-image": (0, "cleanup"),
    "image-absent": (1, "cleanup"),
}


def _display_runtime_absent(run_id, run_attempt, runtime_root=Path("/run")):
    """Fail closed if systemd did not remove the private Xvfb runtime."""
    if (type(run_id) is not int or type(run_attempt) is not int
            or run_id < 1 or run_attempt < 1):
        raise ValueError("Invalid desktop-preview workflow identity")
    path = Path(runtime_root) / f"symbi-preview-{run_id}-{run_attempt}-display"
    try:
        path.lstat()
    except FileNotFoundError:
        return True
    except OSError:
        return False
    return False


def _hosted_display(environ=None, socket_root=Path("/tmp/.X11-unix")):
    """Validate the private Xvfb endpoint created by the hosted wrapper."""
    environ = os.environ if environ is None else environ
    display = environ.get("DISPLAY")
    if not isinstance(display, str) or re.fullmatch(r":[0-9]{1,5}", display) is None:
        raise ValueError("Desktop-preview Xvfb display is unavailable")
    x_socket = Path(socket_root) / ("X" + display[1:])
    socket_info = x_socket.lstat()
    if (x_socket.is_symlink() or not stat.S_ISSOCK(socket_info.st_mode)
            or socket_info.st_nlink != 1 or socket_info.st_uid != os.geteuid()
            or socket_info.st_gid != os.getegid()):
        raise ValueError("Desktop-preview Xvfb socket is unsafe")
    authority = Path(environ.get("XAUTHORITY", ""))
    if not authority.is_absolute():
        raise ValueError("Desktop-preview Xauthority is unavailable")
    authority_info = authority.lstat()
    if (authority.is_symlink() or not stat.S_ISREG(authority_info.st_mode)
            or authority_info.st_nlink != 1
            or authority_info.st_uid != os.geteuid()
            or authority_info.st_gid != os.getegid()
            or stat.S_IMODE(authority_info.st_mode) != 0o600
            or not 0 < authority_info.st_size <= 4096):
        raise ValueError("Desktop-preview Xauthority is unsafe")
    return display, x_socket, authority


def _git_value(root, argument):
    result = subprocess.run(
        ["git", "-C", str(root), "rev-parse", argument], stdin=subprocess.DEVNULL,
        capture_output=True, text=True, timeout=10, check=True,
    )
    value = result.stdout.strip()
    if result.stderr or re.fullmatch(r"[0-9a-f]{40}", value) is None:
        raise ValueError("Exact desktop-preview Git binding unavailable")
    return value


def selected_source_binding(root, *, commit=None, tree=None):
    root = Path(root).resolve()
    lock = unique_json((root / "image/desktop-images.lock.json").read_bytes())
    pins = unique_json((root / "image/base-images.json").read_bytes())
    manifest = require_desktop_image(lock, pins, "generic")
    selected = lock["images"]["generic"]
    source_commit = commit or _git_value(root, "HEAD")
    source_tree = tree or _git_value(root, source_commit + "^{tree}")
    source = {
        "repository": "ThirdKeyAI/symbi-os", "source_commit": source_commit,
        "source_tree": source_tree, "image_source_commit": selected["tested_commit"],
        "image_run_id": selected["run_id"],
        "image_artifact_id": selected["artifact"]["id"],
        "image_artifact_bytes": selected["artifact"]["bytes"],
        "image_artifact_sha256": selected["artifact"]["sha256"],
        "image_manifest_sha256": selected["manifest_sha256"],
        "oci_archive_name": manifest["archive"]["name"],
        "oci_archive_bytes": manifest["archive"]["bytes"],
        "oci_archive_sha256": manifest["archive"]["sha256"],
        "oci_image_id": manifest["archive"]["image_id"],
    }
    return validate_source_binding(source)


def _direct_regular(path, maximum):
    info = path.lstat()
    if (path.is_symlink() or not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
            or not 0 < info.st_size <= maximum):
        raise ValueError("Unsafe desktop-preview file")
    return info


def _read_direct_regular(path, maximum, *, uid, gid, mode):
    """Read one bounded regular file once through an identity-bound descriptor."""
    flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NONBLOCK | os.O_NOFOLLOW
    descriptor = os.open(path, flags)
    try:
        before = os.fstat(descriptor)
        if (not stat.S_ISREG(before.st_mode) or before.st_nlink != 1
                or before.st_uid != uid or before.st_gid != gid
                or stat.S_IMODE(before.st_mode) != mode
                or not 0 < before.st_size <= maximum):
            raise ValueError("Unsafe desktop-preview file")
        chunks = []
        remaining = before.st_size
        while remaining:
            chunk = os.read(descriptor, min(remaining, 64 * 1024))
            if not chunk:
                raise ValueError("Desktop-preview file changed while reading")
            chunks.append(chunk)
            remaining -= len(chunk)
        if os.read(descriptor, 1):
            raise ValueError("Desktop-preview file exceeded its bound")
        after = os.fstat(descriptor)
        identity = lambda item: (
            item.st_dev, item.st_ino, item.st_mode, item.st_nlink,
            item.st_uid, item.st_gid, item.st_size, item.st_mtime_ns,
            item.st_ctime_ns,
        )
        if identity(after) != identity(before):
            raise ValueError("Desktop-preview file changed while reading")
        return b"".join(chunks)
    finally:
        os.close(descriptor)


def _file_identity(info):
    return (
        info.st_dev, info.st_ino, info.st_mode, info.st_nlink,
        info.st_uid, info.st_gid, info.st_size, info.st_mtime_ns,
        info.st_ctime_ns,
    )


def _path_identity(info):
    return (
        info.st_dev, info.st_ino, stat.S_IFMT(info.st_mode),
        stat.S_IMODE(info.st_mode), info.st_uid, info.st_gid, info.st_nlink,
    )


def _write_safe_failure_receipt(root, receipt):
    """Create one root-authored receipt without following workspace paths."""
    raw = (json.dumps(receipt, sort_keys=True, separators=(",", ":")) + "\n").encode()
    if not 0 < len(raw) <= 128 * 1024:
        raise ValueError("Desktop-preview safe failure exceeded its bound")
    target = root / SAFE_FAILURE
    parent = target.parent
    before = parent.lstat()
    if parent.is_symlink() or not stat.S_ISDIR(before.st_mode):
        raise ValueError("Unsafe desktop-preview safe-failure directory")
    directory = os.open(
        parent, os.O_RDONLY | os.O_CLOEXEC | os.O_DIRECTORY | os.O_NOFOLLOW,
    )
    descriptor = None
    try:
        if (_path_identity(os.fstat(directory)) != _path_identity(before)
                or _path_identity(parent.lstat()) != _path_identity(before)):
            raise ValueError("Desktop-preview safe-failure directory changed")
        descriptor = os.open(
            target.name,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | os.O_NOFOLLOW,
            0o600, dir_fd=directory,
        )
        os.fchmod(descriptor, 0o600)
        created = os.fstat(descriptor)
        if (not stat.S_ISREG(created.st_mode) or created.st_nlink != 1
                or created.st_size != 0 or stat.S_IMODE(created.st_mode) != 0o600
                or created.st_uid != os.geteuid()
                or created.st_gid != os.getegid()):
            raise ValueError("Unsafe desktop-preview safe failure")
        written = 0
        while written < len(raw):
            count = os.write(descriptor, raw[written:])
            if count <= 0:
                raise OSError("Desktop-preview safe-failure write made no progress")
            written += count
        os.fsync(descriptor)
        current = os.fstat(descriptor)
        named = os.stat(target.name, dir_fd=directory, follow_symlinks=False)
        if (_file_identity(current) != _file_identity(named)
                or not stat.S_ISREG(current.st_mode) or current.st_nlink != 1
                or stat.S_IMODE(current.st_mode) != 0o600
                or current.st_uid != os.geteuid()
                or current.st_gid != os.getegid()
                or current.st_size != len(raw)
                or _path_identity(parent.lstat()) != _path_identity(before)):
            raise ValueError("Desktop-preview safe failure changed")
        os.fsync(directory)
    finally:
        if descriptor is not None:
            os.close(descriptor)
        os.close(directory)


def _validate_resources(result):
    final = result.get("cgroup_final")
    keys = set(LIMITS) | {"memory.peak", "memory.events", "cpu.stat"}
    if (result.get("limits") != LIMITS or not isinstance(final, dict)
            or set(final) != keys
            or any(final.get(name) != value for name, value in LIMITS.items())):
        raise ValueError("Desktop-preview producer resource receipt changed")
    try:
        events = dict(line.split() for line in final["memory.events"].splitlines())
    except (TypeError, ValueError) as error:
        raise ValueError("Malformed desktop-preview memory receipt") from error
    if any(events.get(name) != "0" for name in ("oom", "oom_kill", "oom_group_kill")):
        raise ValueError("Desktop-preview producer observed an OOM event")


def _validate_producer_success(result, source, installed_raw_sha256, manifest_digest):
    expected_keys = {
        "schema", "preview_passed", "guest_booted", "sddm_active",
        "hyprland_uid_1000", "source_binding", "qualification", "artifact",
        "guest_report_sha256", "boot_elapsed_seconds", "guest_boot_timeout_seconds",
        "host_boot_budget_seconds", "installed_raw_sha256", "oci_manifest_digest",
        "shutdown", "scope", "limits", "cgroup_final", "guest_diagnostic",
    }
    if (not isinstance(result, dict) or set(result) != expected_keys
            or result.get("schema") != 1 or result.get("preview_passed") is not True
            or result.get("guest_booted") is not True
            or result.get("sddm_active") is not True
            or result.get("hyprland_uid_1000") is not True
            or result.get("source_binding") != source
            or result.get("qualification") != qualification_claims()
            or result.get("guest_boot_timeout_seconds") != GUEST_BOOT_TIMEOUT_SECONDS
            or result.get("host_boot_budget_seconds") != HOST_BOOT_BUDGET_SECONDS
            or type(result.get("boot_elapsed_seconds")) not in {int, float}
            or not 0 < result["boot_elapsed_seconds"] < GUEST_BOOT_TIMEOUT_SECONDS
            or result.get("installed_raw_sha256") != installed_raw_sha256
            or result.get("oci_manifest_digest") != manifest_digest
            or not re.fullmatch(r"[0-9a-f]{64}", result.get("guest_report_sha256", ""))
            or result.get("scope") != SCOPE):
        raise ValueError("Desktop-preview producer result is incomplete")
    if result.get("guest_diagnostic") != guest_diagnostic("validated-success"):
        raise ValueError("Desktop-preview producer success lacks guest validation")
    validate_artifact(result.get("artifact"))
    validate_shutdown_evidence(result.get("shutdown"))
    _validate_resources(result)
    return result


def _retain_safe_failure(root, output, source, nonce, expected_sha256,
                         run_id, run_attempt):
    """Retain only a producer-authored checkpoint bound to this invocation."""
    try:
        checkpoint_path = output / FAILURE_CHECKPOINT_NAME
        checkpoint = validate_failure_checkpoint(
            unique_json(_read_direct_regular(
                checkpoint_path, 64 * 1024, uid=10001, gid=10001, mode=0o600,
            )), source, nonce,
            expected_sha256,
        )
    except (OSError, ValueError, TypeError):
        return False
    receipt = build_failure_receipt(
        source, checkpoint["failure_stage"], checkpoint["failure_class"],
        run_id=run_id, run_attempt=run_attempt,
        diagnostic=checkpoint["guest_diagnostic"],
    )
    _write_safe_failure_receipt(root, receipt)
    return True


def produce_preview(root, group, podman, image_id, disk, source, manifest_digest,
                    installed_raw_sha256, containers, run):
    """Run the narrow producer after the shared exact-image install completed."""
    root = Path(root).resolve()
    source = validate_source_binding(source)
    storage = root / ".cache/atomic-disk-storage"
    inputs = storage / "preview-input"
    inputs.mkdir(mode=0o755)
    for name in ("contract.py", "producer.py", "provision.py", "verify.py",
                 "guest_report.py",
                 "p.service", "v.service"):
        shutil.copyfile(root / "image/preview" / name, inputs / name)
        (inputs / name).chmod(0o644)
    expected = {
        "schema": 1, "nonce": os.urandom(16).hex(), "username": "symbi-preview",
        "source_binding": source, "installed_raw_sha256": installed_raw_sha256,
        "oci_manifest_digest": manifest_digest,
        "sddm_config_sha256": hashlib.sha256(
            SDDM_CONFIGURATION.encode()).hexdigest(),
    }
    (inputs / "expected.json").write_text(json.dumps(expected, sort_keys=True) + "\n")
    (inputs / "expected.json").chmod(0o644)
    publish_controller_inputs(inputs, (
        "contract.py", "producer.py", "provision.py", "verify.py",
        "guest_report.py", "p.service", "v.service", "expected.json",
    ))
    display, x_socket, authority = _hosted_display()
    output = storage / "preview-output"
    output.mkdir(mode=0o700)
    os.chown(output, 10001, 10001)
    container = PRODUCER_NAME
    containers.append(container)
    command = podman + [
        "run", "--rm", "--name=" + container, "--pull=never", "--network=none",
        "--hostname=" + socket.gethostname(),
        "--pid=private", "--cgroup-parent=/" + str(group.relative_to("/sys/fs/cgroup")),
        "--read-only", "--user=10001:10001", "--cap-drop=ALL",
        "--security-opt=no-new-privileges", "--memory=4g", "--memory-swap=4g",
        "--cpus=2", "--pids-limit=64",
        "--mount", f"type=bind,src={inputs},dst=/inputs,ro",
        "--mount", f"type=bind,src={disk},dst=/inputs/atomic.raw,ro",
        "--mount", f"type=bind,src={output},dst=/output",
        "--mount", f"type=bind,src={x_socket},dst={x_socket}",
        "--env=DISPLAY=" + display, "--env=XAUTHORITY=/inputs/xauthority",
        "--env=LANG=C.UTF-8", "--env=PYTHONDONTWRITEBYTECODE=1",
        "--entrypoint=/usr/bin/python3", image_id, "/inputs/producer.py",
    ]
    expected_sha256 = digest(inputs / "expected.json")
    try:
        shutil.copyfile(authority, inputs / "xauthority")
        (inputs / "xauthority").chmod(0o600)
        os.chown(inputs / "xauthority", 10001, 10001)
        try:
            run("desktop-preview-producer", command, PRODUCER_TIMEOUT_SECONDS)
        except Exception:
            try:
                _retain_safe_failure(
                    root, output, source, expected["nonce"], expected_sha256,
                    int(os.environ["GITHUB_RUN_ID"]),
                    int(os.environ["GITHUB_RUN_ATTEMPT"]),
                )
            except (OSError, ValueError, TypeError):
                # Failure evidence must never replace the primary producer error.
                pass
            raise
    finally:
        (inputs / "xauthority").unlink(missing_ok=True)
    result_path = output / "result.json"
    _direct_regular(result_path, 256 * 1024)
    result = _validate_producer_success(
        unique_json(result_path.read_bytes()), source, installed_raw_sha256,
        manifest_digest,
    )
    source_artifact = output / "public" / ARTIFACT_NAME
    identity = _direct_regular(source_artifact, VIRTUAL_DISK_BYTES)
    artifact = result["artifact"]
    if identity.st_size != artifact["bytes"] or digest(source_artifact) != artifact["sha256"]:
        raise ValueError("Desktop-preview artifact changed before retention")
    destination = root / ARTIFACT_DIRECTORY
    destination.mkdir(mode=0o700)
    retained = destination / ARTIFACT_NAME
    with source_artifact.open("rb") as incoming, retained.open("xb") as outgoing:
        shutil.copyfileobj(incoming, outgoing, 1024 * 1024)
        outgoing.flush()
        os.fsync(outgoing.fileno())
    retained.chmod(0o644)
    if retained.stat().st_size != artifact["bytes"] or digest(retained) != artifact["sha256"]:
        raise ValueError("Retained desktop-preview artifact changed")
    return {
        "preview_passed": True, "guest_booted": True, "sddm_active": True,
        "hyprland_uid_1000": True, "source_binding": source, "artifact": artifact,
        "guest_report_sha256": result["guest_report_sha256"],
        "guest_diagnostic": result["guest_diagnostic"],
        "shutdown": result["shutdown"],
        "oci_manifest_digest": manifest_digest,
        "installed_raw_sha256": installed_raw_sha256,
        "qualification": qualification_claims(), "scope": SCOPE,
    }


def _failure_from_atomic(root, record, source, run_id, run_attempt):
    safe = root / SAFE_FAILURE
    try:
        receipt = validate_receipt(unique_json(_read_direct_regular(
            safe, 128 * 1024, uid=os.geteuid(), gid=os.getegid(), mode=0o600,
        )))
        if (receipt.get("preview_passed") is False
                and receipt.get("source_binding") == source
                and receipt.get("workflow") == {
                    "run_id": run_id, "run_attempt": run_attempt,
                }):
            return {
                **receipt["failure"],
                "guest_diagnostic": receipt["guest_diagnostic"],
            }
    except (OSError, ValueError, TypeError):
        pass
    stage = "initialization"
    if isinstance(record, dict):
        commands = record.get("commands")
        if isinstance(commands, list):
            for item in commands:
                if not isinstance(item, dict):
                    continue
                operation = ATOMIC_FAILURE_OPERATIONS.get(item.get("name"))
                exit_code = item.get("exit_code")
                if (operation is not None and type(exit_code) is int
                        and exit_code != operation[0]):
                    stage = operation[1]
                    break
        if stage == "initialization":
            active = record.get("active_command")
            operation = (ATOMIC_FAILURE_OPERATIONS.get(active.get("name"))
                         if isinstance(active, dict) else None)
            if operation is not None:
                stage = operation[1]
    error_class = "UnknownFailure"
    failure = record.get("failure") if isinstance(record, dict) else None
    candidate = failure.split(":", 1)[0] if isinstance(failure, str) else None
    if candidate in FAILURE_CLASSES:
        error_class = candidate
    return {
        "stage": stage, "error_class": error_class,
        "guest_diagnostic": guest_diagnostic("not-applicable"),
    }


def _remove_artifact(path):
    if path.is_symlink() or (path.exists() and not path.is_dir()):
        path.unlink()
    elif path.is_dir():
        shutil.rmtree(path)


def finalize(root):
    """Publish one compact public-safe receipt after the outer unit is terminal."""
    root = Path(root).resolve()
    commit = os.environ.get("GITHUB_SHA")
    tree = os.environ.get("SYMBI_PREVIEW_SOURCE_TREE")
    if commit != _git_value(root, "HEAD") or tree != _git_value(root, commit + "^{tree}"):
        raise ValueError("Desktop-preview checkout changed before finalization")
    source = selected_source_binding(root, commit=commit, tree=tree)
    run_id = int(os.environ["GITHUB_RUN_ID"])
    run_attempt = int(os.environ["GITHUB_RUN_ATTEMPT"])
    record_path = root / ".cache/atomic-disk-evidence/result.json"
    try:
        _direct_regular(record_path, 2 * 1024**2)
        record = unique_json(record_path.read_bytes())
    except (OSError, ValueError, TypeError):
        record = {}
    preview = record.get("preview") if isinstance(record, dict) else None
    cleanup = record.get("cleanup") if isinstance(record, dict) else None
    cleanup_passed = (
        isinstance(cleanup, dict) and cleanup
        and all(item == {"removed": True, "absent": True} for item in cleanup.values())
        and record.get("loops_absent") is True and record.get("image_removed") is True
        and record.get("private_storage_removed") is True
        and record.get("private_runroot_removed") is True
    )
    success = (
        record.get("passed") is True and cleanup_passed and isinstance(preview, dict)
        and preview.get("preview_passed") is True
        and preview.get("source_binding") == source
        and preview.get("qualification") == qualification_claims()
        and _display_runtime_absent(run_id, run_attempt)
    )
    artifact_directory = root / ARTIFACT_DIRECTORY
    if success:
        artifact = validate_artifact(preview.get("artifact"))
        target = artifact_directory / ARTIFACT_NAME
        info = _direct_regular(target, VIRTUAL_DISK_BYTES)
        if info.st_size != artifact["bytes"] or digest(target) != artifact["sha256"]:
            raise ValueError("Final desktop-preview artifact changed")
        receipt = build_success_receipt(
            source, artifact, preview["guest_report_sha256"],
            preview["oci_manifest_digest"], preview["installed_raw_sha256"],
            preview["shutdown"],
            run_id=run_id, run_attempt=run_attempt,
            diagnostic=preview["guest_diagnostic"],
        )
    else:
        _remove_artifact(artifact_directory)
        failure = _failure_from_atomic(root, record, source, run_id, run_attempt)
        receipt = build_failure_receipt(
            source, failure["stage"], failure["error_class"],
            run_id=run_id, run_attempt=run_attempt,
            diagnostic=failure["guest_diagnostic"],
        )
    evidence = root / EVIDENCE_DIRECTORY
    evidence.mkdir(mode=0o755)
    receipt_path = evidence / "receipt.json"
    raw = (json.dumps(receipt, sort_keys=True, indent=2) + "\n").encode()
    with receipt_path.open("xb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    receipt_path.chmod(0o644)
    if success:
        shutil.copyfile(receipt_path, artifact_directory / "receipt.json")
        (artifact_directory / "receipt.json").chmod(0o644)
        artifact_directory.chmod(0o755)
    return receipt


def validate_outputs(root):
    root = Path(root).resolve()
    path = root / EVIDENCE_DIRECTORY / "receipt.json"
    _direct_regular(path, 128 * 1024)
    receipt = validate_receipt(unique_json(path.read_bytes()))
    if receipt["source_binding"] != selected_source_binding(root):
        raise ValueError("Desktop-preview receipt is stale")
    artifact_directory = root / ARTIFACT_DIRECTORY
    if receipt["preview_passed"]:
        artifact = receipt["artifact"]
        target = artifact_directory / ARTIFACT_NAME
        info = _direct_regular(target, VIRTUAL_DISK_BYTES)
        if (info.st_size != artifact["bytes"] or digest(target) != artifact["sha256"]
                or (artifact_directory / "receipt.json").read_bytes() != path.read_bytes()):
            raise ValueError("Desktop-preview upload payload changed")
    elif artifact_directory.exists() or artifact_directory.is_symlink():
        raise ValueError("Failed desktop preview retained a qcow2 payload")
    return receipt


def main():
    try:
        if sys.argv[1:] == ["--finalize"]:
            finalize(Path.cwd())
        elif sys.argv[1:] == ["--validate"]:
            validate_outputs(Path.cwd())
        else:
            raise ValueError("Select a desktop-preview operation")
    except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError):
        raise SystemExit("Desktop-preview receipt operation failed") from None


if __name__ == "__main__":
    main()
