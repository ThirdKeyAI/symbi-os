"""Small fail-closed contract for the disposable desktop preview."""
import base64
import json
import re


USERNAME = "symbi-preview"
ARTIFACT_NAME = "symbi-os-highly-experimental-desktop-preview.qcow2"
VIRTUAL_DISK_BYTES = 24 * 1024**3
GUEST_BOOT_TIMEOUT_SECONDS = 8 * 60
HOST_BOOT_BUDGET_SECONDS = 10 * 60
PRODUCER_TIMEOUT_SECONDS = 45 * 60
SCOPE = (
    "HIGHLY EXPERIMENTAL offline desktop preview; no release, signature, "
    "security, containment, update, rollback, Landlock or container qualification"
)
SHUTDOWN_EVIDENCE = {
    "event": "SHUTDOWN", "guest": True, "reason": "guest-shutdown",
}
QUALIFICATION_FLAGS = (
    "os_qualified", "release_qualified", "signature_qualified",
    "security_qualified", "containment_qualified", "update_qualified",
    "rollback_qualified", "landlock_qualified", "container_qualified",
)
SOURCE_KEYS = {
    "repository", "source_commit", "source_tree", "image_source_commit",
    "image_run_id", "image_artifact_id", "image_artifact_bytes",
    "image_artifact_sha256", "image_manifest_sha256", "oci_archive_name",
    "oci_archive_bytes", "oci_archive_sha256", "oci_image_id",
}
FAILURE_STAGES = {
    "initialization", "source-intake", "image-load", "source-authentication",
    "installation", "guest-preparation", "guest-boot", "guest-report",
    "artifact-compression", "artifact-check", "artifact-retention", "cleanup",
}
FAILURE_CLASSES = {
    "CalledProcessError", "FileNotFoundError", "JSONDecodeError", "MemoryError",
    "OSError", "RuntimeError", "TimeoutError", "TimeoutExpired", "ValueError",
    "UnknownFailure",
}
FAILURE_CHECKPOINT_NAME = "failure.json"
SDDM_CONFIGURATION = """# HIGHLY EXPERIMENTAL disposable desktop preview only.
# The locked account has no password, key, or administrative group.
[Autologin]
User=symbi-preview
Session=symbi.desktop
Relogin=true
"""
TRANSIENT_DROPIN = b"[Unit]\nWants=p.service v.service\n"


def unique_json(raw):
    def unique(pairs):
        value = {}
        for key, item in pairs:
            if key in value:
                raise ValueError("Duplicate JSON key: " + key)
            value[key] = item
        return value
    value = json.loads(raw, object_pairs_hook=unique)
    if not isinstance(value, dict):
        raise ValueError("Expected one JSON object")
    return value


def exact_hex(value, length):
    return isinstance(value, str) and re.fullmatch(
        r"[0-9a-f]{" + str(length) + r"}", value,
    ) is not None


def qualification_claims():
    return {name: False for name in QUALIFICATION_FLAGS}


def build_failure_checkpoint(source, nonce, expected_sha256, stage, error_class):
    """Build one source-bound, content-free producer failure checkpoint."""
    if (not exact_hex(nonce, 32) or not exact_hex(expected_sha256, 64)
            or stage not in FAILURE_STAGES or error_class not in FAILURE_CLASSES):
        raise ValueError("Invalid desktop-preview failure checkpoint")
    return {
        "schema": 1,
        "source_binding": validate_source_binding(source),
        "nonce": nonce,
        "expected_sha256": expected_sha256,
        "failure_stage": stage,
        "failure_class": error_class,
    }


def validate_failure_checkpoint(value, source, nonce, expected_sha256):
    """Accept only the exact checkpoint for this producer invocation."""
    if (not isinstance(value, dict) or set(value) != {
            "schema", "source_binding", "nonce", "expected_sha256",
            "failure_stage", "failure_class",
    } or type(value.get("schema")) is not int):
        raise ValueError("Malformed desktop-preview failure checkpoint")
    expected = build_failure_checkpoint(
        source, nonce, expected_sha256,
        value.get("failure_stage"), value.get("failure_class"),
    )
    if value != expected:
        raise ValueError("Unbound desktop-preview failure checkpoint")
    return value


def validate_shutdown_evidence(value):
    if (not isinstance(value, dict) or set(value) != set(SHUTDOWN_EVIDENCE)
            or value.get("event") != "SHUTDOWN"
            or value.get("guest") is not True
            or value.get("reason") != "guest-shutdown"):
        raise ValueError("Desktop-preview shutdown was not guest poweroff")
    return dict(SHUTDOWN_EVIDENCE)


def validate_source_binding(value):
    if (not isinstance(value, dict) or set(value) != SOURCE_KEYS
            or value.get("repository") != "ThirdKeyAI/symbi-os"
            or not exact_hex(value.get("source_commit"), 40)
            or not exact_hex(value.get("source_tree"), 40)
            or not exact_hex(value.get("image_source_commit"), 40)
            or type(value.get("image_run_id")) is not int
            or value["image_run_id"] <= 0
            or type(value.get("image_artifact_id")) is not int
            or value["image_artifact_id"] <= 0
            or type(value.get("image_artifact_bytes")) is not int
            or not 0 < value["image_artifact_bytes"] <= 13 * 1024**3
            or not exact_hex(value.get("image_artifact_sha256"), 64)
            or not exact_hex(value.get("image_manifest_sha256"), 64)
            or value.get("oci_archive_name") != "symbiont-os-generic.oci.tar.gz"
            or type(value.get("oci_archive_bytes")) is not int
            or not 0 < value["oci_archive_bytes"] <= 12 * 1024**3
            or not exact_hex(value.get("oci_archive_sha256"), 64)
            or not isinstance(value.get("oci_image_id"), str)
            or not value["oci_image_id"].startswith("sha256:")
            or not exact_hex(value["oci_image_id"][7:], 64)):
        raise ValueError("Incomplete desktop-preview source binding")
    return value


def installer_arguments(manifest_digest):
    if (not isinstance(manifest_digest, str)
            or not manifest_digest.startswith("sha256:")
            or not exact_hex(manifest_digest[7:], 64)):
        raise ValueError("Exact OCI manifest digest required")
    return [
        "/usr/bin/bootc", "install", "to-disk",
        "--source-imgref=dir:/inputs/signed",
        "--target-imgref=ghcr.io/thirdkeyai/symbiont-os@" + manifest_digest,
        "--enforce-container-sigpolicy", "--filesystem=btrfs", "--generic-image",
        "--via-loopback", "--karg=console=ttyS0,115200n8", "--karg=selinux=1",
        "--karg=enforcing=1", "--karg=systemd.unit=graphical.target",
        "/output/atomic.raw",
    ]


def _firmware_arguments():
    rows = (
        ("systemd.extra-unit.p.service", "p.service"),
        ("systemd.extra-unit.v.service", "v.service"),
        ("symbi-preview-provision.py", "provision.py"),
        ("symbi-preview-verify.py", "verify.py"),
        ("symbi-preview-expected.json", "expected.json"),
    )
    result = []
    for credential, filename in rows:
        name = "opt/io.systemd.credentials/" + credential
        if len(name.encode("ascii")) >= 56:
            raise ValueError("QEMU firmware credential name is too long")
        result.extend(["-fw_cfg", f"name={name},file=/inputs/{filename}"])
    return result


def qemu_arguments():
    encoded = base64.b64encode(TRANSIENT_DROPIN).decode("ascii")
    dropin = (
        "io.systemd.credential.binary:"
        "systemd.unit-dropin.graphical.target~symbi-preview=" + encoded
    )
    return [
        "/usr/bin/qemu-system-x86_64", "-machine", "q35,dump-guest-core=off",
        "-accel", "tcg,thread=multi", "-cpu", "max", "-m", "2048M",
        "-smp", "cpus=2,sockets=1,cores=2,threads=1", "-nodefaults",
        "-no-user-config", "-no-reboot", "-S", "-net", "none", "-smbios",
        "type=1,manufacturer=Symbi-Test,product=Symbi-Desktop-Preview",
        "-drive", "file=/output/work/preview.qcow2,format=qcow2,if=none,id=root",
        "-device", "virtio-blk-pci,drive=root,id=symbi-root",
        "-device", "virtio-vga,id=symbi-display",
        "-device", "virtio-keyboard-pci,id=symbi-keyboard",
        "-device", "virtio-tablet-pci,id=symbi-pointer",
        "-device", "virtio-rng-pci,id=symbi-rng",
        "-device", "virtio-serial-pci,id=symbi-serial",
        "-chardev", "file,id=report,path=/output/private/guest-report.json",
        "-device", "virtserialport,chardev=report,name=org.symbi.preview",
        "-serial", "file:/output/private/guest-serial.log",
        "-qmp", "unix:/output/private/qmp.sock,server=on,wait=off",
        "-monitor", "none", "-display", "none",
        *_firmware_arguments(), "-smbios", "type=11,value=" + dropin,
    ]


def _workflow(run_id, run_attempt):
    if (type(run_id) is not int or run_id <= 0
            or type(run_attempt) is not int or run_attempt <= 0):
        raise ValueError("Exact hosted workflow identity required")
    return {"run_id": run_id, "run_attempt": run_attempt}


def validate_artifact(value):
    if (not isinstance(value, dict)
            or set(value) != {"name", "bytes", "sha256", "format", "virtual_bytes"}
            or value.get("name") != ARTIFACT_NAME
            or type(value.get("bytes")) is not int
            or not 0 < value["bytes"] <= VIRTUAL_DISK_BYTES
            or not exact_hex(value.get("sha256"), 64)
            or value.get("format") != "qcow2"
            or value.get("virtual_bytes") != VIRTUAL_DISK_BYTES):
        raise ValueError("Invalid desktop-preview qcow2 binding")
    return value


def build_success_receipt(source, artifact, guest_report_sha256,
                          oci_manifest_digest, installed_raw_sha256, shutdown, *,
                          run_id, run_attempt):
    if (not isinstance(oci_manifest_digest, str)
            or not oci_manifest_digest.startswith("sha256:")
            or not exact_hex(oci_manifest_digest[7:], 64)
            or not exact_hex(installed_raw_sha256, 64)):
        raise ValueError("Incomplete desktop-preview installation binding")
    return {
        "schema": 1, "highly_experimental": True, "preview_passed": True,
        "guest_booted": True, "sddm_active": True, "hyprland_uid_1000": True,
        "qcow2_retained": True, "qualification": qualification_claims(),
        "source_binding": validate_source_binding(source),
        "workflow": _workflow(run_id, run_attempt), "artifact": validate_artifact(artifact),
        "installation": {
            "oci_manifest_digest": oci_manifest_digest,
            "installed_raw_sha256": installed_raw_sha256,
        },
        "guest_report_sha256": guest_report_sha256,
        "shutdown": validate_shutdown_evidence(shutdown), "scope": SCOPE,
    }


def build_failure_receipt(source, stage, error_class, *, run_id, run_attempt):
    if stage not in FAILURE_STAGES or error_class not in FAILURE_CLASSES:
        raise ValueError("Unreviewed desktop-preview failure diagnostic")
    return {
        "schema": 1, "highly_experimental": True, "preview_passed": False,
        "guest_booted": False, "sddm_active": False, "hyprland_uid_1000": False,
        "qcow2_retained": False, "qualification": qualification_claims(),
        "source_binding": validate_source_binding(source),
        "workflow": _workflow(run_id, run_attempt),
        "failure": {"stage": stage, "error_class": error_class}, "scope": SCOPE,
    }


def validate_receipt(value):
    if not isinstance(value, dict):
        raise ValueError("Desktop-preview receipt must be an object")
    success = value.get("preview_passed") is True
    common = {
        "schema", "highly_experimental", "preview_passed", "guest_booted",
        "sddm_active", "hyprland_uid_1000", "qcow2_retained", "qualification",
        "source_binding", "workflow", "scope",
    }
    expected = common | ({"artifact", "installation", "guest_report_sha256", "shutdown"}
                         if success else {"failure"})
    if (set(value) != expected or type(value.get("schema")) is not int
            or value["schema"] != 1 or value.get("highly_experimental") is not True
            or value.get("qualification") != qualification_claims()
            or value.get("scope") != SCOPE):
        raise ValueError("Invalid desktop-preview receipt")
    validate_source_binding(value.get("source_binding"))
    _workflow(**value.get("workflow", {}))
    if success:
        if (value.get("guest_booted") is not True or value.get("sddm_active") is not True
                or value.get("hyprland_uid_1000") is not True
                or value.get("qcow2_retained") is not True
                or not exact_hex(value.get("guest_report_sha256"), 64)):
            raise ValueError("Incomplete desktop-preview success receipt")
        validate_artifact(value.get("artifact"))
        validate_shutdown_evidence(value.get("shutdown"))
        installation = value.get("installation")
        if (not isinstance(installation, dict)
                or set(installation) != {"oci_manifest_digest", "installed_raw_sha256"}
                or not isinstance(installation.get("oci_manifest_digest"), str)
                or not installation["oci_manifest_digest"].startswith("sha256:")
                or not exact_hex(installation["oci_manifest_digest"][7:], 64)
                or not exact_hex(installation.get("installed_raw_sha256"), 64)):
            raise ValueError("Invalid desktop-preview installation binding")
    else:
        failure = value.get("failure")
        if (value.get("guest_booted") is not False or value.get("sddm_active") is not False
                or value.get("hyprland_uid_1000") is not False
                or value.get("qcow2_retained") is not False
                or not isinstance(failure, dict)
                or set(failure) != {"stage", "error_class"}
                or failure.get("stage") not in FAILURE_STAGES
                or failure.get("error_class") not in FAILURE_CLASSES):
            raise ValueError("Invalid desktop-preview failure receipt")
    return value


def validate_guest_report(report, expected, probe_sha256, expected_sha256):
    keys = {
        "schema", "nonce", "source_binding", "probe_sha256", "expected_sha256",
        "preview_passed", "guest_booted", "sddm_active", "hyprland_uid_1000",
        "network_interfaces", "fixture_user", "hyprland_pids", "qualification",
        "scope",
    }
    if (not isinstance(report, dict) or set(report) != keys
            or type(report.get("schema")) is not int or report["schema"] != 1
            or report.get("nonce") != expected.get("nonce")
            or report.get("source_binding") != validate_source_binding(
                expected.get("source_binding"))
            or report.get("probe_sha256") != probe_sha256
            or report.get("expected_sha256") != expected_sha256
            or report.get("preview_passed") is not True
            or report.get("guest_booted") is not True
            or report.get("sddm_active") is not True
            or report.get("hyprland_uid_1000") is not True
            or report.get("network_interfaces") != ["lo"]
            or report.get("fixture_user") != {
                "name": USERNAME, "uid": 1000, "password_locked": True,
                "non_admin": True, "authorized_keys_absent": True,
            }
            or not isinstance(report.get("hyprland_pids"), list)
            or not report["hyprland_pids"]
            or report["hyprland_pids"] != sorted(set(report["hyprland_pids"]))
            or any(type(pid) is not int or pid <= 1 for pid in report["hyprland_pids"])
            or report.get("qualification") != qualification_claims()
            or report.get("scope") != SCOPE):
        raise ValueError("Desktop-preview guest report is incomplete or unbound")
    return report
