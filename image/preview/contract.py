"""Small fail-closed contract for the disposable desktop preview."""
import base64
import json
import re


USERNAME = "symbi-preview"
ARTIFACT_NAME = "symbi-os-highly-experimental-desktop-preview.qcow2"
VIRTUAL_DISK_BYTES = 24 * 1024**3
GUEST_BOOT_TIMEOUT_SECONDS = 12 * 60
HOST_BOOT_BUDGET_SECONDS = 14 * 60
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
GUEST_REPORT_MAX_BYTES = 4096
GUEST_REPORTERS = {"provisioner", "verifier"}
GUEST_FAILURE_CODES = {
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
GUEST_DIAGNOSTIC_STATES = {
    "not-applicable", "absent", "empty", "malformed", "unbound",
    "validated-failure", "validated-success",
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


def build_failure_checkpoint(source, nonce, expected_sha256, stage, error_class,
                             diagnostic=None):
    """Build one source-bound producer checkpoint with a closed diagnostic."""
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
        "guest_diagnostic": validate_guest_diagnostic(
            guest_diagnostic("not-applicable") if diagnostic is None else diagnostic),
    }


def validate_failure_checkpoint(value, source, nonce, expected_sha256):
    """Accept only the exact checkpoint for this producer invocation."""
    if (not isinstance(value, dict) or set(value) != {
            "schema", "source_binding", "nonce", "expected_sha256",
            "failure_stage", "failure_class", "guest_diagnostic",
    } or type(value.get("schema")) is not int):
        raise ValueError("Malformed desktop-preview failure checkpoint")
    expected = build_failure_checkpoint(
        source, nonce, expected_sha256,
        value.get("failure_stage"), value.get("failure_class"),
        value.get("guest_diagnostic"),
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
        "--karg=enforcing=1", "--karg=rhgb", "--karg=quiet",
        "--karg=plymouth.ignore-serial-consoles",
        "--karg=rd.driver.pre=virtio_gpu",
        "--karg=systemd.unit=graphical.target",
        "--karg=systemd.wants=v.service",
        "/output/atomic.raw",
    ]


def _firmware_arguments():
    rows = (
        ("systemd.extra-unit.p.service", "p.service"),
        ("systemd.extra-unit.v.service", "v.service"),
        ("symbi-preview-provision.py", "provision.py"),
        ("symbi-preview-verify.py", "verify.py"),
        ("symbi-report.py", "guest_report.py"),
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
        "-device", "virtio-vga-gl,id=symbi-display",
        "-device", "qemu-xhci,id=symbi-xhci",
        "-device", "usb-kbd,bus=symbi-xhci.0,id=symbi-keyboard",
        "-device", "usb-tablet,bus=symbi-xhci.0,id=symbi-pointer",
        "-device", "virtio-rng-pci,id=symbi-rng",
        "-device", "virtio-serial-pci,id=symbi-serial",
        "-chardev", "file,id=report,path=/output/private/guest-report.json",
        "-device", "virtserialport,chardev=report,name=org.symbi.preview",
        "-serial", "file:/output/private/guest-serial.log",
        "-qmp", "unix:/output/private/qmp.sock,server=on,wait=off",
        "-monitor", "none", "-display", "sdl,gl=on",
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


def guest_diagnostic(state, reporter=None, code=None):
    if (not isinstance(state, str) or state not in GUEST_DIAGNOSTIC_STATES
            or (state == "validated-failure" and (
                not isinstance(reporter, str) or reporter not in GUEST_REPORTERS
                or not isinstance(code, str)
                or code not in GUEST_FAILURE_CODES[reporter]))
            or (state != "validated-failure" and (reporter is not None or code is not None))):
        raise ValueError("Invalid desktop-preview guest diagnostic")
    return {"state": state, "reporter": reporter, "code": code}


def validate_guest_diagnostic(value):
    if not isinstance(value, dict) or set(value) != {"state", "reporter", "code"}:
        raise ValueError("Invalid desktop-preview guest diagnostic schema")
    return guest_diagnostic(value["state"], value["reporter"], value["code"])


def build_success_receipt(source, artifact, guest_report_sha256,
                          oci_manifest_digest, installed_raw_sha256, shutdown, *,
                          run_id, run_attempt, diagnostic):
    if (not isinstance(oci_manifest_digest, str)
            or not oci_manifest_digest.startswith("sha256:")
            or not exact_hex(oci_manifest_digest[7:], 64)
            or not exact_hex(installed_raw_sha256, 64)):
        raise ValueError("Incomplete desktop-preview installation binding")
    diagnostic = validate_guest_diagnostic(diagnostic)
    if diagnostic != guest_diagnostic("validated-success"):
        raise ValueError("Desktop-preview success requires validated guest success")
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
        "guest_diagnostic": diagnostic,
        "shutdown": validate_shutdown_evidence(shutdown), "scope": SCOPE,
    }


def build_failure_receipt(source, stage, error_class, *, run_id, run_attempt,
                          diagnostic=None):
    if stage not in FAILURE_STAGES or error_class not in FAILURE_CLASSES:
        raise ValueError("Unreviewed desktop-preview failure diagnostic")
    return {
        "schema": 1, "highly_experimental": True, "preview_passed": False,
        "guest_booted": False, "sddm_active": False, "hyprland_uid_1000": False,
        "qcow2_retained": False, "qualification": qualification_claims(),
        "source_binding": validate_source_binding(source),
        "workflow": _workflow(run_id, run_attempt),
        "guest_diagnostic": validate_guest_diagnostic(
            guest_diagnostic("not-applicable") if diagnostic is None else diagnostic),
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
        "guest_diagnostic",
    }
    expected = common | ({"artifact", "installation", "guest_report_sha256", "shutdown"}
                         if success else {"failure"})
    if (set(value) != expected or type(value.get("schema")) is not int
            or value["schema"] != 1 or value.get("highly_experimental") is not True
            or value.get("qualification") != qualification_claims()
            or value.get("scope") != SCOPE):
        raise ValueError("Invalid desktop-preview receipt")
    validate_source_binding(value.get("source_binding"))
    validate_guest_diagnostic(value.get("guest_diagnostic"))
    _workflow(**value.get("workflow", {}))
    if success:
        if (value.get("guest_booted") is not True or value.get("sddm_active") is not True
                or value.get("hyprland_uid_1000") is not True
                or value.get("qcow2_retained") is not True
                or value.get("guest_diagnostic") != guest_diagnostic(
                    "validated-success")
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


def classify_guest_report(raw, expected, reporter_hashes, expected_sha256,
                          writer_sha256):
    """Return only a closed diagnostic for an untrusted guest frame."""
    if raw is None:
        return guest_diagnostic("absent")
    if raw == b"":
        return guest_diagnostic("empty")
    if (not isinstance(raw, bytes) or len(raw) > GUEST_REPORT_MAX_BYTES
            or not raw.endswith(b"\n")):
        return guest_diagnostic("malformed")
    try:
        report = unique_json(raw)
    except (RecursionError, UnicodeDecodeError, ValueError):
        return guest_diagnostic("malformed")
    common = {
        "schema", "kind", "nonce", "source_binding", "expected_sha256",
        "reporter", "reporter_sha256", "writer_sha256",
    }
    kind = report.get("kind")
    reporter = report.get("reporter")
    success_keys = common | {
        "preview_passed", "guest_booted", "sddm_active", "hyprland_uid_1000",
        "network_interfaces", "fixture_user", "hyprland_pids", "qualification",
        "scope",
    }
    failure_keys = common | {"code"}
    if (type(report.get("schema")) is not int or report.get("schema") != 1
            or not isinstance(kind, str) or kind not in {"failure", "success"}
            or set(report) != (failure_keys if kind == "failure" else success_keys)
            or not isinstance(reporter, str) or reporter not in GUEST_REPORTERS):
        return guest_diagnostic("malformed")
    if (kind == "failure"
            and (not isinstance(report.get("code"), str)
                 or report["code"] not in GUEST_FAILURE_CODES[reporter])):
        return guest_diagnostic("malformed")
    if kind == "success" and reporter != "verifier":
        return guest_diagnostic("malformed")
    try:
        canonical = (json.dumps(
            report, sort_keys=True, separators=(",", ":"), allow_nan=False,
        ) + "\n").encode()
    except (RecursionError, TypeError, ValueError):
        return guest_diagnostic("malformed")
    if raw != canonical:
        return guest_diagnostic("malformed")
    try:
        unbound = (
            not isinstance(reporter_hashes, dict)
            or set(reporter_hashes) != GUEST_REPORTERS
            or report.get("nonce") != expected.get("nonce")
            or report.get("source_binding") != expected.get("source_binding")
            or report.get("expected_sha256") != expected_sha256
            or report.get("reporter_sha256") != reporter_hashes[reporter]
            or report.get("writer_sha256") != writer_sha256
        )
    except (RecursionError, TypeError):
        unbound = True
    if unbound:
        return guest_diagnostic("unbound")
    if kind == "failure":
        return guest_diagnostic("validated-failure", reporter, report["code"])
    fixture = report.get("fixture_user")
    qualification = report.get("qualification")
    pids = report.get("hyprland_pids")
    if (report.get("preview_passed") is not True
            or report.get("guest_booted") is not True
            or report.get("sddm_active") is not True
            or report.get("hyprland_uid_1000") is not True
            or report.get("network_interfaces") != ["lo"]
            or not isinstance(fixture, dict)
            or set(fixture) != {
                "name", "uid", "password_locked", "non_admin",
                "authorized_keys_absent",
            }
            or fixture.get("name") != USERNAME
            or type(fixture.get("uid")) is not int or fixture["uid"] != 1000
            or fixture.get("password_locked") is not True
            or fixture.get("non_admin") is not True
            or fixture.get("authorized_keys_absent") is not True
            or not isinstance(pids, list) or not pids
            or any(type(pid) is not int or pid <= 1 for pid in pids)
            or pids != sorted(set(pids))
            or not isinstance(qualification, dict)
            or set(qualification) != set(QUALIFICATION_FLAGS)
            or any(qualification.get(name) is not False
                   for name in QUALIFICATION_FLAGS)
            or report.get("scope") != SCOPE):
        return guest_diagnostic("malformed")
    return guest_diagnostic("validated-success")


def validate_guest_report(report, expected, reporter_sha256, expected_sha256,
                          writer_sha256):
    keys = {
        "schema", "kind", "nonce", "source_binding", "reporter",
        "reporter_sha256", "writer_sha256", "expected_sha256",
        "preview_passed", "guest_booted", "sddm_active", "hyprland_uid_1000",
        "network_interfaces", "fixture_user", "hyprland_pids", "qualification",
        "scope",
    }
    fixture = report.get("fixture_user") if isinstance(report, dict) else None
    qualification = report.get("qualification") if isinstance(report, dict) else None
    pids = report.get("hyprland_pids") if isinstance(report, dict) else None
    if (not isinstance(report, dict) or set(report) != keys
            or type(report.get("schema")) is not int or report["schema"] != 1
            or report.get("kind") != "success"
            or report.get("nonce") != expected.get("nonce")
            or report.get("source_binding") != validate_source_binding(
                expected.get("source_binding"))
            or report.get("reporter") != "verifier"
            or report.get("reporter_sha256") != reporter_sha256
            or report.get("writer_sha256") != writer_sha256
            or report.get("expected_sha256") != expected_sha256
            or report.get("preview_passed") is not True
            or report.get("guest_booted") is not True
            or report.get("sddm_active") is not True
            or report.get("hyprland_uid_1000") is not True
            or report.get("network_interfaces") != ["lo"]
            or not isinstance(fixture, dict)
            or set(fixture) != {
                "name", "uid", "password_locked", "non_admin",
                "authorized_keys_absent",
            }
            or fixture.get("name") != USERNAME
            or type(fixture.get("uid")) is not int or fixture["uid"] != 1000
            or fixture.get("password_locked") is not True
            or fixture.get("non_admin") is not True
            or fixture.get("authorized_keys_absent") is not True
            or not isinstance(pids, list) or not pids
            or any(type(pid) is not int or pid <= 1 for pid in pids)
            or pids != sorted(set(pids))
            or not isinstance(qualification, dict)
            or set(qualification) != set(QUALIFICATION_FLAGS)
            or any(qualification.get(name) is not False
                   for name in QUALIFICATION_FLAGS)
            or report.get("scope") != SCOPE):
        raise ValueError("Desktop-preview guest report is incomplete or unbound")
    return report
