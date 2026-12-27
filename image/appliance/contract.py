"""Fail-closed contract for the hosted interactive development appliance."""
import base64
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import re


USERNAME = "symbi-test"
ARTIFACT_NAME = "symbi-os-highly-experimental-generic.qcow2"
VIRTUAL_DISK_BYTES = 24 * 1024**3
RETENTION_DAYS = 2
FIRST_BOOT_TIMEOUT_SECONDS = 20 * 60
GUEST_LIFECYCLE_BUFFER_BYTES = 64 * 1024
PRODUCER_INTERNAL_TIMEOUT_SECONDS = (
    15                    # qemu-system version
    + 20 * 60             # raw-to-qcow2 conversion
    + FIRST_BOOT_TIMEOUT_SECONDS
    + 20 * 60             # compressed qcow2 conversion
    + 5 * 60              # qemu-img check
    + 30                  # qemu-img info
    + 20                  # bounded QEMU cleanup
)
PRODUCER_COMMAND_TIMEOUT_SECONDS = 70 * 60
REBOOT_INTERNAL_TIMEOUT_SECONDS = (
    30                    # writable overlay creation
    + 10 * 60             # QMP/display deadline
    + 30                  # bounded QMP socket operation
    + 2 * 60              # clean ACPI shutdown
    + 20                  # bounded QEMU cleanup
)
REBOOT_COMMAND_TIMEOUT_SECONDS = 20 * 60
if PRODUCER_INTERNAL_TIMEOUT_SECONDS >= PRODUCER_COMMAND_TIMEOUT_SECONDS:
    raise RuntimeError("Appliance producer outer timeout has no cleanup margin")
if REBOOT_INTERNAL_TIMEOUT_SECONDS >= REBOOT_COMMAND_TIMEOUT_SECONDS:
    raise RuntimeError("Appliance reboot outer timeout has no cleanup margin")
APPLIANCE_CONTAINER_MEMORY_BYTES = 4 * 1024**3
APPLIANCE_FAILURE_MEMORY_PEAK_TOLERANCE_BYTES = 4096
APPLIANCE_CONTROLLER_MEMORY_BYTES = 5 * 1024**3
APPLIANCE_CONTROLLER_MARGIN_BYTES = (
    APPLIANCE_CONTROLLER_MEMORY_BYTES - APPLIANCE_CONTAINER_MEMORY_BYTES
)
APPLIANCE_CONTAINER_LIMITS = {
    "memory.max": str(APPLIANCE_CONTAINER_MEMORY_BYTES),
    "memory.swap.max": "0",
    "cpu.max": "200000 100000",
    "pids.max": "64",
}
FAILURE_LOG_BOUNDS = {
    "producer": {
        "provision-qemu.log": 2 * 1024**2,
        "provision-serial.log": 4 * 1024**2,
    },
    "reboot": {
        "reboot-qemu.log": 2 * 1024**2,
        "reboot-serial.log": 4 * 1024**2,
    },
}
PRODUCER_PARENT_LOG_BOUNDS = {
    "stdout": 1024**2,
    "stderr": 1024**2,
}
FAILURE_REJECTION_REASONS = frozenset({
    "empty", "missing", "oversized", "unsafe", "unreadable", "changed",
})
GUEST_REPORT_STATES = frozenset({
    "absent", "bounded", "empty", "oversized", "unsafe", "unreadable", "changed",
})
PRODUCER_FAILURE_PHASES = frozenset({
    "initialization", "input-validation", "raw-conversion", "first-boot",
    "guest-report", "artifact-compression", "artifact-validation",
})
PRODUCER_PROGRESS_OPERATIONS = (
    "input-validation", "raw-conversion", "first-boot",
    "guest-report", "artifact-compression", "artifact-check",
    "artifact-validation",
)
PRODUCER_FAILURE_KINDS = frozenset({
    "exception", "qemu-exit", "subprocess-exit", "subprocess-timeout",
    "controller-timeout",
})
PRODUCER_INITIALIZATION_PHASES = frozenset({
    "identity", "cgroup-path", "resource-limits", "process-isolation",
    "mount-isolation", "network-isolation", "source-input",
})
PRODUCER_INITIALIZATION_FAILURE_TYPES = frozenset({
    "Exception", "IndexError", "JSONDecodeError", "KeyError", "OSError",
    "TypeError", "ValueError",
})
PRODUCER_SUBPROCESS_TIMEOUTS = {
    "input-validation": frozenset({15}),
    "raw-conversion": frozenset({1200}),
    "artifact-compression": frozenset({300, 1200}),
    "artifact-validation": frozenset({30}),
}
FAILURE_ERROR_CLASSES = frozenset({
    "CalledProcessError", "JSONDecodeError", "MemoryError", "OSError",
    "RuntimeError", "TimeoutError", "TimeoutExpired", "ValueError",
})
CHILD_RESULT_STATES = frozenset({
    "accepted", "missing", "unreadable", "invalid-schema",
    "resource-receipt-rejected", "resource-receipt-one-page-peak",
})
PRODUCER_CONTAINER_NAME = "symbi-interactive-appliance-producer"
PRODUCER_PARENT_COMMAND_NAME = "interactive-appliance-producer"
PRODUCER_ATTEMPT_STAGES = frozenset({
    "producer", "artifact-validation", "reboot-preparation", "reboot",
    "retention", "cleanup",
})
PROVISION_STATUS_PHASES = (
    "selinux-enforcement", "create-fixture-account", "lock-fixture-account",
    "select-graphical-target", "enable-display-manager",
)
GUEST_FAILURE_STATUS_SENTINELS = frozenset({
    "provision-start", "provision-complete", "provision-failed",
    "verifier-start", "verifier-provision-receipt-accepted",
    "verifier-graphical-session-observed", "verifier-walker-observed",
    "verifier-report-write-start", "verifier-report-write-complete", "verifier-failed",
} | {
    f"provision-phase-{outcome}:{phase}"
    for phase in PROVISION_STATUS_PHASES
    for outcome in ("start", "complete", "exit", "timeout", "error")
})
PRODUCER_FAILURE_STATUS_SENTINELS = frozenset({
    f"producer-operation-{outcome}:{operation}"
    for operation in PRODUCER_PROGRESS_OPERATIONS
    for outcome in ("start", "complete")
} | {
    f"producer-operation-failure:{operation}:{kind}"
    for operation, kinds in {
        "input-validation": ("exception", "subprocess-exit", "subprocess-timeout"),
        "raw-conversion": ("exception", "subprocess-exit", "subprocess-timeout"),
        "first-boot": ("exception", "qemu-exit", "controller-timeout"),
        "guest-report": ("exception",),
        "artifact-compression": ("exception", "subprocess-exit", "subprocess-timeout"),
        "artifact-check": ("exception", "subprocess-exit", "subprocess-timeout"),
        "artifact-validation": ("exception", "subprocess-exit", "subprocess-timeout"),
    }.items()
    for kind in kinds
})
PRODUCER_LIFECYCLE_STATES = frozenset({
    "disconnected", "connected-empty", "connected-data", "overflow",
    "reader-error",
})
PRODUCER_LIFECYCLE_STATUS_SENTINELS = frozenset({
    "producer-lifecycle-state:" + state
    for state in PRODUCER_LIFECYCLE_STATES
})
FAILURE_STATUS_SENTINELS = (
    GUEST_FAILURE_STATUS_SENTINELS | PRODUCER_FAILURE_STATUS_SENTINELS
    | PRODUCER_LIFECYCLE_STATUS_SENTINELS
)
FAILURE_CONSOLE_PREFIX = re.compile(
    rb"\A\[[ ]*[0-9]{1,10}\.[0-9]{6}\][ ]+"
    rb"(?:symbi-appliance-provision|symbi-appliance-verify)"
    rb"\[[1-9][0-9]{0,9}\]:[ ]+"
)
SCOPE = (
    "HIGHLY EXPERIMENTAL offline development appliance; no release, signature, "
    "security, containment or production-account qualification"
)
CONTROLLER_STAGES = frozenset({
    "initialization", "fixture-preparation", "producer", "artifact-validation",
    "reboot-preparation", "reboot", "retention", "cleanup",
})
SDDM_CONFIGURATION = """# HIGHLY EXPERIMENTAL disposable development appliance only.
# This locked account has no password or key and is not present in the product image.
[Autologin]
User=symbi-test
Session=symbi.desktop
Relogin=true
"""
TRANSIENT_BOOT_CREDENTIAL = "systemd.unit-dropin.graphical.target~symbi-appliance"
TRANSIENT_BOOT_DROPIN = b"[Unit]\nWants=p.service v.service\n"


def sha256(path):
    with Path(path).open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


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


def failure_log_payload(candidate):
    """Remove only the reviewed journald console envelope from one byte line."""
    if not isinstance(candidate, bytes):
        raise TypeError("Appliance failure log lines must be bytes")
    match = FAILURE_CONSOLE_PREFIX.match(candidate)
    return candidate[match.end():] if match is not None else candidate


def failure_status_sentinels(raw):
    """Return only exact allowlisted lifecycle markers from untrusted bytes."""
    if not isinstance(raw, bytes):
        raise TypeError("Appliance failure log must be bytes")
    observed = set()
    prefix = b"SYMBI_APPLIANCE_STATUS:"
    for line in raw.splitlines():
        candidate = failure_log_payload(line.strip())
        if not candidate.startswith(prefix):
            continue
        try:
            sentinel = candidate[len(prefix):].decode("ascii")
        except UnicodeError:
            continue
        if sentinel in FAILURE_STATUS_SENTINELS:
            observed.add(sentinel)
    return tuple(sorted(observed))


def exact_hash(value, length=64):
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{" + str(length) + r"}", value) is not None


def installer_arguments(manifest_digest):
    if (not isinstance(manifest_digest, str)
            or re.fullmatch(r"sha256:[0-9a-f]{64}", manifest_digest) is None):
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
        "/output/atomic.raw",
    ]


def firmware_arguments(directory=Path("/inputs")):
    if directory != Path("/inputs"):
        raise ValueError("Fixed read-only firmware input mount required")
    files = (
        ("systemd.extra-unit.p.service", "p.service"),
        ("systemd.extra-unit.v.service", "v.service"),
        ("symbi-provision.py", "provision.py"),
        ("symbi-verify.py", "verify.py"),
        ("symbi-expected.json", "expected.json"),
    )
    result = []
    for credential, filename in files:
        name = "opt/io.systemd.credentials/" + credential
        if len(name.encode("ascii")) >= 56:
            raise ValueError("QEMU firmware credential name is too long")
        result += ["-fw_cfg", f"name={name},file={directory / filename}"]
    return result


def transient_boot_arguments():
    """Start fixture units from an in-memory system credential for this boot only."""
    encoded = base64.b64encode(TRANSIENT_BOOT_DROPIN).decode("ascii")
    credential = (
        "io.systemd.credential.binary:" + TRANSIENT_BOOT_CREDENTIAL + "=" + encoded
    )
    return ["-smbios", "type=11,value=" + credential]


def interactive_devices():
    return [
        "-device", "virtio-vga,id=symbi-display",
        "-device", "qemu-xhci,id=symbi-xhci",
        "-device", "usb-kbd,bus=symbi-xhci.0,id=symbi-keyboard",
        "-device", "usb-tablet,bus=symbi-xhci.0,id=symbi-pointer",
        "-device", "virtio-rng-pci,id=symbi-rng",
    ]


def provision_qemu_arguments():
    return [
        "/usr/bin/qemu-system-x86_64", "-machine", "q35,dump-guest-core=off",
        "-accel", "tcg,thread=multi", "-cpu", "max", "-m", "2048M", "-smp",
        "cpus=2,sockets=1,cores=2,threads=1",
        "-nodefaults", "-no-user-config", "-no-reboot",
        "-net", "none",
        "-smbios", "type=1,manufacturer=Symbi-Test,product=Symbi-Interactive-Appliance",
        "-drive", "file=/output/work/provisioned.qcow2,format=qcow2,if=none,id=symbi-disk",
        "-device", "virtio-blk-pci,drive=symbi-disk,id=symbi-root",
        *interactive_devices(),
        "-device", "virtio-serial-pci,id=symbi-serial",
        "-chardev", "file,id=report,path=/output/evidence/guest-report.json",
        "-device", "virtserialport,chardev=report,name=org.symbi.appliance",
        "-chardev", (
            "socket,id=lifecycle,path=/output/work/guest-lifecycle.sock,server=off"
        ),
        "-device", "virtserialport,chardev=lifecycle,name=org.symbi.appliance.lifecycle",
        "-serial", "file:/output/evidence/provision-serial.log",
        "-monitor", "none", "-display", "none",
        *firmware_arguments(), *transient_boot_arguments(),
    ]


def reboot_qemu_arguments():
    return [
        "/usr/bin/qemu-system-x86_64", "-machine", "q35,dump-guest-core=off",
        "-accel", "tcg,thread=multi", "-cpu", "max", "-m", "2048M", "-smp",
        "cpus=2,sockets=1,cores=2,threads=1",
        "-nodefaults", "-no-user-config", "-no-reboot", "-boot", "strict=on",
        "-net", "none",
        "-smbios", "type=1,manufacturer=Symbi-Test,product=Symbi-Interactive-Appliance-Reboot",
        "-drive", "file=/output/reboot-overlay.qcow2,format=qcow2,if=none,id=symbi-disk",
        "-device", "virtio-blk-pci,drive=symbi-disk,id=symbi-root,bootindex=1",
        *interactive_devices(),
        "-serial", "file:/output/reboot-serial.log", "-monitor", "none",
        "-qmp", "unix:/output/qmp.sock,server=on,wait=off", "-display", "none",
    ]


def user_launch_arguments(filename=ARTIFACT_NAME):
    if filename != ARTIFACT_NAME:
        raise ValueError("Fixed appliance filename required")
    return [
        "qemu-system-x86_64", "-machine", "q35", "-accel", "kvm", "-cpu", "host",
        "-m", "4096M", "-smp", "4", "-nodefaults", "-no-user-config", "-net", "none",
        "-drive", f"file={filename},format=qcow2,if=virtio",
        *interactive_devices(), "-display", "gtk,gl=off,grab-on-hover=on",
    ]


def failure_record(source_binding, reason):
    return {
        "schema": 1, "passed": False, "guest_booted": False,
        "graphical_desktop_observed": False, "artifact_retained": False,
        "independent_reboot_passed": False, "os_qualified": False,
        "release_qualified": False, "signature_qualified": False,
        "source_binding": source_binding, "scope": SCOPE,
        "failure": reason,
    }


def validate_lifecycle_capture(value):
    """Validate the content-free summary of the bounded diagnostic reader."""
    return (
        isinstance(value, dict)
        and set(value) == {"connected", "bytes", "overflow", "reader_error"}
        and type(value.get("connected")) is bool
        and type(value.get("bytes")) is int
        and 0 <= value["bytes"] <= GUEST_LIFECYCLE_BUFFER_BYTES
        and type(value.get("overflow")) is bool
        and type(value.get("reader_error")) is bool
        and (not value["overflow"]
             or value["bytes"] == GUEST_LIFECYCLE_BUFFER_BYTES)
        and (value["connected"]
             or (value["bytes"] == 0 and value["overflow"] is False))
    )


def _validate_resource_receipt(value, peak_maximum):
    limit_keys = set(APPLIANCE_CONTAINER_LIMITS)
    final_keys = limit_keys | {"memory.peak", "memory.events", "cpu.stat"}
    if (not isinstance(value, dict) or set(value) != {"limits", "cgroup_final"}
            or value.get("limits") != APPLIANCE_CONTAINER_LIMITS
            or not isinstance(value.get("cgroup_final"), dict)
            or set(value["cgroup_final"]) != final_keys
            or any(value["cgroup_final"].get(name) != expected
                   for name, expected in APPLIANCE_CONTAINER_LIMITS.items())):
        return False
    final = value["cgroup_final"]
    if (any(not isinstance(final.get(name), str) for name in final_keys)
            or not 0 < len(final["memory.peak"]) <= 20
            or re.fullmatch(r"[0-9]+", final["memory.peak"]) is None
            or int(final["memory.peak"]) > peak_maximum
            or not 0 < len(final["memory.events"]) <= 4096
            or not 0 < len(final["cpu.stat"]) <= 4096):
        return False
    for text in (final["memory.events"], final["cpu.stat"]):
        lines = text.splitlines()
        fields = [line.split() for line in lines]
        if (not lines or any(len(items) != 2 for items in fields)
                or len(fields) != len({items[0] for items in fields})
                or any(re.fullmatch(r"[a-z_.]+", items[0]) is None
                       or re.fullmatch(r"[0-9]+", items[1]) is None
                       for items in fields)):
            return False
    events = dict(line.split() for line in final["memory.events"].splitlines())
    if not {"max", "oom", "oom_kill", "oom_group_kill"}.issubset(events):
        return False
    return True


def validate_resource_receipt(value):
    """Validate a success-capable child receipt against the exact 4 GiB limit."""
    return _validate_resource_receipt(value, APPLIANCE_CONTAINER_MEMORY_BYTES)


def classify_failure_resource_receipt(value):
    """Classify bounded failure evidence without relaxing any success receipt."""
    if validate_resource_receipt(value):
        return "accepted"
    tolerated = APPLIANCE_CONTAINER_MEMORY_BYTES + \
        APPLIANCE_FAILURE_MEMORY_PEAK_TOLERANCE_BYTES
    if (_validate_resource_receipt(value, tolerated)
            and int(value["cgroup_final"]["memory.peak"]) == tolerated):
        return "resource-receipt-one-page-peak"
    return "resource-receipt-rejected"


def validate_failure_resource_receipt(value):
    return classify_failure_resource_receipt(value) in {
        "accepted", "resource-receipt-one-page-peak",
    }


def _validate_child_results(value, resources):
    if (not isinstance(value, dict)
            or any(phase not in FAILURE_LOG_BOUNDS for phase in value)
            or not set(resources).issubset(value)):
        return False
    for phase, state in value.items():
        if not isinstance(state, str) or state not in CHILD_RESULT_STATES:
            return False
        receipt = resources.get(phase)
        expected = (classify_failure_resource_receipt(receipt)
                    if receipt is not None else None)
        if state in {"accepted", "resource-receipt-one-page-peak"}:
            if expected != state:
                return False
        elif receipt is not None:
            return False
    return True


def _validate_producer_container(value):
    if value is None:
        return True
    if (not isinstance(value, dict)
            or set(value) != {"name", "State"}
            or value.get("name") != PRODUCER_CONTAINER_NAME
            or not isinstance(value.get("State"), dict)
            or set(value["State"]) != {"ExitCode", "OOMKilled"}
            or type(value["State"].get("ExitCode")) is not int
            or not 0 <= value["State"]["ExitCode"] <= 255
            or type(value["State"].get("OOMKilled")) is not bool):
        return False
    return True


def _validate_producer_initialization(value, source):
    """Validate one untrusted early-child observation bound by the controller."""
    return (
        isinstance(value, dict)
        and set(value) == {
            "authority", "phase", "failure_type", "bytes", "source_binding",
        }
        and value.get("authority") == "untrusted-child-initialization-observation"
        and isinstance(value.get("phase"), str)
        and value["phase"] in PRODUCER_INITIALIZATION_PHASES
        and isinstance(value.get("failure_type"), str)
        and value["failure_type"] in PRODUCER_INITIALIZATION_FAILURE_TYPES
        and type(value.get("bytes")) is int
        and 0 < value["bytes"] <= 4096
        and value.get("source_binding") == source
    )


def _validate_log_observation(item, maximum):
    return (
        isinstance(item, dict)
        and set(item) == {
            "bytes", "authority", "observed_sentinels",
            "observed_error_classes",
        }
        and type(item.get("bytes")) is int
        and 0 < item["bytes"] <= maximum
        and item.get("authority") == "untrusted-log-observation"
        and isinstance(item.get("observed_sentinels"), list)
        and all(isinstance(value, str) for value in item["observed_sentinels"])
        and item["observed_sentinels"] == sorted(set(item["observed_sentinels"]))
        and all(value in FAILURE_STATUS_SENTINELS
                for value in item["observed_sentinels"])
        and isinstance(item.get("observed_error_classes"), list)
        and all(isinstance(value, str)
                for value in item["observed_error_classes"])
        and item["observed_error_classes"] == sorted(
            set(item["observed_error_classes"]))
        and all(value in FAILURE_ERROR_CLASSES
                for value in item["observed_error_classes"])
    )


def _validate_log_inventory(logs, rejected, allowed):
    return (
        isinstance(logs, dict)
        and all(name in allowed for name in logs)
        and isinstance(rejected, dict)
        and all(name in allowed for name in rejected)
        and all(isinstance(reason, str) and reason in FAILURE_REJECTION_REASONS
                for reason in rejected.values())
        and not set(logs).intersection(rejected)
        and set(logs).union(rejected) == set(allowed)
        and all(_validate_log_observation(item, allowed[name])
                for name, item in logs.items())
    )


def _validate_parent_lifecycle_state(value):
    """Bind one optional state to exactly one retained allowlisted marker."""
    logs = value.get("logs")
    if not isinstance(logs, dict):
        return False
    markers = [
        sentinel
        for item in logs.values()
        for sentinel in item["observed_sentinels"]
        if sentinel in PRODUCER_LIFECYCLE_STATUS_SENTINELS
    ]
    if "lifecycle_state" not in value:
        # Legacy diagnostics predate this field and cannot have emitted one of
        # its markers. Omission plus a marker is therefore never compatible.
        return not markers
    state = value["lifecycle_state"]
    if state is None:
        return not markers
    return (
        isinstance(state, str)
        and state in PRODUCER_LIFECYCLE_STATES
        and markers == ["producer-lifecycle-state:" + state]
    )


def _validate_producer_parent_diagnostic(value, source, producer_container):
    """Validate fixed parent-log observations against their controller binding."""
    base_keys = {
        "authority", "source_binding", "producer_container", "logs", "rejected",
    }
    return (
        isinstance(value, dict)
        and set(value) in (base_keys, base_keys | {"lifecycle_state"})
        and value.get("authority") == "controller-bound-parent-log-observation"
        and value.get("source_binding") == source
        and value.get("producer_container") == producer_container
        and _validate_log_inventory(
            value.get("logs"), value.get("rejected"), PRODUCER_PARENT_LOG_BOUNDS,
        )
        and _validate_parent_lifecycle_state(value)
    )


def _validate_failure_diagnostics(value):
    if (not isinstance(value, dict)
            or any(phase not in FAILURE_LOG_BOUNDS for phase in value)):
        return False
    for phase, diagnostic in value.items():
        if (not isinstance(diagnostic, dict)
                or set(diagnostic) != {"result", "logs", "rejected", "guest_report"}):
            return False
        result = diagnostic["result"]
        expected_result_keys = {"failure_type", "producer_status"}
        if phase != "reboot":
            expected_result_keys.add("lifecycle_capture")
        if (not isinstance(result, dict)
                or set(result) != expected_result_keys
                or not isinstance(result["failure_type"], str)
                or re.fullmatch(r"[A-Za-z][A-Za-z0-9_.]{0,63}", result["failure_type"]) is None):
            return False
        producer_status = result["producer_status"]
        if phase == "reboot":
            if producer_status is not None:
                return False
        elif not producer_failure_type_matches(
                producer_status, result["failure_type"]):
            return False
        if phase != "reboot" and not validate_lifecycle_capture(
                result.get("lifecycle_capture")):
            return False
        allowed = FAILURE_LOG_BOUNDS[phase]
        logs, rejected = diagnostic["logs"], diagnostic["rejected"]
        if not _validate_log_inventory(logs, rejected, allowed):
            return False
        guest_report = diagnostic["guest_report"]
        if phase == "reboot":
            if guest_report is not None:
                return False
        elif (not isinstance(guest_report, dict)
              or not isinstance(guest_report.get("state"), str)
              or guest_report.get("state") not in GUEST_REPORT_STATES):
            return False
        elif guest_report["state"] == "bounded":
            if (set(guest_report) != {"state", "bytes"}
                    or type(guest_report["bytes"]) is not int
                    or not 0 < guest_report["bytes"] <= 128 * 1024):
                return False
        elif set(guest_report) != {"state"}:
            return False
    return True


def validate_producer_failure_status(value):
    """Validate structured producer progress without retaining exception text."""
    if (not isinstance(value, dict)
            or set(value) != {
                "phase", "kind", "exit_code", "timeout_seconds", "qemu_exit_code",
            }
            or not isinstance(value.get("phase"), str)
            or value.get("phase") not in PRODUCER_FAILURE_PHASES
            or not isinstance(value.get("kind"), str)
            or value.get("kind") not in PRODUCER_FAILURE_KINDS):
        return False
    for name in ("exit_code", "qemu_exit_code"):
        status = value[name]
        if status is not None and (type(status) is not int or not -255 <= status <= 255):
            return False
    timeout = value["timeout_seconds"]
    if timeout is not None and type(timeout) is not int:
        return False
    phase, kind = value["phase"], value["kind"]
    exit_code, qemu_exit = value["exit_code"], value["qemu_exit_code"]
    if phase in {"initialization", "input-validation", "raw-conversion"}:
        if qemu_exit is not None:
            return False
    elif phase in {
        "guest-report", "artifact-compression", "artifact-validation",
    } and qemu_exit != 0:
        return False
    if phase == "guest-report" and kind != "exception":
        return False
    if kind in {"qemu-exit", "subprocess-exit"}:
        if exit_code in {None, 0} or timeout is not None:
            return False
        if kind == "qemu-exit":
            return phase == "first-boot" and qemu_exit == exit_code
        return phase in {
            "input-validation", "raw-conversion",
            "artifact-compression", "artifact-validation",
        }
    if kind in {"subprocess-timeout", "controller-timeout"}:
        if exit_code is not None or timeout is None:
            return False
        if kind == "controller-timeout":
            return phase == "first-boot" and timeout == FIRST_BOOT_TIMEOUT_SECONDS
        return (phase in PRODUCER_SUBPROCESS_TIMEOUTS
                and timeout in PRODUCER_SUBPROCESS_TIMEOUTS[phase])
    if exit_code is not None or timeout is not None:
        return False
    if phase == "first-boot" and qemu_exit is not None:
        return False
    return True


def producer_failure_type_matches(status, failure_type):
    """Bind typed process status to the matching private exception class."""
    if not validate_producer_failure_status(status):
        return False
    expected = {
        "qemu-exit": "RuntimeError",
        "subprocess-exit": "CalledProcessError",
        "subprocess-timeout": "TimeoutExpired",
        "controller-timeout": "TimeoutError",
    }.get(status["kind"])
    return expected is None or failure_type == expected


def controller_failure_record(source_binding, stage, error_type, cleanup, resources,
                              diagnostics=None, child_results=None,
                              producer_container=None, producer_initialization=None,
                              producer_parent_diagnostic=None):
    """Return a bounded, path-free failure receipt for the hosted controller."""
    source = validate_source_binding(source_binding)
    if stage not in CONTROLLER_STAGES:
        raise ValueError("Invalid appliance controller stage")
    if (not isinstance(error_type, str)
            or re.fullmatch(r"[A-Za-z][A-Za-z0-9_.]{0,63}", error_type) is None):
        raise ValueError("Invalid appliance failure type")
    expected_cleanup = {
        "stage_directory_removed", "user_artifact_absent",
        "screenshot_artifact_absent", "non_controller_evidence_removed",
    }
    if (not isinstance(cleanup, dict) or set(cleanup) != expected_cleanup
            or any(type(value) is not bool for value in cleanup.values())):
        raise ValueError("Invalid appliance cleanup receipt")
    if (not isinstance(resources, dict)
            or any(name not in {"producer", "reboot"} for name in resources)
            or any(not validate_failure_resource_receipt(value)
                   for value in resources.values())):
        raise ValueError("Invalid appliance resource receipt")
    diagnostics = {} if diagnostics is None else diagnostics
    if (not _validate_failure_diagnostics(diagnostics)
            or not set(diagnostics).issubset(resources)):
        raise ValueError("Invalid appliance failure diagnostics")
    child_results = {} if child_results is None else child_results
    if not _validate_child_results(child_results, resources):
        raise ValueError("Invalid appliance child-result state")
    if not _validate_producer_container(producer_container):
        raise ValueError("Invalid appliance producer container state")
    if (producer_initialization is not None
            and not _validate_producer_initialization(producer_initialization, source)):
        raise ValueError("Invalid appliance producer initialization diagnostic")
    if (producer_parent_diagnostic is not None
            and not _validate_producer_parent_diagnostic(
                producer_parent_diagnostic, source, producer_container,
            )):
        raise ValueError("Invalid appliance producer parent diagnostic")
    external_invalidation = (
        stage == "cleanup" and error_type == "AtomicControllerFailure")
    if external_invalidation:
        if (resources or diagnostics or child_results or producer_container is not None
                or producer_initialization is not None
                or producer_parent_diagnostic is not None):
            raise ValueError("External appliance invalidation retained child state")
    elif stage in PRODUCER_ATTEMPT_STAGES:
        if set(child_results) != set(FAILURE_LOG_BOUNDS):
            raise ValueError("Incomplete appliance child-result state")
        if producer_container is None:
            raise ValueError("Missing appliance producer container state")
        if producer_initialization is not None:
            if (stage != "producer" or error_type != "CalledProcessError"
                    or child_results != {"producer": "missing", "reboot": "missing"}
                    or resources or diagnostics
                    or producer_container["State"]["ExitCode"] == 0
                    or producer_parent_diagnostic is not None):
                raise ValueError("Unexpected appliance producer initialization diagnostic")
        if producer_parent_diagnostic is not None:
            if (stage != "producer" or error_type != "CalledProcessError"
                    or child_results != {"producer": "missing", "reboot": "missing"}
                    or resources or diagnostics
                    or producer_container["State"]["ExitCode"] == 0
                    or producer_initialization is not None):
                raise ValueError("Unexpected appliance producer parent diagnostic")
    elif (child_results not in ({}, {"producer": "missing", "reboot": "missing"})
          or producer_container is not None or producer_initialization is not None
          or producer_parent_diagnostic is not None):
        raise ValueError("Unexpected pre-producer appliance child state")
    result = failure_record(source, error_type)
    result.update({
        "stage": stage,
        "source": {"commit": source["source_commit"], "tree": source["source_tree"]},
        "cleanup": cleanup,
        "resources": resources,
        "diagnostics": diagnostics,
        "child_results": child_results,
        "producer_container": producer_container,
    })
    if producer_initialization is not None:
        result["producer_initialization"] = producer_initialization
    if producer_parent_diagnostic is not None:
        result["producer_parent_diagnostic"] = producer_parent_diagnostic
    return result


def validate_source_binding(value):
    keys = {
        "repository", "source_commit", "image_source_commit", "image_run_id",
        "image_artifact_id", "image_artifact_sha256", "oci_manifest_digest",
        "installed_raw_sha256", "source_tree",
    }
    if (not isinstance(value, dict) or set(value) != keys
            or value.get("repository") != "ThirdKeyAI/symbi-os"
            or not exact_hash(value.get("source_commit"), 40)
            or not exact_hash(value.get("source_tree"), 40)
            or not exact_hash(value.get("image_source_commit"), 40)
            or type(value.get("image_run_id")) is not int or value["image_run_id"] <= 0
            or type(value.get("image_artifact_id")) is not int or value["image_artifact_id"] <= 0
            or not exact_hash(value.get("image_artifact_sha256"))
            or not isinstance(value.get("oci_manifest_digest"), str)
            or not value["oci_manifest_digest"].startswith("sha256:")
            or not exact_hash(value["oci_manifest_digest"][7:])
            or not exact_hash(value.get("installed_raw_sha256"))):
        raise ValueError("Incomplete appliance source binding")
    return value


def validate_guest_report(report, expected, probe_hash, expected_hash):
    source = validate_source_binding(expected.get("source_binding"))
    walker_launch = {
        "unit": "symbi-appliance-walker.service",
        "executable": "/usr/bin/walker",
        "observed": True,
        "stop_succeeded": True,
        "stopped": True,
        "timeout_seconds": 30,
        "limits": {
            "memory_max": "512M", "memory_swap_max": "0",
            "cpu_quota": "100%", "tasks_max": "64",
            "runtime_max_seconds": "60", "no_new_privileges": "yes",
        },
    }
    try:
        valid = (
            isinstance(report, dict) and report.get("schema") == 1
            and report.get("nonce") == expected["nonce"]
            and report.get("source_binding") == source
            and report.get("probe_sha256") == probe_hash
            and report.get("expected_sha256") == expected_hash
            and report.get("passed") is True and report.get("guest_booted") is True
            and report.get("graphical_desktop_observed") is True
            and report.get("os_qualified") is False
            and report.get("release_qualified") is False
            and report.get("signature_qualified") is False
            and report.get("network_interfaces") == ["lo"]
            and report.get("default_target") == "graphical.target"
            and report.get("display_manager") == "sddm.service"
            and report.get("session") == "symbi.desktop"
            and report.get("interactive_devices") == {
                "virtio_gpu": True, "usb_keyboard": True, "usb_pointer": True,
            }
            and report.get("fixture_user") == {
                "name": USERNAME, "password_locked": True, "non_wheel": True,
                "authorized_keys_absent": True,
            }
            and report.get("fixture_cleanup") == {
                "persistent_boot_wants_absent": True, "persistent_scripts_absent": True,
                "persistent_units_absent": True, "credentials_absent": True,
            }
            and report.get("desktop_components") == {
                "Hyprland": True, "Waybar": True, "Walker": True,
                "portal": True, "first_login_seeded": True,
            }
            and report.get("walker_launch") == walker_launch
            and report.get("scope") == SCOPE
            and "failure" not in report
        )
    except (KeyError, TypeError):
        valid = False
    if not valid:
        raise ValueError("Guest graphical appliance report is incomplete or unbound")
    return report


def validate_reboot_report(report, source_binding, artifact):
    source = validate_source_binding(source_binding)
    screenshot = report.get("screenshot") if isinstance(report, dict) else None
    if (not isinstance(report, dict) or report.get("schema") != 1
            or report.get("passed") is not True or report.get("guest_booted") is not True
            or report.get("nonblank_display_observed") is not True
            or report.get("artifact_retained") is not True
            or report.get("independent_reboot_passed") is not True
            or report.get("os_qualified") is not False
            or report.get("release_qualified") is not False
            or report.get("signature_qualified") is not False
            or report.get("source_binding") != source
            or report.get("artifact_before") != artifact
            or report.get("artifact_after") != artifact
            or report.get("command") != reboot_qemu_arguments()
            or not isinstance(screenshot, dict)
            or set(screenshot) != {"bytes", "sha256", "width", "height", "sampled_colors",
                                   "boot_elapsed_seconds"}
            or type(screenshot.get("bytes")) is not int or not 0 < screenshot["bytes"] <= 4*1024**2
            or not exact_hash(screenshot.get("sha256"))
            or type(screenshot.get("width")) is not int or not 320 <= screenshot["width"] <= 4096
            or type(screenshot.get("height")) is not int or not 200 <= screenshot["height"] <= 2160
            or type(screenshot.get("sampled_colors")) is not int or screenshot["sampled_colors"] < 2
            or type(screenshot.get("boot_elapsed_seconds")) is not int
            or not 90 <= screenshot["boot_elapsed_seconds"] <= 600
            or report.get("scope") != SCOPE or "failure" in report):
        raise ValueError("Independent retained-byte reboot did not pass")
    return report


def build_manifest(source_binding, artifact, producer, reboot, now=None):
    source = validate_source_binding(source_binding)
    validate_reboot_report(reboot, source, artifact)
    if (not isinstance(producer, dict) or producer.get("passed") is not True
            or producer.get("guest_booted") is not True
            or producer.get("graphical_desktop_observed") is not True
            or producer.get("artifact_retained") is not True
            or producer.get("independent_reboot_passed") is not False
            or producer.get("os_qualified") is not False
            or producer.get("release_qualified") is not False
            or producer.get("signature_qualified") is not False
            or producer.get("source_binding") != source):
        raise ValueError("Producer result is incomplete")
    if (not isinstance(artifact, dict)
            or set(artifact) != {"name", "bytes", "sha256", "format", "compression", "virtual_bytes"}
            or artifact.get("name") != ARTIFACT_NAME
            or type(artifact.get("bytes")) is not int or not 0 < artifact["bytes"] <= VIRTUAL_DISK_BYTES
            or not exact_hash(artifact.get("sha256")) or artifact.get("format") != "qcow2"
            or artifact.get("compression") != "qcow2-zlib-clusters"
            or artifact.get("virtual_bytes") != VIRTUAL_DISK_BYTES):
        raise ValueError("Invalid compressed appliance artifact binding")
    current = now or datetime.now(timezone.utc)
    if current.tzinfo is None:
        raise ValueError("Timezone-aware manifest time required")
    expires = current.astimezone(timezone.utc) + timedelta(days=RETENTION_DAYS)
    return {
        "schema": 1, "highly_experimental": True, "passed": True,
        "guest_booted": True, "graphical_desktop_observed": True,
        "artifact_retained": True, "independent_reboot_passed": True,
        "os_qualified": False, "release_qualified": False,
        "signature_qualified": False, "signed": False,
        "source_binding": source, "disk": artifact,
        "fixture_user": {
            "name": USERNAME, "password_locked": True, "non_wheel": True,
            "authorized_keys_absent": True, "login": "SDDM development-only autologin",
        },
        "network": "none", "retention_days": RETENTION_DAYS,
        "expires_at": expires.isoformat().replace("+00:00", "Z"),
        "reboot": {
            "nonblank_display_observed": True,
            "artifact_sha256_before": reboot["artifact_before"]["sha256"],
            "artifact_sha256_after": reboot["artifact_after"]["sha256"],
            "screenshot": reboot["screenshot"],
        },
        "launch": user_launch_arguments(), "scope": SCOPE,
        "warnings": [
            "HIGHLY EXPERIMENTAL development artifact; do not use for real data or accounts.",
            "The disk is unsigned and is separate from every release and security qualification claim.",
            "The disposable account is locked and has no password or SSH key; SDDM autologin is appliance-only.",
            "The first slice has no virtual NIC. QEMU networking must remain disabled.",
        ],
    }
