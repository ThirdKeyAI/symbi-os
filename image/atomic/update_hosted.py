"""Prepare an exact predecessor and exercise signed update plus booted rollback."""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import uuid

from image.atomic.contract import (create_disk, directory_source, installer_mounts,
                                   installer_policy, require_disk, sha256, unique_json,
                                   unpack_oci)
from image.atomic.update_contract import (NEGATIVE_CASES, NEGATIVE_UPDATE_SOURCE,
                                          POSITIVE_OVERLAY_CASE,
                                          negative_signature_payloads,
                                          load_retained_preflight_evidence,
                                          require_update_base, update_policy,
                                          validate_artifact_metadata,
                                          validate_controller_identity,
                                          validate_report)
from image.atomic.update_boot import (MAX_COLLECTOR_DIAGNOSTIC, MAX_QEMU_LOG,
                                      MAX_SERIAL_LOG,
                                      TRANSITION_COLLECTOR_STAGES,
                                      positive_qemu_command,
                                      validate_collector_diagnostic,
                                      validate_transition_failure_report)
from image.atomic.update_process import TIMEOUT_SECONDS
from image.boot.inputs import unpack_desktop_image
from image.variants import require_variant, update_base_lock_path


MAX_SOURCE_BYTES = 13 * 1024**3
MAX_PUBLIC_OUTPUT_BYTES = 2 * 1024**2
LIFECYCLE_MARKER = b"SYMBI_UPDATE_LIFECYCLE="
LIFECYCLE_BOUNDARIES = {
    (): "unobserved",
    ("b-enter",): "b-entered",
    ("b-enter", "b-success"): "b-succeeded",
    ("b-enter", "f-enter"): "f-entered",
    ("b-enter", "f-enter", "f-success"): "f-succeeded",
    ("b-enter", "f-enter", "f-stop"): "f-stopped",
    ("b-enter", "f-enter", "f-success", "f-stop"): "f-stopped",
    ("b-enter", "b-success", "o-enter"): "o-entered",
    ("b-enter", "b-success", "o-enter", "o-success"): "o-succeeded",
    ("b-enter", "b-success", "o-enter", "o-stop"): "o-stopped",
    ("b-enter", "b-success", "o-enter", "o-success", "o-stop"): "o-stopped",
}


def _output_observation(name, raw, maximum):
    if raw is None:
        return {"name": name, "state": "absent", "bytes": 0, "sha256": None}
    if not isinstance(raw, bytes):
        raise ValueError("output observation requires bytes")
    if raw == b"":
        return {"name": name, "state": "empty", "bytes": 0,
                "sha256": hashlib.sha256(b"").hexdigest()}
    if len(raw) > maximum:
        return {"name": name, "state": "oversized", "bytes": len(raw),
                "sha256": None}
    return {"name": name, "state": "ready", "bytes": len(raw),
            "sha256": hashlib.sha256(raw).hexdigest()}


def _matches_output_observation(candidate, expected):
    return (isinstance(candidate, dict)
            and set(candidate) == {"name", "state", "bytes", "sha256"}
            and isinstance(candidate.get("name"), str)
            and isinstance(candidate.get("state"), str)
            and type(candidate.get("bytes")) is int
            and (candidate.get("sha256") is None
                 or isinstance(candidate.get("sha256"), str))
            and candidate == expected)


def _lifecycle_observation(raw):
    """Normalize fixed console receipts without retaining surrounding output."""
    if not isinstance(raw, bytes):
        raise ValueError("lifecycle observation requires bytes")
    events = []
    marker_count = 0
    invalid = False
    for line in raw.split(b"\n"):
        line = line.removesuffix(b"\r")
        occurrences = line.count(LIFECYCLE_MARKER)
        if occurrences == 0:
            continue
        marker_count += occurrences
        if occurrences != 1:
            invalid = True
            continue
        value = line.split(LIFECYCLE_MARKER, 1)[1]
        try:
            event = value.decode("ascii")
        except UnicodeDecodeError:
            invalid = True
            continue
        events.append(event)
    sequence = tuple(events)
    if invalid or sequence not in LIFECYCLE_BOUNDARIES:
        return {"state": "invalid", "events": [], "last_event": None,
                "boundary": "invalid", "marker_count": marker_count}
    if not sequence:
        return {"state": "absent", "events": [], "last_event": None,
                "boundary": LIFECYCLE_BOUNDARIES[sequence], "marker_count": 0}
    return {"state": "valid", "events": list(sequence),
            "last_event": sequence[-1],
            "boundary": LIFECYCLE_BOUNDARIES[sequence],
            "marker_count": marker_count}


def _controller_output_names():
    public = {"result.json"}
    overlays = {"same-path-positive.qcow2", "guest.qcow2",
                "same-path-positive-collector.jsonl"}
    public.update({"prepare-same-path-positive.qcow2.log",
                   "qemu-same-path-positive.log",
                   "same-path-positive-serial.log", "same-path-positive.json",
                   "prepare-guest.qcow2.log"})
    for case in NEGATIVE_CASES:
        label = "negative-" + case
        overlays.add(label + ".qcow2")
        public.update({"prepare-" + label + ".qcow2.log", "qemu-" + label + ".log",
                       label + "-serial.log", label + ".json"})
    for index in range(3):
        label = str(index)
        public.update({"qemu-" + label + ".log", "serial-" + label + ".log",
                       "phase-" + label + ".json"})
    return public, overlays


def _read_bounded_regular(path, maximum=MAX_PUBLIC_OUTPUT_BYTES):
    flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NONBLOCK
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    descriptor = os.open(path, flags)
    try:
        before = os.fstat(descriptor)
        if (not stat.S_ISREG(before.st_mode) or before.st_nlink != 1
                or before.st_size > maximum):
            raise ValueError("unsafe or oversized update controller output: " + path.name)
        chunks = []
        remaining = maximum + 1
        while remaining:
            chunk = os.read(descriptor, min(128 * 1024, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        raw = b"".join(chunks)
        after = os.fstat(descriptor)
        if (len(raw) != before.st_size or before.st_dev != after.st_dev
                or before.st_ino != after.st_ino or before.st_size != after.st_size
                or before.st_mode != after.st_mode or after.st_nlink != 1
                or before.st_mtime_ns != after.st_mtime_ns
                or before.st_ctime_ns != after.st_ctime_ns):
            raise ValueError("update controller output changed while retained: " + path.name)
        return raw
    finally:
        os.close(descriptor)


def _missing_report_diagnostic(controller, payloads):
    """Bind one clean QEMU exit with no report to content-free metadata."""
    if controller.get("failure") != "ValueError: missing bounded update phase report":
        return None
    command = positive_qemu_command()
    command_hash = hashlib.sha256(json.dumps(
        command, separators=(",", ":")).encode()).hexdigest()
    if controller.get("commands") != [command]:
        return None
    inputs = controller.get("inputs")
    expected_inputs = {
        "update_boot.py", "update_boot_failure.py",
        "expected.json", "update-policy.json", "update-o.service", "s.service",
        "update-b.service", "update-f.service", "expected-positive.json",
        *("expected-" + case + ".json" for case in NEGATIVE_CASES),
    }
    if (not isinstance(inputs, dict) or set(inputs) != expected_inputs
            or any(not isinstance(value, str)
                   or re.fullmatch(r"[a-f0-9]{64}", value) is None
                   for value in inputs.values())):
        return None
    report_name = "same-path-positive.json"
    report_raw = payloads.get(report_name) if report_name in payloads else None
    if report_raw is not None and not isinstance(report_raw, bytes):
        return None
    report = _output_observation(report_name, report_raw, 128 * 1024)
    if report_raw not in (None, b""):
        return None
    collector_name = "same-path-positive-collector.jsonl"
    collector_raw = payloads.get(collector_name)
    if collector_raw is not None and not isinstance(collector_raw, bytes):
        return None
    collector = _output_observation(
        collector_name, collector_raw, MAX_COLLECTOR_DIAGNOSTIC)
    collector_events = None
    collector_prefix_validated = False
    collector_stream_validated = False
    if collector["state"] == "ready":
        try:
            collector_events = validate_collector_diagnostic(
                collector_raw, inputs["update_boot_failure.py"])
        except ValueError:
            collector_events = None
        if collector_events is not None:
            collector_prefix_validated = True
            collector_stream_validated = collector_events["suffix"] is None
            if (isinstance(collector_events.get("terminal"), dict)
                    and collector_events["terminal"].get("event")
                    == "collector-completed"):
                return None
    elif collector["state"] not in {"absent", "empty"}:
        return None
    log_name = "qemu-same-path-positive.log"
    log_raw = payloads.get(log_name) if log_name in payloads else None
    serial_name = "same-path-positive-serial.log"
    serial_raw = payloads.get(serial_name) if serial_name in payloads else None
    if ((log_raw is not None and not isinstance(log_raw, bytes))
            or (serial_raw is not None and not isinstance(serial_raw, bytes))):
        return None
    log = _output_observation(log_name, log_raw, MAX_QEMU_LOG)
    serial = _output_observation(serial_name, serial_raw, MAX_SERIAL_LOG)
    lifecycle = _lifecycle_observation(serial_raw or b"")
    phase = controller.get("phase_failure")
    phase_report = phase.get("report") if isinstance(phase, dict) else None
    phase_collector = phase.get("collector") if isinstance(phase, dict) else None
    phase_log = phase.get("log") if isinstance(phase, dict) else None
    phase_serial = phase.get("serial") if isinstance(phase, dict) else None
    if (not isinstance(phase, dict) or set(phase) != {
            "label", "command_sha256", "exit_code", "log_name", "serial_name",
            "log", "serial", "report", "collector",
            }
            or phase.get("label") != "same-path-positive"
            or phase.get("command_sha256") != command_hash
            or type(phase.get("exit_code")) is not int
            or phase.get("exit_code") != 0
            or phase.get("log_name") != log_name
            or phase.get("serial_name") != serial_name
            or not _matches_output_observation(phase_log, log)
            or not _matches_output_observation(phase_serial, serial)
            or not _matches_output_observation(phase_report, report)
            or not _matches_output_observation(phase_collector, collector)):
        return None
    cleanup = controller.get("child_cleanup")
    if (not isinstance(cleanup, dict)
            or set(cleanup) != {"attempted", "terminated", "killed", "errors"}
            or any(type(cleanup.get(name)) is not bool
                   for name in ("attempted", "terminated", "killed"))
            or cleanup != {"attempted": False, "terminated": False,
                           "killed": False, "errors": []}):
        return None
    limits = controller.get("limits")
    final = controller.get("cgroup_final")
    expected_limits = {"memory.max": "3221225472", "memory.swap.max": "0",
                       "cpu.max": "200000 100000", "pids.max": "64"}
    if (not isinstance(limits, dict)
            or limits != expected_limits
            or not isinstance(final, dict)
            or set(final) != {*expected_limits, "memory.peak", "memory.events",
                              "cpu.stat"}
            or any(not isinstance(value, str) for value in final.values())
            or any(final.get(name) != value
                   for name, value in expected_limits.items())
            or re.fullmatch(r"[0-9]+", final["memory.peak"]) is None
            or not final["cpu.stat"].strip()):
        return None
    events = {}
    for line in final["memory.events"].splitlines():
        fields = line.split()
        if (len(fields) != 2 or fields[0] in events
                or re.fullmatch(r"[0-9]+", fields[1]) is None):
            return None
        events[fields[0]] = fields[1]
    expected_event_names = {"low", "high", "max", "oom", "oom_kill",
                            "oom_group_kill", "sock_throttled"}
    if set(events) != expected_event_names:
        return None
    published_event_names = {"max", "oom", "oom_kill", "oom_group_kill"}
    diagnostic = {
        "schema": 1, "passed": False, "release_qualified": False,
        "diagnostic": "missing-update-phase-report",
        "scope": "Content-free transport diagnostics; no transition or update claim",
        "phase": "same-path-positive",
        "process": {"command_sha256": command_hash, "exit_code": 0,
                    "cleanup_signal_sent": False},
        "report": report,
        "outputs": {"qemu": log, "serial": serial,
                    "lifecycle": lifecycle},
        "collector": {"observation": collector,
                      "prefix_validated": collector_prefix_validated,
                      "stream_validated": collector_stream_validated,
                      "events": collector_events},
        "inputs": inputs,
        "resources": {"cpu.max": final["cpu.max"],
                      "memory.max": final["memory.max"],
                      "memory.peak": final["memory.peak"],
                      "memory.swap.max": final["memory.swap.max"],
                      "pids.max": final["pids.max"],
                      "memory.events": {name: events[name]
                                        for name in sorted(published_event_names)}},
    }
    raw = (json.dumps(diagnostic, sort_keys=True, separators=(",", ":"))
           + "\n").encode()
    return raw, collector_prefix_validated, collector_stream_validated


def _fixed_missing_report_controller(inputs, collector_prefix_validated,
                                     collector_stream_validated):
    result = {
        "schema": 1, "passed": False, "guest_booted": False,
        "release_qualified": False, "active_phase": "same-path-positive",
        "failure": "same-path-positive exited without a report; compact diagnostic validated",
        "negative_reports": [], "phase_reports": [],
        "inputs": {name: inputs[name] for name in (
            "update_boot.py", "update_boot_failure.py")},
        "phase_diagnostic_validated": True,
        "collector_prefix_validated": collector_prefix_validated,
        "collector_stream_validated": collector_stream_validated,
        "transition_failure_validated": False,
    }
    return (json.dumps(result, sort_keys=True, separators=(",", ":")) + "\n").encode()


def _validated_transition_report_evidence(report_raw, collector_raw, runner_hash):
    """Bind the retained report bytes to its completed diagnostic stages."""
    report_observation = {
        "name": "same-path-positive.json",
        "state": "ready",
        "bytes": len(report_raw),
        "sha256": hashlib.sha256(report_raw).hexdigest(),
    }
    if not isinstance(collector_raw, bytes):
        return None
    try:
        collector = validate_collector_diagnostic(collector_raw, runner_hash)
    except (TypeError, ValueError):
        return None
    expected_terminal = {
        "event": "collector-completed",
        "stage": TRANSITION_COLLECTOR_STAGES[-1],
        "report": {key: report_observation[key]
                   for key in ("bytes", "sha256")},
    }
    if (collector.get("suffix") is not None
            or collector.get("stages") != list(TRANSITION_COLLECTOR_STAGES)
            or collector.get("terminal") != expected_terminal):
        return None
    return {
        "report_declared_stages": list(TRANSITION_COLLECTOR_STAGES[:-1]),
        "collector_observed_stages": list(TRANSITION_COLLECTOR_STAGES),
        "report": report_observation,
        "collector_terminal": expected_terminal,
    }


def _transition_failure_publication(payloads):
    """Select only safe same-path failure payloads, or the ordinary-path sentinel."""
    controller_raw = payloads.get("result.json")
    report_raw = payloads.get("same-path-positive.json")
    if controller_raw is None:
        raise ValueError("missing update controller result")
    try:
        controller = unique_json(controller_raw)
    except (UnicodeError, ValueError) as error:
        raise ValueError("invalid update controller result") from error
    try:
        report = unique_json(report_raw) if report_raw is not None else None
    except (UnicodeError, ValueError):
        report = None
    active_same_path = controller.get("active_phase") == "same-path-positive"
    report_claimed = (isinstance(report, dict)
                      and report.get("diagnostic") == "bootc-transition-probe-failure")
    embedded = controller.get("transition_failure")
    if not active_same_path:
        if report_claimed or embedded is not None:
            raise ValueError("transition failure evidence escaped its controller phase")
        return None
    failure = controller.get("failure")
    inputs = controller.get("inputs")
    runner_hash = (inputs.get("update_boot_failure.py")
                   if isinstance(inputs, dict) else None)
    if (not isinstance(runner_hash, str) or len(runner_hash) != 64
            or any(character not in "0123456789abcdef" for character in runner_hash)):
        raise ValueError("transition diagnostic runner hash is absent")
    if (type(controller.get("schema")) is not int
            or controller.get("schema") != 1
            or controller.get("passed") is not False
            or controller.get("guest_booted") is not False
            or controller.get("release_qualified") is not False
            or controller.get("negative_reports") != []
            or controller.get("phase_reports") != []
            or "same_path_positive_control" in controller
            or not isinstance(failure, str)
            or not 0 < len(failure.encode()) <= 512
            or any(character < " " or character > "~" for character in failure)):
        return [("controller-result.json",
                 _fixed_transition_failure_controller(runner_hash, False))]
    validated_embedded = None
    if embedded is not None:
        validated_embedded = validate_transition_failure_report(embedded, runner_hash)
    if not report_claimed:
        diagnostic_result = _missing_report_diagnostic(controller, payloads)
        if diagnostic_result is not None:
            diagnostic, prefix_validated, stream_validated = diagnostic_result
            return [("controller-result.json",
                     _fixed_missing_report_controller(
                         controller["inputs"], prefix_validated,
                         stream_validated)),
                    ("same-path-positive-diagnostic.json", diagnostic)]
        return [("controller-result.json",
                 _fixed_transition_failure_controller(runner_hash, False))]
    try:
        validated = validate_transition_failure_report(report, runner_hash)
    except ValueError:
        if validated_embedded is not None:
            raise ValueError("separate transition failure report differs from controller")
        return [("controller-result.json",
                 _fixed_transition_failure_controller(runner_hash, False))]
    if (validated_embedded != validated
            or failure
            != "RuntimeError: bootc transition probe failed; inspect bounded report"):
        return [("controller-result.json",
                 _fixed_transition_failure_controller(runner_hash, False))]
    diagnostic_evidence = _validated_transition_report_evidence(
        report_raw, payloads.get("same-path-positive-collector.jsonl"),
        runner_hash)
    if diagnostic_evidence is None:
        return [("controller-result.json",
                 _fixed_transition_failure_controller(runner_hash, False))]
    return [
        ("controller-result.json",
         _fixed_transition_failure_controller(
             runner_hash, True, diagnostic_evidence)),
        ("same-path-positive.json", report_raw),
    ]


def _fixed_transition_failure_controller(runner_hash, report_validated,
                                         diagnostic_evidence=None):
    """Serialize only fixed controller facts for the diagnostic publication path."""
    if report_validated != (diagnostic_evidence is not None):
        raise ValueError("transition diagnostic publication is inconsistent")
    result = {
        "schema": 1,
        "passed": False,
        "guest_booted": False,
        "release_qualified": False,
        "active_phase": "same-path-positive",
        "failure": ("same-path-positive failed; bounded transition report validated"
                    if report_validated else
                    "same-path-positive failed; bounded transition report unavailable or rejected"),
        "negative_reports": [],
        "phase_reports": [],
        "inputs": {"update_boot_failure.py": runner_hash},
        "transition_failure_validated": report_validated,
    }
    if diagnostic_evidence is not None:
        result["diagnostic_evidence"] = diagnostic_evidence
    return (json.dumps(result, sort_keys=True, separators=(",", ":")) + "\n").encode()


def retain_controller_output(output, evidence):
    """Copy only bounded direct diagnostics; never retain guest disk overlays."""
    output, evidence = Path(output), Path(evidence)
    public, overlays = _controller_output_names()
    allowed = public | overlays
    names = set()
    for path in output.iterdir():
        if path.name not in allowed:
            raise ValueError("unexpected update controller output: " + path.name)
        names.add(path.name)
    retained = []
    def retained_maximum(name):
        if name.endswith("-collector.jsonl"):
            return MAX_COLLECTOR_DIAGNOSTIC
        if name == "qemu-same-path-positive.log":
            return MAX_QEMU_LOG
        return MAX_PUBLIC_OUTPUT_BYTES

    cached = {name: _read_bounded_regular(
                  output / name, retained_maximum(name))
              for name in ("result.json", "same-path-positive.json",
                           "same-path-positive-collector.jsonl",
                           "qemu-same-path-positive.log",
                           "same-path-positive-serial.log")
              if name in names}
    payloads = _transition_failure_publication(cached)
    if payloads is None:
        payloads = []
        for name in sorted(names & public):
            raw = cached.get(name)
            if raw is None:
                raw = _read_bounded_regular(output / name)
            target_name = "controller-result.json" if name == "result.json" else name
            payloads.append((target_name, raw))
    for name, raw in payloads:
        target = evidence / name
        with target.open("xb") as stream:
            stream.write(raw)
        retained.append(name)
    return retained


def _sign_source(root, group, podman, image_id, storage, containers, run,
                 source, manifest_digest, prefix):
    inputs = storage / (prefix + "-signer-input")
    inputs.mkdir(mode=0o755)
    for name in ("sign.py", "contract.py"):
        shutil.copyfile(root / "image/atomic" / name, inputs / name)
        (inputs / name).chmod(0o644)
    shutil.copyfile(root / "image/launcher/probes/bounded_process.py",
                    inputs / "bounded_process.py")
    shutil.copyfile(source / "manifest.json", inputs / "manifest.json")
    (inputs / "sign.json").write_text(json.dumps({"manifest_digest": manifest_digest}) + "\n")
    output = storage / (prefix + "-signer-output")
    output.mkdir(mode=0o700)
    os.chown(output, 10001, 10001)
    name = "symbi-atomic-" + prefix + "-signer"
    containers.append(name)
    common = ["--pull=never", "--network=none", "--pid=private",
              "--cgroup-parent=/" + str(group.relative_to("/sys/fs/cgroup")),
              "--env=LANG=C.UTF-8", "--env=PYTHONDONTWRITEBYTECODE=1"]
    command = podman + ["run", "--rm", "--name=" + name, *common, "--read-only",
                        "--user=10001:10001", "--cap-drop=ALL",
                        "--security-opt=no-new-privileges", "--memory=1g",
                        "--memory-swap=1g", "--cpus=1", "--pids-limit=64",
                        "--mount", f"type=bind,src={inputs},dst=/inputs,ro",
                        "--mount", f"type=bind,src={output},dst=/output",
                        "--env=HOME=/output", "--entrypoint=/usr/bin/python3",
                        image_id, "/inputs/sign.py"]
    run("sign-" + prefix + "-source", command, 480)
    result = unique_json((output / "evidence/result.json").read_bytes())
    controls = {case: True for case in
                ("unsigned", "wrong-key", "wrong-reference", "altered-signature")}
    if (result.get("passed") is not True or result.get("release_qualified") is not False
            or result.get("source_manifest_digest") != manifest_digest
            or result.get("private_keys_removed") is not True
            or result.get("positive_policy_control") is not True
            or result.get("negative_controls") != controls
            or sha256(output / "good-public.asc") != result.get("public_key_sha256")
            or sha256(output / "signature-1") != result.get("signature_sha256")):
        raise ValueError("predecessor source authentication acceptance incomplete")
    negative_signature_payloads(output, result)
    shutil.copyfile(output / "signature-1", source / "signature-1")
    return output, result


def _prepare_source_disk(source, storage, run):
    staging = storage / "update-source-tree"
    disk = storage / "update-source.raw"
    if staging.exists() or disk.exists():
        raise ValueError("update source staging must be new")
    root = staging / "source"
    root.mkdir(mode=0o700, parents=True)
    total = 0
    entries = 0
    for path in sorted(source.iterdir()):
        info = path.lstat()
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink < 1
                or path.name in (".", "..") or "/" in path.name):
            raise ValueError("update source contains a linked directory or special file")
        entries += 1
        total += info.st_size
        if entries > 4096 or total > MAX_SOURCE_BYTES:
            raise ValueError("update source exceeds its bounded inventory")
        os.link(path, root / path.name, follow_symlinks=False)
    if not (root / "manifest.json").is_file() or not (root / "signature-1").is_file():
        raise ValueError("update source lacks its signed manifest")
    size = max(1024**3, ((total * 6 // 5 + 512 * 1024**2 + 4095) // 4096) * 4096)
    if size > 16 * 1024**3:
        raise ValueError("update filesystem would exceed 16 GiB")
    descriptor = os.open(disk, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, 0o600)
    try:
        os.ftruncate(descriptor, size)
    finally:
        os.close(descriptor)
    filesystem_uuid = str(uuid.uuid4())
    try:
        run("update-source-filesystem",
            ["/usr/sbin/mkfs.ext4", "-q", "-F", "-m", "0", "-L", "SYMBIUPDATE",
             "-U", filesystem_uuid, "-E", "lazy_itable_init=0,lazy_journal_init=0",
             "-d", str(staging), str(disk)], 1200)
        fields = {}
        for line in run("update-source-identity",
                        ["/usr/sbin/blkid", "-p", "-o", "export", str(disk)], 30).stdout.splitlines():
            key, value = line.split("=", 1)
            if key in fields:
                raise ValueError("duplicate update filesystem identity")
            fields[key] = value
        if fields.get("TYPE") != "ext4" or fields.get("LABEL") != "SYMBIUPDATE" or fields.get("UUID") != filesystem_uuid:
            raise ValueError("update filesystem identity differs")
        os.chmod(disk, 0o444)
        return disk, {"bytes": disk.stat().st_size, "sha256": sha256(disk),
                      "filesystem": "ext4", "label": "SYMBIUPDATE",
                      "uuid": filesystem_uuid, "serial": "SYMBIUPDATE",
                      "entries": entries,
                      "payload_bytes": total}
    finally:
        shutil.rmtree(staging)


def _retained_predecessor_controller(config, selected, reports):
    """Bind the promoted controller to the exact predecessor preflight."""
    try:
        manifest = selected["manifest"]
        preflight = config["preflight"]
        inspect = reports["inspect"]
        prepare = reports["prepare"]
        variant = require_variant(config.get("variant"))
        common = {
            "source_commit": preflight["source_commit"],
            "image_source_commit": selected["tested_commit"],
            "variant": variant,
            "base": manifest["base"],
        }
        for phase, report in reports.items():
            if (not isinstance(report, dict)
                    or type(report.get("schema")) is not int
                    or report["schema"] != 1
                    or report.get("phase") != phase
                    or report.get("passed") is not True
                    or report.get("guest_booted") is not False
                    or report.get("os_qualified") is not False
                    or report.get("installation_attempted") is not False
                    or any(report.get(key) != value
                           for key, value in common.items())):
                raise ValueError(
                    "retained predecessor preflight envelope differs")
        loaded = inspect.get("loaded_image")
        if (not isinstance(loaded, dict)
                or set(loaded) != {"Id", "Digest", "Architecture", "Os"}
                or not isinstance(loaded.get("Id"), str)
                or re.fullmatch(r"(?:sha256:)?[a-f0-9]{64}", loaded["Id"])
                   is None
                or "sha256:" + loaded["Id"].removeprefix("sha256:")
                   != manifest["archive"]["image_id"]
                or loaded.get("Digest") != config["manifest_digest"]
                or loaded.get("Architecture") != "amd64"
                or loaded.get("Os") != "linux"
                or prepare.get("verified_archive") != manifest["archive"]):
            raise ValueError("retained predecessor image identity differs")
        installed = inspect.get("installed_files")
        controller = validate_controller_identity(
            installed.get("atomic_update_controller")
            if isinstance(installed, dict) else None, allow_legacy=True)
        if controller != validate_controller_identity(
                preflight["controller"], allow_legacy=True):
            raise ValueError("retained predecessor controller identity differs")
        return controller
    except (KeyError, TypeError, AttributeError) as error:
        raise ValueError("malformed retained predecessor preflight") from error


def load_retained_predecessor_controller(root, config, selected):
    """Authenticate the retained predecessor controller without image intake."""
    root = Path(root)
    load_retained_preflight_evidence(root, config, selected)
    directory = root / Path(config["preflight"]["evidence"]).parent
    reports = {}
    for phase in ("inspect", "prepare"):
        raw = _read_bounded_regular(directory / (phase + ".json"))
        expected = config["preflight"][phase + "_sha256"]
        if hashlib.sha256(raw).hexdigest() != expected:
            raise ValueError("retained predecessor preflight evidence changed")
        reports[phase] = unique_json(raw)
    return _retained_predecessor_controller(config, selected, reports), reports


def require_matching_update_controllers(predecessor, current):
    """Require the complete predecessor and current controller identities."""
    predecessor = validate_controller_identity(predecessor)
    current = validate_controller_identity(current)
    if predecessor != current:
        raise ValueError(
            "predecessor and current Atomic update controllers differ")
    return predecessor


def unpack_update_predecessor(archive, config, pins, current, destination,
                              variant=None):
    """Carry the one reviewed producer-less predecessor through ZIP intake."""
    variant = require_variant(
        config.get("variant") if variant is None else variant)
    selected = require_update_base(config, pins, current, variant)
    wrapper = {"schema": 1, "os_qualified": False,
               "signature_qualified": False,
               "images": {variant: selected}}
    manifest = unpack_desktop_image(
        archive, wrapper, pins, variant, destination,
        allow_legacy_producer=True)
    if manifest != selected["manifest"]:
        raise ValueError("unpacked predecessor manifest differs from its lock")
    return selected


def run_update(root, group, podman, image_id, storage, containers, run, pins,
               current_lock, current_digest, current_source, current_signing,
               current_authentication, release_policy, release_policy_bytes,
               current_controller, variant):
    """Install the retained predecessor, switch to current, then boot rollback."""
    root, storage = Path(root), Path(storage)
    variant = require_variant(variant)
    evidence = root / ".cache/atomic-update-evidence"
    evidence.mkdir(mode=0o700, parents=True, exist_ok=False)
    record = {"schema": 1, "passed": False, "guest_booted": False,
              "release_qualified": False, "source_commit": os.environ["GITHUB_SHA"],
              "scope": "Disposable exact predecessor, fixture-signed update and booted rollback"}
    output = None
    try:
        config = unique_json(update_base_lock_path(root, variant).read_bytes())
        selected = require_update_base(config, pins, current_lock, variant)
        controller, retained_reports = load_retained_predecessor_controller(
            root, config, selected)
        old_original_policy_sha256 = retained_reports["inspect"][
            "expected_inputs"]["trust"]["etc/containers/policy.json"]
        controller = require_matching_update_controllers(
            controller, current_controller)
        if (not isinstance(old_original_policy_sha256, str)
                or len(old_original_policy_sha256) != 64
                or any(character not in "0123456789abcdef"
                       for character in old_original_policy_sha256)):
            raise ValueError("retained predecessor policy identity is invalid")
        record["disk_free_before_update"] = shutil.disk_usage(storage).free
        if record["disk_free_before_update"] < 30 * 1024**3:
            raise ValueError(
                "Need 30 GiB free for predecessor install and persistent update boots")
        metadata = unique_json((root / ".cache/atomic-update-artifact.json").read_bytes())
        validate_artifact_metadata(config, metadata)
        old_inputs = storage / "update-old-inputs"
        archive_zip = root / ".cache/atomic-update-image.zip"
        unpacked = unpack_update_predecessor(
            archive_zip, config, pins, current_lock, old_inputs, variant)
        if unpacked != selected:
            raise ValueError("predecessor selection changed during ZIP intake")
        archive_zip.unlink()
        old_archive = old_inputs / selected["manifest"]["archive"]["name"]
        old_digest = config["manifest_digest"]
        old_image_id = selected["manifest"]["archive"]["image_id"]
        record["predecessor"] = {"tested_commit": selected["tested_commit"],
                                 "run_id": selected["run_id"],
                                 "artifact_id": selected["artifact"]["id"],
                                 "manifest_digest": old_digest,
                                 "image_id": old_image_id,
                                 "controller": controller}
        record["old_oci"] = unpack_oci(old_archive, storage / "update-old-oci",
                                        old_digest, old_image_id)
        old_source = storage / "update-old-signed"
        record["old_directory_source"] = directory_source(storage / "update-old-oci",
                                                            old_source, old_digest)
        old_signing, old_auth = _sign_source(root, group, podman, image_id, storage,
                                             containers, run, old_source, old_digest,
                                             "update-old")
        policy_hash = hashlib.sha256(release_policy_bytes).hexdigest()
        old_policy = installer_policy(release_policy,
                                      (old_signing / "good-public.asc").read_bytes(), old_digest)
        disk_dir = storage / "update-old-disk"
        disk_dir.mkdir(mode=0o700)
        identity = create_disk(disk_dir, 24 * 1024**3)
        disk = disk_dir / "atomic.raw"
        installer_input = storage / "update-old-installer-input"
        installer_input.mkdir(mode=0o700)
        for name in ("install.py", "contract.py"):
            shutil.copyfile(root / "image/atomic" / name, installer_input / name)
        (installer_input / "original-policy.json").write_bytes(release_policy_bytes)
        shutil.copyfile(old_signing / "good-public.asc", installer_input / "test-public.asc")
        (installer_input / "install-policy.json").write_text(json.dumps(old_policy, indent=2) + "\n")
        (installer_input / "install.json").write_text(json.dumps({
            "disk": identity, "manifest_digest": old_digest,
            "original_policy_sha256": policy_hash,
            "installer_policy_sha256": sha256(installer_input / "install-policy.json"),
            "test_public_key_sha256": old_auth["public_key_sha256"],
            "signature_sha256": old_auth["signature_sha256"]}) + "\n")
        temporary = storage / "update-old-installer-tmp"
        temporary.mkdir(mode=0o700)
        name = "symbi-atomic-update-old-installer"
        containers.append(name)
        common = ["--pull=never", "--network=none", "--pid=private",
                  "--cgroup-parent=/" + str(group.relative_to("/sys/fs/cgroup")),
                  "--env=LANG=C.UTF-8", "--env=PYTHONDONTWRITEBYTECODE=1"]
        command = podman + ["run", "--rm", "--name=" + name, *common, "--privileged",
                            "--memory=2g", "--memory-swap=2g", "--cpus=1", "--pids-limit=128",
                            *installer_mounts(storage, input_name="update-old-installer-input",
                                             source_name="update-old-signed",
                                             disk_name="update-old-disk",
                                             temporary_name="update-old-installer-tmp"),
                            "--entrypoint=/usr/bin/python3", image_id, "/inputs/install.py"]
        require_disk(disk, identity)
        run("install-update-predecessor", command, 2400)
        require_disk(disk, identity)
        loops = unique_json(run("update-old-loops",
                                ["losetup", "--json", "--list", "--output", "NAME,BACK-FILE",
                                 "--associated", str(disk)]).stdout)
        if loops.get("loopdevices") not in (None, []):
            raise ValueError("predecessor installer left loop devices")
        old_disk_hash = sha256(disk)
        os.chmod(disk, 0o444, follow_symlinks=False)
        update_disk, source_disk = _prepare_source_disk(current_source, storage, run)
        local_policy = update_policy(release_policy,
                                     (current_signing / "good-public.asc").read_bytes(),
                                     current_digest)
        inputs = storage / "update-boot-input"
        inputs.mkdir(mode=0o755)
        for name in ("update_boot.py", "update_boot_failure.py",
                     "update-o.service", "s.service", "update-b.service",
                     "update-f.service"):
            shutil.copyfile(root / "image/atomic" / name, inputs / name)
            (inputs / name).chmod(0o644)
        (inputs / "atomic.raw").touch(mode=0o644)
        (inputs / "update.raw").touch(mode=0o644)
        (inputs / "update-policy.json").write_text(json.dumps(local_policy, indent=2) + "\n")
        expected = {"schema": 1, "nonce": uuid.uuid4().hex,
                    "old_digest": old_digest, "new_digest": current_digest,
                    "source_disk": source_disk,
                    "controller": controller,
                    "signature_sha256": current_authentication["signature_sha256"],
                    "policy_sha256": sha256(inputs / "update-policy.json"),
                    "original_policy_sha256": old_original_policy_sha256}
        (inputs / "expected.json").write_text(json.dumps(expected, sort_keys=True) + "\n")
        positive_control = {"case": POSITIVE_OVERLAY_CASE,
                            "source": NEGATIVE_UPDATE_SOURCE}
        (inputs / "expected-positive.json").write_text(json.dumps({
            **expected, "same_path_positive_control": positive_control}, sort_keys=True) + "\n")
        negative_payloads = negative_signature_payloads(current_signing,
                                                         current_authentication)
        for case in NEGATIVE_CASES:
            control = {"case": case, "source": NEGATIVE_UPDATE_SOURCE,
                       "signature": negative_payloads[case]}
            (inputs / ("expected-" + case + ".json")).write_text(
                json.dumps({**expected, "negative_control": control}, sort_keys=True) + "\n")
        for path in inputs.iterdir():
            path.chmod(0o644)
        output = storage / "update-boot-output"
        output.mkdir(mode=0o700)
        os.chown(output, 10001, 10001)
        name = "symbi-atomic-update-qemu"
        containers.append(name)
        command = podman + ["run", "--rm", "--name=" + name, *common, "--read-only",
                            "--user=10001:10001", "--cap-drop=ALL",
                            "--security-opt=no-new-privileges", "--memory=3g",
                            "--memory-swap=3g", "--cpus=2", "--pids-limit=64",
                            "--mount", f"type=bind,src={inputs},dst=/inputs,ro",
                            "--mount", f"type=bind,src={disk},dst=/inputs/atomic.raw,ro",
                            "--mount", f"type=bind,src={update_disk},dst=/inputs/update.raw,ro",
                            "--mount", f"type=bind,src={output},dst=/output",
                            "--entrypoint=/usr/bin/python3", image_id, "/inputs/update_boot.py"]
        run("signed-update-and-rollback", command, TIMEOUT_SECONDS)
        controller = unique_json((output / "result.json").read_bytes())
        positive = controller.get("same_path_positive_control")
        if (controller.get("passed") is not True or controller.get("guest_booted") is not True
                or controller.get("source_disk_unchanged") is not True
                or controller.get("persistent_overlay") is not True
                or not isinstance(positive, dict) or positive.get("passed") is not True
                or positive.get("overlay_discarded") is not True
                or positive.get("negative_baselines_clean") is not True
                or positive.get("source") != NEGATIVE_UPDATE_SOURCE
                or controller.get("bootc_negative_controls")
                != {case: True for case in NEGATIVE_CASES}
                or controller.get("negative_overlays_discarded") is not True):
            raise ValueError("signed update and rollback VM did not pass")
        controls = {case: True for case in
                    ("unsigned", "wrong-key", "wrong-reference", "altered-signature")}
        authentication = {"positive_controls": {"install": old_auth["positive_policy_control"],
                                                  "update": current_authentication["positive_policy_control"]},
                          "negative_controls": {case: old_auth["negative_controls"][case]
                                                and current_authentication["negative_controls"][case]
                                                for case in controls}}
        report = {"schema": 1, "passed": True, "guest_booted": True,
                  "release_qualified": False, "source_authentication": authentication,
                  "same_path_positive_control": positive,
                  "bootc_negative_controls": controller["bootc_negative_controls"],
                  "negative_overlays_discarded": controller["negative_overlays_discarded"],
                  "phases": controller["phases"], "source_disk_unchanged": True,
                  "persistent_overlay": True}
        summary = validate_report(report, old_digest, current_digest)
        if sha256(disk) != old_disk_hash or sha256(update_disk) != source_disk["sha256"]:
            raise ValueError("read-only predecessor or update disk changed")
        configuration = {
            "schema": 1,
            "predecessor": config,
            "successor": current_lock["images"][variant],
            "guest_expected": expected,
            "release_policy_sha256": policy_hash,
        }
        record["control_report_inputs"] = {
            "configuration_digest": hashlib.sha256(json.dumps(
                configuration, sort_keys=True,
                separators=(",", ":")).encode()).hexdigest(),
            "driver_sha256": sha256(root / "image/atomic/update_boot.py"),
            "verifier_sha256": sha256(
                root / "image/atomic/update_contract.py"),
            "platform": "Fedora Atomic x86_64 disposable VM",
        }
        shutil.copytree(old_signing / "evidence", evidence / "predecessor-authentication")
        (evidence / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
        record.update(passed=True, guest_booted=True, source_authentication=authentication,
                      same_path_positive_control=positive,
                      bootc_negative_controls=controller["bootc_negative_controls"],
                      negative_overlays_discarded=controller["negative_overlays_discarded"],
                      source_disk=source_disk, phases=controller["phases"], summary=summary)
    except Exception as error:
        record["failure"] = type(error).__name__ + ": " + str(error)
        raise
    finally:
        if output is not None and output.is_dir():
            try:
                record["retained_controller_output"] = retain_controller_output(output, evidence)
            except Exception as error:
                record["retention_failure"] = type(error).__name__ + ": " + str(error)
                record["passed"] = False
        (evidence / "result.json").write_text(json.dumps(record, indent=2) + "\n")
    if not record["passed"]:
        raise RuntimeError("signed update evidence retention did not pass")
    return record
