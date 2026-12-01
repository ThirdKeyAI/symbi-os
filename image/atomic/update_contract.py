"""Pure contracts for the disposable signed-update and rollback VM gate."""
import base64
import copy
import hashlib
import json
import os
from pathlib import Path
import re
import stat

from image.atomic.contract import digest_value
from image.atomic.git_ancestry import (
    load_retained_receipt,
    validate_binding as validate_ancestry_binding,
)
from image.boot.inputs import require_desktop_image
from image.toolchain.reuse import exact_hash, unique_json
from image.variants import preflight_scope, require_variant


UPDATE_SOURCE = "/run/symbi-update/source"
NEGATIVE_UPDATE_SOURCE = "/run/symbi-update-negative/source"
NEGATIVE_CASES = ("unsigned", "wrong-key", "wrong-reference", "altered-signature")
POSITIVE_OVERLAY_CASE = "valid-signature"
BOOTC_COMMAND = ["/usr/bin/bootc"]
CONTROLLER_IDENTITY = {
    "policy": "symbi_atomic_update",
    "entrypoint": "/usr/libexec/symbi-atomic-update",
    "entrypoint_selinux_label":
        "system_u:object_r:symbi_atomic_update_exec_t:s0",
    "interpreter": "/usr/libexec/symbi-atomic-python3",
    "interpreter_selinux_label":
        "system_u:object_r:symbi_atomic_python_exec_t:s0",
    "bridge": "/usr/libexec/symbi-bootc-transition",
    "bridge_selinux_label":
        "system_u:object_r:symbi_bootc_transition_exec_t:s0",
    "controller": "/usr/libexec/symbi-atomic-update-controller.py",
    "manifest": "/usr/share/symbi-os/selinux/symbi-atomic-update.json",
    "controller_context": "system_u:system_r:symbi_atomic_update_t:s0",
    "install_context": "system_u:system_r:install_t:s0",
}
CONTROLLER_IDENTITY_SCHEMA = 2
LEGACY_CONTROLLER_IDENTITY_SCHEMA = 1
UPDATE_CONTROL_IDS = ("OSI-012",)
UPDATE_CONTROL_ROUTES = ("atomic_update",)
UPDATE_CONTROL_BACKENDS = ("bootc", "containers_image_policy")
UPDATE_CONTROL_FIELDS = frozenset({"control_ids"})
UPDATE_CONTROL_REPORT = "control-qualification.json"
UPDATE_CONTROL_CHECKS = (
    "signed predecessor installation source accepted",
    "signed successor update source accepted",
    "same-path valid signature accepted",
    "unsigned update source refused",
    "wrong-key update source refused",
    "wrong-reference update source refused",
    "altered-signature update source refused",
    "successor digest booted",
    "predecessor digest booted after rollback",
    "update source disks remained unchanged",
)
NEGATIVE_CONTROLS = {
    case: True for case in NEGATIVE_CASES
}
LEGACY_SCHEMA_TWO_CANONICAL_SHA256 = (
    "8de310087ad1c5a96002d333a3258123370d0e66edf4238ecfc78c94e40ba296"
)
LEGACY_SCHEMA_TWO_CURRENT_SHA256 = (
    "358a2e26e915294ef50966017772530b28fca1b1e196d519df418bbd6b7d42d1"
)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def _canonical_digest(value):
    return hashlib.sha256(json.dumps(
        value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def _controller_expansion(*, legacy=False):
    required = {
        "init_entrypoint": True,
        "init_transition": True,
        "bridge_entrypoint": True,
        "bridge_transition": True,
        "bridge_type_transition": True,
        "install_sigchld": True,
    }
    forbidden = {
        "shared_install_type_transition": False,
        "generic_install_transition": False,
        "controller_forbidden_process_permissions": False,
        "controller_policy_load": False,
        "controller_enforcing_change": False,
    }
    if not legacy:
        required = {
            "controller_interpreter_execute": True,
            "controller_interpreter_execute_no_trans": True,
            **required,
        }
        forbidden = {
            "controller_generic_bin_execute": False,
            **forbidden,
        }
    return {
        "schema": 2,
        "policy": "symbi_atomic_update",
        "install_transition_inventory": {
            "schema": 1,
            "source": "symbi_atomic_update_t",
            "class": "process",
            "destination": "install_t",
            "rules": [
                "type_transition symbi_atomic_update_t "
                "symbi_bootc_transition_exec_t:process install_t;",
            ],
        },
        "required": required,
        "forbidden": forbidden,
    }


def validate_controller_identity(value, *, allow_legacy=False):
    """Validate a v2 identity, or explicit retained v1 evidence when allowed."""
    try:
        schema = value.get("schema") if isinstance(value, dict) else None
        legacy = (type(schema) is int
                  and schema == LEGACY_CONTROLLER_IDENTITY_SCHEMA)
        require(not legacy or allow_legacy,
                "legacy Atomic update controller identity requires migration")
        expected_fields = {
            "schema", "policy", "entrypoint", "entrypoint_sha256",
            "entrypoint_selinux_label", "bridge", "bridge_sha256",
            "bridge_selinux_label", "controller", "controller_sha256",
            "manifest", "manifest_sha256", "controller_context",
            "install_context", "policy_sources", "expanded_policy",
        }
        if not legacy:
            expected_fields.update({
                "interpreter", "interpreter_sha256",
                "interpreter_selinux_label",
            })
        require(isinstance(value, dict) and set(value) == expected_fields,
                "unexpected Atomic update controller identity schema")
        expected_schema = (LEGACY_CONTROLLER_IDENTITY_SCHEMA if legacy
                           else CONTROLLER_IDENTITY_SCHEMA)
        require(type(schema) is int and schema == expected_schema,
                "unexpected Atomic update controller identity version")
        expected_identity = {
            key: expected for key, expected in CONTROLLER_IDENTITY.items()
            if not legacy or not key.startswith("interpreter")
        }
        for key, expected in expected_identity.items():
            require(value.get(key) == expected,
                    "Atomic update controller identity differs: " + key)
        digest_fields = ["entrypoint_sha256", "bridge_sha256",
                         "controller_sha256", "manifest_sha256"]
        if not legacy:
            digest_fields.append("interpreter_sha256")
        for key in digest_fields:
            require(exact_hash(value.get(key)),
                    "Atomic update controller digest is invalid")
        sources = value.get("policy_sources")
        require(isinstance(sources, dict)
                and set(sources) == {
                    "te_sha256", "fc_sha256", "launcher_sha256",
                    "bridge_sha256"}
                and all(exact_hash(item) for item in sources.values()),
                "Atomic update policy source identity is invalid")
        expansion = value.get("expanded_policy")
        inventory = (expansion.get("install_transition_inventory")
                     if isinstance(expansion, dict) else None)
        require(isinstance(expansion, dict)
                and type(expansion.get("schema")) is int
                and isinstance(inventory, dict)
                and type(inventory.get("schema")) is int,
                "expanded Atomic update policy schema is invalid")
        require(expansion == _controller_expansion(legacy=legacy),
                "expanded Atomic update policy identity differs")
        return copy.deepcopy(value)
    except (KeyError, TypeError, AttributeError) as error:
        raise ValueError("malformed Atomic update controller identity") from error


def update_policy(original, public_key, manifest_digest):
    """Add one ephemeral signed local update source without changing release trust."""
    digest_value(manifest_digest)
    require(original.get("default") == [{"type": "reject"}]
            and set(original.get("transports", {})) == {"docker"}
            and isinstance(public_key, bytes) and 0 < len(public_key) <= 65536
            and "insecureAcceptAnything" not in json.dumps(original),
            "unexpected enforcing release policy or fixture key")
    policy = copy.deepcopy(original)
    rule = [{
            "type": "signedBy",
            "keyType": "GPGKeys",
            "keyData": base64.b64encode(public_key).decode("ascii"),
            "signedIdentity": {
                "type": "exactReference",
                "dockerReference": "localhost/symbi-ci/development@" + manifest_digest,
            },
        }]
    policy["transports"]["dir"] = {
        UPDATE_SOURCE: copy.deepcopy(rule),
        NEGATIVE_UPDATE_SOURCE: copy.deepcopy(rule),
    }
    return policy


def update_command(source=UPDATE_SOURCE):
    if source not in (UPDATE_SOURCE, NEGATIVE_UPDATE_SOURCE):
        raise ValueError("fixed positive or negative update source required")
    return [*BOOTC_COMMAND, "switch", "--transport", "dir",
            "--enforce-container-sigpolicy", source]


def rollback_command():
    return [*BOOTC_COMMAND, "rollback"]


def negative_signature_payloads(directory, authentication):
    """Bind the four real-source controls emitted by the offline fixture signer."""
    directory = Path(directory)
    recorded = authentication.get("negative_source_signatures")
    require(isinstance(recorded, dict) and set(recorded) == set(NEGATIVE_CASES)
            and recorded.get("unsigned") is None,
            "negative source signature inventory is incomplete")
    result = {"unsigned": None}
    for case in NEGATIVE_CASES[1:]:
        digest = recorded.get(case)
        require(exact_hash(digest), "invalid negative source signature identity")
        path = directory / ("negative-" + case + "-signature-1")
        try:
            info = path.lstat()
            require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1
                    and 0 < info.st_size <= 65536,
                    "negative source signature is linked, special or oversized")
            payload = path.read_bytes()
        except OSError as error:
            raise ValueError("negative source signature is unavailable") from error
        require(hashlib.sha256(payload).hexdigest() == digest,
                "negative source signature bytes changed")
        result[case] = {
            "base64": base64.b64encode(payload).decode("ascii"),
            "sha256": digest,
        }
    return result


def require_update_base(config, pins, current, variant=None):
    """Validate the retained predecessor without making it a release fallback."""
    try:
        selected_variant = require_variant(
            config.get("variant") if variant is None else variant)
        schema = config.get("schema")
        require(type(schema) is int and schema in {2, 3},
                "unexpected update-base lock schema")
        if schema == 2:
            require(selected_variant == "generic"
                    and config.get("variant") == "generic",
                    "schema-2 update-base is retained only for the exact generic state")
        expected_fields = {
            "schema", "variant", "manifest_digest", "preflight", "image", "scope"
        }
        if schema == 3:
            expected_fields.add("git_ancestry")
        require(set(config) == expected_fields,
                "unexpected update-base lock schema")
        require(config.get("variant") == selected_variant,
                "update-base lock belongs to another variant")
        digest_value(config["manifest_digest"])
        wrapper = {"schema": 1, "os_qualified": False, "signature_qualified": False,
                   "images": {selected_variant: config["image"]}}
        manifest = require_desktop_image(
            wrapper, pins, selected_variant,
            allow_legacy_producer=(schema == 2))
        require_desktop_image(current, pins, selected_variant)
        selected = config["image"]
        active = current["images"][selected_variant]
        preflight = config["preflight"]
        require(set(preflight) == {
                    "run_id", "source_commit", "inspect_sha256",
                    "prepare_sha256", "evidence", "evidence_sha256",
                    "controller"
                }
                and type(preflight.get("run_id")) is int
                and preflight["run_id"] > 0
                and exact_hash(preflight.get("source_commit"), 40)
                and exact_hash(preflight.get("inspect_sha256"))
                and exact_hash(preflight.get("prepare_sha256"))
                and exact_hash(preflight.get("evidence_sha256"))
                and preflight.get("evidence")
                    == "docs/security/reports/P0-03-atomic-preflight/"
                    + str(preflight["run_id"]) + "/independent-check.json",
                "invalid retained predecessor preflight identity")
        validate_controller_identity(
            preflight["controller"], allow_legacy=(schema == 2))
        require(selected["tested_commit"] != active["tested_commit"]
                and selected["run_id"] < active["run_id"]
                and selected["artifact"]["id"] != active["artifact"]["id"],
                "retained predecessor must be distinct and older than the current image")
        require(manifest["archive"]["image_id"] != active["manifest"]["archive"]["image_id"],
                "retained predecessor has the current image identity")
        require(selected.get("evidence")
                == "docs/security/reports/P0-03-desktop/"
                + str(selected["run_id"]) + "/summary.json",
                "retained predecessor evidence path changed")
        if schema == 2:
            require(_canonical_digest(config)
                    == LEGACY_SCHEMA_TWO_CANONICAL_SHA256
                    and _canonical_digest(active)
                    == LEGACY_SCHEMA_TWO_CURRENT_SHA256,
                    "schema-2 update-base is retained only for the exact generic state")
        else:
            validate_ancestry_binding(
                config["git_ancestry"], selected_variant,
                selected["tested_commit"], active["tested_commit"],
                active["run_id"])
        return selected
    except (KeyError, TypeError, AttributeError) as error:
        raise ValueError("malformed update-base lock") from error


def validate_retained_preflight_evidence(config, selected, raw):
    """Bind the canonical predecessor review to its image and phase reports."""
    try:
        require(isinstance(raw, bytes) and 0 < len(raw) <= 65536,
                "invalid retained predecessor review bytes")
        preflight = config["preflight"]
        require(hashlib.sha256(raw).hexdigest()
                == preflight["evidence_sha256"],
                "retained predecessor review bytes changed")
        review = unique_json(raw)
        reports = review["retained_reports"]
        artifact = review["development_image_artifact"]
        selected_artifact = selected["artifact"]
        require(set(review) == {
                    "schema", "passed", "workflow_run", "workflow",
                    "source_commit", "variant", "image_source_commit",
                    "manifest_digest", "desktop_images_lock_sha256",
                    "retained_reports", "evidence_artifact",
                    "development_image_artifact", "checks",
                    "resource_observation", "os_qualified",
                    "release_qualified", "scope",
                }
                and type(review.get("schema")) is int and review["schema"] == 1
                and review.get("passed") is True
                and review.get("workflow_run") == preflight["run_id"]
                and review.get("workflow") == "Atomic image preflight"
                and review.get("source_commit") == preflight["source_commit"]
                and review.get("variant") == config["variant"]
                and review.get("image_source_commit")
                    == selected["tested_commit"]
                and review.get("manifest_digest")
                    == config["manifest_digest"]
                and reports == {
                    "inspect.json": preflight["inspect_sha256"],
                    "prepare.json": preflight["prepare_sha256"],
                }
                and artifact == {
                    "id": selected_artifact["id"],
                    "name": selected_artifact["name"],
                    "bytes": selected_artifact["bytes"],
                    "sha256": selected_artifact["sha256"],
                }
                and review.get("os_qualified") is False
                and review.get("release_qualified") is False
                and review.get("scope") == preflight_scope(config["variant"]),
                "retained predecessor review differs from the lock")
        return review
    except (KeyError, TypeError, AttributeError) as error:
        raise ValueError("malformed retained predecessor review") from error


def load_retained_preflight_evidence(root, config, selected):
    """Read the canonical review without following links or accepting races."""
    root = Path(root).resolve()
    if config.get("schema") == 3:
        load_retained_receipt(root, config.get("git_ancestry"))
    directory = root / Path(config["preflight"]["evidence"]).parent
    try:
        before_directory = directory.lstat()
        require(directory.resolve() == directory
                and stat.S_ISDIR(before_directory.st_mode),
                "retained predecessor review directory is unsafe")
        directory_flags = os.O_RDONLY | os.O_CLOEXEC | os.O_DIRECTORY
        if hasattr(os, "O_NOFOLLOW"):
            directory_flags |= os.O_NOFOLLOW
        directory_descriptor = os.open(directory, directory_flags)
        try:
            opened_directory = os.fstat(directory_descriptor)
            require(opened_directory.st_dev == before_directory.st_dev
                    and opened_directory.st_ino == before_directory.st_ino
                    and stat.S_ISDIR(opened_directory.st_mode),
                    "retained predecessor review directory changed")
            flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NONBLOCK
            if hasattr(os, "O_NOFOLLOW"):
                flags |= os.O_NOFOLLOW
            descriptor = os.open(
                "independent-check.json", flags, dir_fd=directory_descriptor)
            try:
                before = os.fstat(descriptor)
                require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
                        and 0 < before.st_size <= 65536,
                        "retained predecessor review file is unsafe")
                chunks = []
                remaining = 65537
                while remaining:
                    chunk = os.read(descriptor, min(65536, remaining))
                    if not chunk:
                        break
                    chunks.append(chunk)
                    remaining -= len(chunk)
                raw = b"".join(chunks)
                after = os.fstat(descriptor)
                require(len(raw) == before.st_size
                        and before.st_dev == after.st_dev
                        and before.st_ino == after.st_ino
                        and before.st_size == after.st_size
                        and before.st_mode == after.st_mode
                        and after.st_nlink == 1
                        and before.st_mtime_ns == after.st_mtime_ns
                        and before.st_ctime_ns == after.st_ctime_ns,
                        "retained predecessor review changed while reading")
            finally:
                os.close(descriptor)
        finally:
            os.close(directory_descriptor)
        return validate_retained_preflight_evidence(config, selected, raw)
    except OSError as error:
        raise ValueError("retained predecessor review is unavailable") from error


def validate_artifact_metadata(config, metadata):
    """Bind a hosted predecessor download to the retained artifact identity."""
    try:
        selected = config["image"]
        artifact = selected["artifact"]
        workflow_run = metadata["workflow_run"]
        require(type(metadata.get("id")) is int
                and metadata["id"] == artifact["id"]
                and metadata.get("name") == artifact["name"]
                and type(metadata.get("size_in_bytes")) is int
                and metadata["size_in_bytes"] == artifact["bytes"]
                and metadata.get("digest") == "sha256:" + artifact["sha256"]
                and metadata.get("expired") is False,
                "hosted predecessor artifact identity differs from the lock")
        require(type(workflow_run.get("id")) is int
                and workflow_run["id"] == selected["run_id"]
                and workflow_run.get("head_sha") == selected["tested_commit"],
                "hosted predecessor workflow identity differs from the lock")
        return artifact
    except (KeyError, TypeError, AttributeError) as error:
        raise ValueError("malformed hosted predecessor artifact metadata") from error


def _digest(value):
    return isinstance(value, str) and re.fullmatch(r"sha256:[a-f0-9]{64}", value)


def validate_report(report, old_digest, new_digest):
    """Require a signed old-to-new switch, new boot, and old boot after rollback."""
    require(_digest(old_digest) and _digest(new_digest) and old_digest != new_digest,
            "distinct exact update digests are required")
    require(not UPDATE_CONTROL_FIELDS.intersection(report),
            "guest update report cannot claim OS controls")
    require(report.get("schema") == 1 and report.get("passed") is True
            and report.get("guest_booted") is True
            and report.get("release_qualified") is False,
            "update report is incomplete or makes a release claim")
    authentication = report.get("source_authentication", {})
    require(authentication.get("positive_controls") == {"install": True, "update": True}
            and authentication.get("negative_controls") == NEGATIVE_CONTROLS,
            "signed update source controls are incomplete")
    require(report.get("bootc_negative_controls") == NEGATIVE_CONTROLS
            and report.get("negative_overlays_discarded") is True,
            "native bootc signature refusals or overlay disposal are incomplete")
    positive = report.get("same_path_positive_control")
    require(isinstance(positive, dict) and positive.get("passed") is True
            and positive.get("overlay_discarded") is True
            and positive.get("negative_baselines_clean") is True
            and positive.get("source") == NEGATIVE_UPDATE_SOURCE
            and exact_hash(positive.get("report_sha256"))
            and exact_hash(positive.get("state_before_sha256"))
            and exact_hash(positive.get("state_after_sha256"))
            and positive["state_before_sha256"] != positive["state_after_sha256"],
            "same-path valid-signature acceptance or state disposal is incomplete")
    phases = report.get("phases")
    expected = [
        {"name": "installed", "booted_digest": old_digest,
         "operation": "signed-update-staged", "staged_digest": new_digest},
        {"name": "updated", "booted_digest": new_digest,
         "operation": "rollback-queued", "rollback_digest": old_digest},
        {"name": "rolled-back", "booted_digest": old_digest,
         "rollback_from_digest": new_digest},
    ]
    require(phases == expected, "signed update or booted rollback phase differs")
    require(report.get("source_disk_unchanged") is True
            and report.get("persistent_overlay") is True,
            "update source or persistent VM disk control is incomplete")
    return {
        "passed": True,
        "signed_update": True,
        "booted_rollback": True,
        "same_path_signature_acceptance": True,
        "bootc_signature_rejections": True,
        "installed_digest": old_digest,
        "updated_digest": new_digest,
        "rolled_back_digest": old_digest,
    }


def update_control_report(summary, inputs, source_revision, timestamp):
    """Render strict scoped OSI-012 evidence from a completed hosted result."""
    expected_summary = {
        "passed", "signed_update", "booted_rollback",
        "same_path_signature_acceptance", "bootc_signature_rejections",
        "installed_digest", "updated_digest", "rolled_back_digest",
    }
    require(isinstance(summary, dict) and set(summary) == expected_summary
            and summary["passed"] is True
            and summary["signed_update"] is True
            and summary["booted_rollback"] is True
            and summary["same_path_signature_acceptance"] is True
            and summary["bootc_signature_rejections"] is True
            and _digest(summary["installed_digest"])
            and _digest(summary["updated_digest"])
            and summary["installed_digest"] != summary["updated_digest"]
            and summary["rolled_back_digest"] == summary["installed_digest"],
            "incomplete hosted update control summary")
    require(isinstance(inputs, dict) and set(inputs) == {
                "configuration_digest", "driver_sha256", "verifier_sha256",
                "platform",
            }
            and all(exact_hash(inputs.get(name)) for name in (
                "configuration_digest", "driver_sha256", "verifier_sha256"))
            and inputs.get("platform") == "Fedora Atomic x86_64 disposable VM",
            "invalid hosted update control inputs")
    require(exact_hash(source_revision, 40)
            and isinstance(timestamp, str)
            and re.fullmatch(
                r"[0-9]{4}-[0-9]{2}-[0-9]{2}T"
                r"[0-9]{2}:[0-9]{2}:[0-9]{2}Z", timestamp) is not None,
            "invalid hosted update control source or timestamp")
    return {
        "schema_version": 1,
        "control_ids": list(UPDATE_CONTROL_IDS),
        "source_revision": source_revision,
        "image_digest": summary["updated_digest"],
        "configuration_digest": inputs["configuration_digest"],
        "driver_sha256": inputs["driver_sha256"],
        "verifier_sha256": inputs["verifier_sha256"],
        "platform": inputs["platform"],
        "timestamp": timestamp,
        "routes": list(UPDATE_CONTROL_ROUTES),
        "backends": list(UPDATE_CONTROL_BACKENDS),
        "checks": [
            {"name": name, "passed": True}
            for name in UPDATE_CONTROL_CHECKS
        ],
        "passed": True,
        "errors": [],
    }


def publish_update_control_report(directory, passed, summary, inputs,
                                  source_revision, timestamp):
    """Publish the canonical report only after the outer hosted gate passes."""
    require(type(passed) is bool, "invalid hosted update gate status")
    if not passed:
        return None
    directory = Path(directory).resolve(strict=True)
    target = directory / UPDATE_CONTROL_REPORT
    report = update_control_report(
        summary, inputs, source_revision, timestamp)
    raw = (json.dumps(report, indent=2) + "\n").encode()
    require(0 < len(raw) <= 64 * 1024,
            "hosted update control report exceeds its bound")
    descriptor = os.open(
        target, os.O_WRONLY | os.O_CREAT | os.O_EXCL
        | os.O_CLOEXEC | os.O_NOFOLLOW, 0o600)
    try:
        pending = memoryview(raw)
        while pending:
            written = os.write(descriptor, pending)
            require(written > 0,
                    "hosted update control report write made no progress")
            pending = pending[written:]
        os.fsync(descriptor)
        result = os.fstat(descriptor)
        require(stat.S_ISREG(result.st_mode) and result.st_nlink == 1
                and result.st_uid == os.geteuid()
                and result.st_size == len(raw),
                "hosted update control report identity changed")
    finally:
        os.close(descriptor)
    return {
        "path": UPDATE_CONTROL_REPORT,
        "bytes": len(raw),
        "sha256": hashlib.sha256(raw).hexdigest(),
    }
