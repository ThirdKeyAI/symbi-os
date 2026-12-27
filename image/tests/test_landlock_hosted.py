"""Inert acceptance tests for the offline hosted Landlock qualification boot."""
import ast
import base64
import copy
from contextlib import redirect_stdout
import errno
import hashlib
import io
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import signal
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
import zlib

from image.atomic.hosted import (LANDLOCK_PARENT_LIMITS,
                                 _landlock_promotion_ready,
                                 _retain_public_evidence,
                                 run_hosted_command)
from image import evidence_retention as retention
from image.launcher.probes.bounded_process import run_bounded
from image.qualification import guest as qualification_guest
from image.qualification import landlock as landlock_driver
from image.qualification.boot import (FW_CFG_FILE_SLOTS,
                                      FW_CFG_PLATFORM_FILE_RESERVE,
                                      MAX_SETTLE_ELAPSED_MS,
                                      QEMU_TIMEOUT_SECONDS,
                                      MAX_QMP_MESSAGE_BYTES,
                                      MAX_QMP_MESSAGES_PER_CALL,
                                      capture_process_identity,
                                      discard_control_socket, discard_overlay,
                                      extract_source_diagnostic,
                                      firmware_arguments, overlay_command,
                                      observe_qmp_topology,
                                      path_identity, qemu_command, qmp_request,
                                      qmp_topology_observation,
                                      prepare_process_identity,
                                      retain_source_diagnostic,
                                      retain_qmp_topology_failure,
                                      stop_child, validate_guest_report,
                                      validate_qmp_block_topology,
                                      validate_qmp_topology_observation,
                                      validate_qmp_topology_record,
                                      validate_source_diagnostic,
                                      validate_peer_credentials,
                                      validate_process_state,
                                      validate_socket_info,
                                      unique_json,
                                      verify_process_identity,
                                      write_progress_sample)
from image.qualification.guest import (DRIVER_KILL_TIMEOUT_SECONDS,
                                       DRIVER_TIMEOUT_SECONDS,
                                       collect_public_artifacts,
                                       execute_driver)
from image.qualification import report_relay
from image.qualification.report_relay import (FAILURE_DIAGNOSTIC_PAIRS,
                                              FAILURE_INVALID_REPORT,
                                              FAILURE_MISSING_REPORT,
                                              FAILURE_RUNNER,
                                              INVALID_REPORT_DIAGNOSTICS,
                                              MISSING_REPORT_DIAGNOSTIC,
                                              RelayDiagnosticError,
                                              build_bindings,
                                              failure_report,
                                              read_report,
                                              relay_once,
                                              validate_report as validate_relay_report)
from image.qualification.hosted import (QUALIFICATION_FILES,
                                        SUCCESS_RETAINED_PATHS,
                                        _binding,
                                        _retain_bounded_output,
                                        retain_deferred_landlock_output,
                                        validate_landlock_controller_result,
                                        validate_source_checkout)
from image.qualification.hosted_process import (TIMEOUT_SECONDS,
                                                validate_landlock_controller_command)
from image.qualification.symbi_mountinfo import (observe_mountinfo,
                                                 observe_visible_mount,
                                                 parse_visible_mount_id,
                                                 read_mountinfo,
                                                 read_visible_mount_id,
                                                 validate_mount_observation)
from image.qualification.source_mount import (EXPECTED_UDEV_RULE,
                                              observe_block_inventory,
                                              validate_block_identity,
                                              validate_installed_udev_rule,
                                              validate_source_identity,
                                              validate_udev_rule)


ROOT = Path(__file__).resolve().parents[2]
DIAGNOSTIC_PATH = (ROOT / "image/overlay/usr/libexec/"
                   "symbi-qualification-source-diagnostic.py")
DIAGNOSTIC_SPEC = importlib.util.spec_from_file_location(
    "symbi_source_diagnostic", DIAGNOSTIC_PATH)
source_diagnostic = importlib.util.module_from_spec(DIAGNOSTIC_SPEC)
DIAGNOSTIC_SPEC.loader.exec_module(source_diagnostic)
ROOT_BACKEND_QDEV = (
    "/machine/peripheral/symbi-atomic-root-device/virtio-backend")
SOURCE_BACKEND_QDEV = (
    "/machine/peripheral/symbi-qualification-source-device/virtio-backend")
ACTIVATE_USER_PATH = ROOT / "image/qualification/activate_user.py"


def activate_user_module():
    spec = importlib.util.spec_from_file_location(
        "symbi_qualification_activate_user", ACTIVATE_USER_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def settings(name):
    result = {}
    for line in (ROOT / "image/qualification" / name).read_text().splitlines():
        if "=" in line and not line.startswith("#"):
            key, value = line.split("=", 1)
            result.setdefault(key, []).append(value)
    return result


class HostedLandlock(unittest.TestCase):
    landlock_unit = "symbi-landlock-123456-1"
    landlock_cgroup = "/system.slice/" + landlock_unit + ".service"
    landlock_image = "sha256:" + "9" * 64

    def landlock_controller_command(self):
        storage = ROOT / ".cache/atomic-disk-storage"
        return [
            "podman", "--cgroup-manager=cgroupfs", "--root", str(storage / "root"),
            "--runroot", "/run/" + self.landlock_unit, "run", "--rm",
            "--name=symbi-landlock-qemu", "--pull=never", "--network=none",
            "--pid=private", "--cgroup-parent=" + self.landlock_cgroup,
            "--env=LANG=C.UTF-8", "--env=PYTHONDONTWRITEBYTECODE=1", "--read-only",
            "--user=10001:10001", "--cap-drop=ALL",
            "--security-opt=no-new-privileges", "--memory=3g", "--memory-swap=3g",
            "--cpus=2", "--pids-limit=64",
            "--mount", f"type=bind,src={storage / 'landlock-input'},dst=/inputs,ro",
            "--mount", f"type=bind,src={storage / 'disk/atomic.raw'},dst=/inputs/atomic.raw,ro",
            "--mount", f"type=bind,src={storage / 'landlock-source.raw'},dst=/inputs/source.raw,ro",
            "--mount", f"type=bind,src={storage / 'landlock-output'},dst=/output",
            "--entrypoint=/usr/bin/python3", self.landlock_image, "/inputs/boot.py",
        ]

    def expected(self):
        return {
            "variant": "generic",
            "nonce": "a" * 32,
            "source_revision": "b" * 40,
            "binary_sha256": "c" * 64,
            "image_ref": "ghcr.io/thirdkeyai/symbiont-os@sha256:" + "d" * 64,
            "source_manifest_sha256": "e" * 64,
            "source_disk": {"filesystem": "ext4", "label": "SYMBIQUAL",
                            "uuid": "12345678-1234-1234-1234-123456789abc"},
        }

    def report(self, name="platform.json", content=b'{"passed":true}\n'):
        expected = self.expected()
        compressed = zlib.compress(content, level=9)
        return {
            "schema": 1,
            "variant": expected["variant"],
            "passed": True,
            "qualified": True,
            "guest_booted": True,
            "os_qualified": False,
            "release_qualified": False,
            "product": "Symbi-Hosted-Landlock-Probe",
            "nonce": expected["nonce"],
            "expected_sha256": "f" * 64,
            "runner_sha256": "1" * 64,
            "driver_sha256": "2" * 64,
            "validator_sha256": "3" * 64,
            "source_revision": expected["source_revision"],
            "source_manifest_sha256": expected["source_manifest_sha256"],
            "binary_sha256": expected["binary_sha256"],
            "image_ref": expected["image_ref"],
            "driver_exit_code": 0,
            "driver_stdout_bytes": 0,
            "driver_stdout_sha256": hashlib.sha256(b"").hexdigest(),
            "driver_stderr_bytes": 0,
            "driver_stderr_sha256": hashlib.sha256(b"").hexdigest(),
            "landlock_abi": 6,
            "source_device": {"link": "/dev/disk/by-id/virtio-SYMBIQUAL",
                              "link_target": "../../vdb",
                              "path": "/dev/vdb", "sysfs_name": "vdb",
                              "serial": "SYMBIQUAL", "major_minor": "252:16",
                              "read_only": True,
                              "transport_subsystem": "virtio",
                              "transport_driver": "virtio_blk",
                              "root_path": "/dev/vda", "root_sysfs_name": "vda",
                              "root_serial": "SYMBIROOT",
                              "root_major_minor": "252:0", "root_read_only": False,
                              "root_transport_subsystem": "virtio",
                              "root_transport_driver": "virtio_blk",
                              "TYPE": "ext4",
                              "LABEL": "SYMBIQUAL",
                              "UUID": expected["source_disk"]["uuid"]},
            "source_mount_observation": {
                "path_match_count": 1, "selected_match_count": 1,
                "visible_mount_id": 36, "selected_mount_id": 36,
                "mountpoint": "/run/symbi-qualification/source", "root": "/",
                "fstype": "ext4", "source": "/dev/vdb",
                "major_minor": "252:16",
                "options": ["nodev", "noexec", "nosuid", "ro"],
                "super_options": ["rw"], "mountinfo_sha256": "a" * 64,
            },
            "summary": {"passed": True, "qualified": True,
                        "public_reports": {name: hashlib.sha256(content).hexdigest()}},
            "artifacts": {name: {"bytes": len(content),
                                  "sha256": hashlib.sha256(content).hexdigest(),
                                  "zlib_bytes": len(compressed),
                                  "zlib_base64": base64.b64encode(compressed).decode()}},
        }

    def relay_bindings(self):
        expected = self.expected()
        return build_bindings(expected, "f" * 64, "1" * 64,
                              "2" * 64, "3" * 64)

    def test_relay_expected_schema_binds_the_exact_variant(self):
        expected = {
            "schema": 1,
            **self.expected(),
            "minimum_landlock_abi": 6,
        }
        expected["source_disk"] = {
            "bytes": 2 * 1024**3,
            "sha256": "9" * 64,
            **expected["source_disk"],
        }
        raw = (json.dumps(expected, sort_keys=True) + "\n").encode()
        credentials = [raw, b"runner\n", b"driver\n", b"validator\n"]
        with mock.patch.object(
                report_relay, "_read_credential", side_effect=credentials):
            bindings = report_relay.load_bindings(
                Path("expected"), Path("runner"), Path("driver"),
                Path("validator"))
        self.assertEqual(bindings["base"]["variant"], "generic")

        expected.pop("variant")
        raw = (json.dumps(expected, sort_keys=True) + "\n").encode()
        credentials = [raw, b"runner\n", b"driver\n", b"validator\n"]
        with mock.patch.object(
                report_relay, "_read_credential", side_effect=credentials), \
                self.assertRaisesRegex(
                    ValueError, "qualification expectation schema differs"):
            report_relay.load_bindings(
                Path("expected"), Path("runner"), Path("driver"),
                Path("validator"))

    def outer_runtime_driver_hashes(self):
        names = (
            "test-landlock-platform.py", "test-landlock-release.py",
            "test-landlock-onboarding.py", "test-filesystem-grants.py",
            "test-source-broker.py", "test-git-source.py",
            "test-landlock-managed.py", "test-intake-actions.py",
            "test-containment-evidence.py", "verify-containment-evidence.py",
            "test-containment-evidence-integrity.py",
            "test-containment-lifecycle.py", "verify-containment-lifecycle.py",
            "test-containment-lifecycle-integrity.py",
            "test-external-effect-recovery.py",
            "verify-external-effect-recovery.py",
            "test-external-effect-integrity.py",
        )
        return {name: hashlib.sha256(name.encode()).hexdigest() for name in names}

    def outer_topology(self):
        return validate_qmp_block_topology([
            {"device": "symbi-atomic-root", "qdev": ROOT_BACKEND_QDEV,
             "inserted": {"file": "/output/guest.qcow2", "drv": "qcow2",
                          "ro": False, "backing_file": "/inputs/atomic.raw"}},
            {"device": "symbi-qualification-source",
             "qdev": SOURCE_BACKEND_QDEV,
             "inserted": {"file": "/inputs/source.raw", "drv": "raw",
                          "ro": True}},
        ], 1, -1)

    def outer_landlock_fixture(self, directory, artifact_mutator=None):
        output = Path(directory) / "output"
        evidence = output / "evidence"
        output.mkdir(mode=0o700)
        evidence.mkdir(mode=0o700)
        for name in ("prepare-overlay.log", "progress.jsonl", "qemu.log",
                     "serial.log"):
            (output / name).write_bytes(b"")
            (output / name).chmod(0o600)
        expected = {"schema": 1, **self.expected(), "minimum_landlock_abi": 6}
        expected["source_disk"] = {
            "bytes": 2 * 1024**3, "sha256": "9" * 64,
            **expected["source_disk"],
        }
        input_hashes = {name: hashlib.sha256(name.encode()).hexdigest()
                        for name in {*QUALIFICATION_FILES, "expected.json"}}
        expected_raw = (json.dumps(expected, sort_keys=True) + "\n").encode()
        input_hashes["expected.json"] = hashlib.sha256(expected_raw).hexdigest()
        runtime = self.outer_runtime_driver_hashes()
        binary = expected["binary_sha256"]

        def encoded(value):
            return (json.dumps(value, indent=2) + "\n").encode()

        image_ref = expected["image_ref"]
        bootc = {"status": {"booted": {"incompatible": False,
                 "ostree": {"checksum": "e" * 64}, "image": {
                 "imageDigest": image_ref.split("@", 1)[1],
                 "image": {"image": image_ref, "transport": "registry",
                           "signature": "containerPolicy"}}}}}
        direct = {
            "onboarding": {"success": True, "sha256": binary,
                           "checks": [f"check-{number}" for number in range(13)]},
            "files": {"passed": True, "binary_sha256": binary,
                      "driver_sha256": runtime["test-filesystem-grants.py"],
                      "cases": [{"name": name, "passed": True} for name in
                                ("granted", "undeclared", "parser", "oversize",
                                 "existing", "symlink", "nested", "descendant",
                                 "substitution", "no_read_root", "no_write_root")]},
            "source": {"passed": True, "binary_sha256": binary,
                       "driver_sha256": runtime["test-source-broker.py"],
                       "cases": [{"name": name, "passed": True} for name in
                                 ("read", "list", "grep", "traversal", "symlink",
                                  "hardlink", "no_ceiling", "denied", "scratch")],
                       "remaining_workers": [], "remaining_leases": []},
            "git": {"passed": True, "binary_sha256": binary,
                    "driver_sha256": runtime["test-git-source.py"],
                    "cases": [{"name": name, "passed": True} for name in
                              ("log", "diff", "snapshot", "capacity", "crash")],
                    "remaining_workers": [], "remaining_leases": []},
            "managed": {"passed": True, "binary_sha256": binary,
                        "driver_sha256": runtime["test-landlock-managed.py"],
                        "cases": [{"name": name, "passed": True, "exit_code": 0,
                                   "provider_requests": [{}, {}],
                                   "journal": {"sha256": digit * 64,
                                               "public_key": key * 64}}
                                  for name, digit, key in
                                  (("allowed", "1", "2"),
                                   ("denied", "3", "4"))]},
            "actions": {"status": "completed", "binary_sha256": binary,
                        "driver_sha256": runtime["test-intake-actions.py"],
                        "synthetic_provider": True,
                        "checks": [f"action-{number}" for number in range(8)],
                        "runs": [{"name": name} for name in
                                 ("acceptance", "approved", "denied", "unattended",
                                  "pending", "crashed", "recovered")],
                        "proxy_errors": []},
        }
        manifests = {name: hashlib.sha256((name + "-manifest").encode()).hexdigest()
                     for name in ("broker", "lifecycle", "external-effects")}
        verification = {
            "broker": {"passed": True, "complete_suite": True, "cases": 19,
                       "runtime_source": expected["source_revision"],
                       "binary_sha256": binary, "manifest_sha256": manifests["broker"]},
            "lifecycle": {"passed": True, "complete_suite": True, "cases": 11,
                          "runs": 15, "provider_requests": 12,
                          "binary_sha256": binary,
                          "manifest_sha256": manifests["lifecycle"]},
            "external-effects": {"passed": True, "complete_suite": True,
                                 "cases": 5, "receiver_effects": 5,
                                 "binary_sha256": binary,
                                 "manifest_sha256": manifests["external-effects"]},
        }
        integrity = {
            "broker": {"passed": True, "original_cases": 19,
                       "rejected": ["changed_signature", "forged_receiver_hash",
                                    "missing_trial", "false_success",
                                    "incomplete_journal"]},
            "lifecycle": {"passed": True, "original_cases": 11,
                          "rejected": ["missing_case", "substituted_effect",
                                       "substituted_approval", "incomplete_journal"],
                          "optimization_refused": True},
            "external-effects": {"passed": True, "original_cases": 5,
                                 "rejected": ["missing_case", "receiver_substitution",
                                              "approval_substitution",
                                              "resolution_substitution",
                                              "resolution_signature"],
                                 "optimization_refused": True},
        }
        driver_names = {
            "onboarding": "test-landlock-onboarding.py",
            "files": "test-filesystem-grants.py",
            "source": "test-source-broker.py", "git": "test-git-source.py",
            "managed": "test-landlock-managed.py", "actions": "test-intake-actions.py",
        }
        evidence_names = {
            "broker": ("test-containment-evidence.py", "verify-containment-evidence.py",
                       "test-containment-evidence-integrity.py"),
            "lifecycle": ("test-containment-lifecycle.py",
                          "verify-containment-lifecycle.py",
                          "test-containment-lifecycle-integrity.py"),
            "external-effects": ("test-external-effect-recovery.py",
                                 "verify-external-effect-recovery.py",
                                 "test-external-effect-integrity.py"),
        }
        artifacts = {
            "bootc-before.json": encoded(bootc), "bootc-after.json": encoded(bootc),
            "platform.json": encoded({
                "passed": True, "qualified": True, "expected": "usable",
                "binary_sha256": binary, "landlock_abi": 6,
                "cleanup_confirmed": True, "binary_unchanged": True,
                "policy_unchanged": True,
                "driver_sha256": runtime["test-landlock-platform.py"],
                "machine": "x86_64",
                "distribution": ('ID=secureblue\nID_LIKE=fedora\nVERSION_ID=45\n'
                                 'VARIANT_ID=sericea-main-hardened\n'
                                 'IMAGE_ID=sericea-main-hardened\n')}),
            "platform.log": b"platform fixture\n",
            "release-driver.log": b"release fixture\n",
        }
        rows = []
        for name, detail in direct.items():
            raw = encoded(detail)
            artifacts[f"release/{name}.json"] = raw
            artifacts[f"release/{name}.log"] = (name + " fixture\n").encode()
            driver = driver_names[name]
            rows.append({"name": name, "driver": driver,
                         "driver_sha256": runtime[driver], "passed": True,
                         "exit_code": 0,
                         "report_sha256": hashlib.sha256(raw).hexdigest()})
        for name, (driver, verifier, checker) in evidence_names.items():
            artifacts[f"release/{name}.log"] = (name + " fixture\n").encode()
            artifacts[f"release/{name}-verification.json"] = encoded(verification[name])
            artifacts[f"release/{name}-integrity.json"] = encoded(integrity[name])
            rows.append({"name": name, "driver": driver,
                         "driver_sha256": runtime[driver],
                         "verifier_sha256": runtime[verifier],
                         "integrity_sha256": runtime[checker],
                         "passed": True, "exit_code": 0,
                         "verification_exit_code": 0, "integrity_exit_code": 0,
                         "manifest_sha256": manifests[name]})
        release = {"passed": True, "profile": "full-linux", "dirty": False,
                   "sha": expected["source_revision"], "binary_sha256": binary,
                   "binary_unchanged": True,
                   "driver_sha256": runtime["test-landlock-release.py"],
                   "cases": rows}
        artifacts["release/qualification.json"] = encoded(release)
        vertical = landlock_driver.validate_vertical_slice(
            release, direct["managed"], verification["external-effects"],
            integrity["external-effects"], binary,
            {"managed": runtime["test-landlock-managed.py"],
             "external_effects": runtime["test-external-effect-recovery.py"],
             "external_effects_verifier": runtime["verify-external-effect-recovery.py"],
             "external_effects_integrity": runtime["test-external-effect-integrity.py"]})
        artifacts["vertical-slice.json"] = encoded(vertical)
        if artifact_mutator is not None:
            artifact_mutator(artifacts)

        report = self.report()
        report.update(expected_sha256=input_hashes["expected.json"],
                      runner_sha256=input_hashes["guest.py"],
                      driver_sha256=input_hashes["landlock.py"],
                      validator_sha256=input_hashes["vertical_slice.py"])
        report["summary"] = {"passed": True, "qualified": True,
                             "public_reports": {name: hashlib.sha256(raw).hexdigest()
                                                for name, raw in artifacts.items()}}
        report["artifacts"] = {}
        for name, raw in artifacts.items():
            compressed = zlib.compress(raw, level=9)
            report["artifacts"][name] = {
                "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
                "zlib_bytes": len(compressed),
                "zlib_base64": base64.b64encode(compressed).decode()}
            target = evidence / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.parent.chmod(0o700)
            target.write_bytes(raw)
            target.chmod(0o600)
        summary_path = evidence / "summary.json"
        summary_path.write_text(json.dumps(report["summary"], indent=2) + "\n")
        summary_path.chmod(0o600)
        report_path = output / "report.json"
        report_path.write_text(json.dumps(report, sort_keys=True) + "\n")
        report_path.chmod(0o600)
        controller = {
            "schema": 1, "passed": True, "guest_booted": True,
            "qualification_qualified": True, "os_qualified": False,
            "release_qualified": False, "source_revision": expected["source_revision"],
            "binary_sha256": binary, "landlock_abi": 6,
            "inputs": {name: input_hashes[name] for name in
                       ("guest.py", "landlock.py", "vertical_slice.py", "expected.json")},
            "source_disk": expected["source_disk"], "block_topology": self.outer_topology(),
            "exit_code": 0, "public_reports": report["summary"]["public_reports"],
            "child_cleanup": {"exit_proven": True, "errors": []},
            "qmp_cleanup": {"removed": True, "errors": []},
            "overlay_cleanup": {"removed": True, "errors": []},
        }
        result_path = output / "result.json"
        result_path.write_text(json.dumps(controller, indent=2) + "\n")
        result_path.chmod(0o600)
        return output, expected, input_hashes, runtime

    def block_identity_fixture(self):
        row = lambda name, serial, major_minor, read_only: {
            "name": name,
            "path": "/dev/" + name,
            "serial": serial,
            "major_minor": major_minor,
            "node_major_minor": major_minor,
            "read_only": read_only,
            "whole_disk": True,
            "subsystem": "virtio",
            "driver": "virtio_blk",
            "node_block": True,
            "node_uid": 0,
            "node_nlink": 1,
        }
        inventory = [row("vda", "SYMBIROOT", "252:0", False),
                     row("vdb", "SYMBIQUAL", "252:16", True)]
        link = {"is_symlink": True, "uid": 0, "gid": 0, "nlink": 1,
                "target": "../../vdb", "resolved": "/dev/vdb"}
        return inventory, link

    def test_firmware_transport_contains_only_fixed_units_and_inputs(self):
        args = firmware_arguments(Path("/inputs"))
        names = [args[index].split(",file=", 1)[0].removeprefix("name=")
                 for index in range(1, len(args), 2)]
        self.assertEqual(set(names), {
            "opt/io.systemd.credentials/fstab.extra",
            "opt/io.systemd.credentials/systemd.extra-unit.d.service",
            "opt/io.systemd.credentials/systemd.extra-unit.o.service",
            "opt/io.systemd.credentials/systemd.extra-unit.m.service",
            "opt/io.systemd.credentials/systemd.extra-unit.p.service",
            "opt/io.systemd.credentials/systemd.extra-unit.u.service",
            "opt/io.systemd.credentials/systemd.extra-unit.q.socket",
            "opt/io.systemd.credentials/systemd.extra-unit.q.service",
            "opt/io.systemd.credentials/systemd.extra-unit.l.service",
            "opt/io.systemd.credentials/systemd.extra-unit.r.service",
            "opt/io.systemd.credentials/symbi-landlock.py",
            "opt/io.systemd.credentials/vertical_slice.py",
            "opt/io.systemd.credentials/symbi-runner.py",
            "opt/io.systemd.credentials/symbi-report-relay.py",
            "opt/io.systemd.credentials/symbi-prepare.py",
            "opt/io.systemd.credentials/symbi-activate-user.py",
            "opt/io.systemd.credentials/symbi-source-mount.py",
            "opt/io.systemd.credentials/symbi_mountinfo.py",
            "opt/io.systemd.credentials/symbi-expected.json",
            "opt/io.systemd.credentials/symbi-sysusers.conf",
        })
        self.assertTrue(all(len(name.encode("ascii")) < 56 for name in names))
        self.assertFalse(any(word in name for name in names for word in ("password", "ssh", "token", "key")))
        staged = {Path(args[index].split(",file=", 1)[1]).name
                  for index in range(1, len(args), 2)}
        self.assertEqual(staged - {"expected.json"},
                         set(QUALIFICATION_FILES) - {"boot.py"})

    def test_qemu_reserves_fw_cfg_slots_for_platform_files(self):
        firmware = firmware_arguments(Path("/inputs"))
        command = qemu_command(Path("/inputs"), Path("/output"))
        credential_count = len(firmware) // 2
        self.assertEqual(credential_count, 20)
        self.assertGreaterEqual(FW_CFG_FILE_SLOTS - credential_count,
                                FW_CFG_PLATFORM_FILE_RESERVE)
        self.assertEqual(command.count("-global"), 1)
        self.assertEqual(command[command.index("-global") + 1],
                         f"fw_cfg_io.x-file-slots={FW_CFG_FILE_SLOTS}")
        self.assertLess(command.index("-global"), command.index("-fw_cfg"))
        with mock.patch("image.qualification.boot.FW_CFG_FILE_SLOTS",
                        credential_count + FW_CFG_PLATFORM_FILE_RESERVE - 1):
            with self.assertRaisesRegex(ValueError,
                                        "QEMU firmware file-slot budget exceeded"):
                firmware_arguments(Path("/inputs"))

    def test_guest_units_have_fixed_user_mount_and_authority(self):
        fstab = (ROOT / "image/qualification/fstab.extra").read_text().split()
        self.assertEqual(fstab, ["/dev/disk/by-id/virtio-SYMBIQUAL",
                                 "/run/symbi-qualification/source", "ext4",
                                 "ro,nosuid,nodev,noexec,x-systemd.device-timeout=30s,x-systemd.required-by=m.service,x-systemd.before=m.service,x-systemd.after=d.service",
                                 "0", "0"])
        prepare = settings("p.service")
        self.assertEqual(prepare["Requires"], ["m.service"])
        self.assertEqual(prepare["After"], ["m.service"])
        self.assertEqual(prepare["Before"], ["u.service q.socket l.service r.service"])
        self.assertEqual(set(prepare["ImportCredential"]),
                         {"symbi-sysusers.conf", "symbi-prepare.py"})
        self.assertTrue(all("/bin/sh" not in command and "/bin/bash" not in command
                            for command in prepare["ExecStart"]))
        self.assertEqual(prepare["ExecStart"],
                         ["/usr/bin/python3 %d/symbi-prepare.py %d/symbi-sysusers.conf"])
        mount = settings("m.service")
        diagnostic = settings("d.service")
        orchestrator = settings("o.service")
        activation = settings("u.service")
        self.assertEqual(diagnostic["ExecStart"],
                         ["/usr/libexec/symbi-qualification-source-diagnostic.py"])
        self.assertEqual(diagnostic["RemainAfterExit"], ["yes"])
        self.assertNotIn("ImportCredential", diagnostic)
        self.assertEqual(diagnostic["CapabilityBoundingSet"], [""])
        self.assertEqual(diagnostic["AmbientCapabilities"], [""])
        self.assertEqual(diagnostic["PrivateNetwork"], ["yes"])
        self.assertEqual(diagnostic["ProtectKernelTunables"], ["yes"])
        self.assertEqual(diagnostic["ProtectControlGroups"], ["yes"])
        self.assertEqual(diagnostic["RestrictAddressFamilies"],
                         ["AF_UNIX AF_NETLINK"])
        self.assertEqual(diagnostic["MemoryMax"], ["128M"])
        self.assertEqual(diagnostic["MemorySwapMax"], ["0"])
        self.assertEqual(diagnostic["CPUQuota"], ["100%"])
        self.assertEqual(diagnostic["TasksMax"], ["16"])
        self.assertEqual(diagnostic["TimeoutStartSec"], ["120"])
        self.assertNotIn("FailureAction", diagnostic)
        self.assertNotIn("OnFailure", diagnostic)
        self.assertEqual(diagnostic["StandardOutput"], ["journal+console"])
        self.assertEqual(diagnostic["Wants"],
                         ["systemd-udevd.service systemd-udev-trigger.service"])
        self.assertEqual(diagnostic["After"],
                         ["systemd-udevd.service systemd-udev-trigger.service"])
        self.assertEqual(diagnostic["Before"], ["m.service"])
        self.assertEqual(mount["Wants"], ["systemd-udevd.service"])
        self.assertIn("d.service", mount["Requires"])
        self.assertIn("d.service", mount["After"])
        self.assertEqual(mount["CapabilityBoundingSet"], [""])
        self.assertEqual(mount["RequiresMountsFor"],
                         ["/run/symbi-qualification/source"])
        self.assertEqual(mount["NoNewPrivileges"], ["yes"])
        self.assertEqual(mount["MemorySwapMax"], ["0"])
        self.assertEqual(set(mount["ImportCredential"]),
                         {"symbi-source-mount.py", "symbi_mountinfo.py",
                          "symbi-expected.json"})
        self.assertNotIn("FailureAction", mount)
        self.assertNotIn("FailureAction", prepare)
        self.assertNotIn("OnFailure", mount)
        self.assertNotIn("OnFailure", prepare)
        self.assertEqual(prepare["PrivatePIDs"], ["yes"])
        self.assertEqual(activation["Requires"], ["p.service"])
        self.assertEqual(activation["After"], ["p.service"])
        self.assertEqual(activation["Before"], ["q.socket l.service"])
        self.assertEqual(activation["ImportCredential"],
                         ["symbi-activate-user.py"])
        self.assertEqual(activation["ExecStart"],
                         ["/usr/bin/python3 -I -B %d/symbi-activate-user.py"])
        self.assertEqual(activation["PrivatePIDs"], ["no"])
        self.assertEqual(activation["PrivateNetwork"], ["yes"])
        self.assertEqual(activation["PrivateDevices"], ["yes"])
        self.assertEqual(activation["NoNewPrivileges"], ["yes"])
        self.assertEqual(activation["CapabilityBoundingSet"], [""])
        self.assertEqual(activation["AmbientCapabilities"], [""])
        self.assertEqual(activation["ProtectControlGroups"], ["yes"])
        self.assertEqual(activation["RestrictNamespaces"], ["yes"])
        self.assertEqual(activation["RestrictAddressFamilies"], ["AF_UNIX"])
        self.assertEqual(activation["ProtectHome"], ["read-only"])
        self.assertEqual(activation["InaccessiblePaths"], ["/home /root"])
        self.assertEqual(activation["ReadOnlyPaths"], ["/run"])
        self.assertNotIn("ReadWritePaths", activation)
        self.assertEqual(activation["MemoryMax"], ["128M"])
        self.assertEqual(activation["MemorySwapMax"], ["0"])
        self.assertEqual(activation["CPUQuota"], ["25%"])
        self.assertEqual(activation["TasksMax"], ["16"])
        self.assertEqual(activation["TimeoutStartSec"], ["180"])
        self.assertNotIn("FailureAction", activation)
        self.assertNotIn("OnFailure", activation)
        status_socket = settings("q.socket")
        status = settings("q.service")
        runner = settings("l.service")
        self.assertEqual(status_socket["Requires"], ["p.service u.service"])
        self.assertEqual(status_socket["After"], ["local-fs.target p.service u.service"])
        self.assertEqual(status["Requires"], ["p.service u.service q.socket"])
        self.assertEqual(status["After"], ["local-fs.target p.service u.service q.socket"])
        self.assertEqual(status["TimeoutStartSec"], ["90"])
        self.assertEqual(runner["Requires"], ["p.service u.service q.socket"])
        self.assertEqual(
            runner["After"],
            ["p.service u.service q.socket user@10001.service"],
        )
        self.assertNotIn("Wants", orchestrator)
        self.assertNotIn("After", orchestrator)
        self.assertEqual(orchestrator["FailureAction"], ["poweroff-force"])
        self.assertNotIn("OnFailure", orchestrator)
        self.assertEqual(orchestrator["Type"], ["oneshot"])
        self.assertNotIn("ExecStartPre", orchestrator)
        self.assertEqual(orchestrator["ExecStart"], [
            "-/usr/bin/systemctl start d.service",
            "-/usr/bin/systemctl start l.service",
            "/usr/bin/systemctl start r.service",
        ])
        self.assertEqual(orchestrator["CapabilityBoundingSet"], [""])
        self.assertEqual(orchestrator["AmbientCapabilities"], [""])
        self.assertEqual(orchestrator["NoNewPrivileges"], ["yes"])
        self.assertEqual(orchestrator["ProtectKernelTunables"], ["yes"])
        self.assertNotIn("ReadWritePaths", orchestrator)
        self.assertEqual(orchestrator["RestrictAddressFamilies"],
                         ["AF_UNIX AF_NETLINK"])
        self.assertNotIn("PrivateNetwork", orchestrator)
        self.assertNotIn("ImportCredential", orchestrator)
        self.assertNotIn("l.service", orchestrator.get("Requires", []))
        self.assertEqual(orchestrator["MemorySwapMax"], ["0"])
        self.assertEqual(orchestrator["TimeoutStartSec"], ["7260"])
        self.assertNotIn("--no-block", " ".join(orchestrator["ExecStart"]))
        self.assertNotIn("/bin/sh", " ".join(orchestrator["ExecStart"]))
        contract = (ROOT / "image/atomic/contract.py").read_text()
        self.assertEqual(contract.count("'--karg=systemd.wants=o.service'"), 1)
        for name in ("d.service", "m.service", "p.service", "u.service",
                     "q.socket", "q.service", "l.service", "r.service"):
            self.assertNotIn("o.service", (ROOT / "image/qualification" / name).read_text())
        self.assertNotIn('"/usr/bin/mount"',
                         (ROOT / "image/qualification/source_mount.py").read_text())
        setup = (ROOT / "image/qualification/prepare.py").read_text()
        for control in ("pwd.getpwuid", "grp.getgrgid", "os.O_EXCL", "os.O_NOFOLLOW",
                        'user.pw_uid == UID', 'group.gr_gid == UID',
                        'not RUNTIME.exists()'):
            self.assertIn(control, setup)
        self.assertNotIn("/usr/bin/systemctl", setup)
        activator = ACTIVATE_USER_PATH.read_text()
        for control in ('user.pw_uid == UID', 'group.gr_gid == UID',
                        'stat.S_IMODE(runtime["mode"]) == 0o700',
                        'user-runtime-dir@10001.service', 'user@10001.service'):
            self.assertIn(control, activator)
        guest = (ROOT / "image/qualification/guest.py").read_text()
        self.assertNotIn("stderr.decode", guest)
        self.assertIn('record["driver_stderr_sha256"]', guest)
        runner = settings("l.service")
        self.assertEqual(runner["User"], ["symbi-qual"])
        self.assertEqual(runner["CapabilityBoundingSet"], [""])
        self.assertEqual(runner["AmbientCapabilities"], [""])
        self.assertEqual(runner["NoNewPrivileges"], ["yes"])
        self.assertEqual(runner["PrivateDevices"], ["yes"])
        self.assertNotIn("DeviceAllow", runner)
        self.assertEqual(runner["Type"], ["oneshot"])
        self.assertEqual(runner["ProtectHome"], ["read-only"])
        self.assertEqual(runner["InaccessiblePaths"], ["/home /root"])
        self.assertIn("/run/user/10001", runner["ReadWritePaths"][0].split())
        self.assertEqual(runner["MemorySwapMax"], ["0"])
        self.assertNotIn("SuccessAction", runner)
        self.assertNotIn("FailureAction", runner)
        self.assertNotIn("ExecStopPost", runner)
        self.assertEqual(set(runner["ImportCredential"]),
                         {"symbi-landlock.py", "vertical_slice.py", "symbi-runner.py",
                          "symbi_mountinfo.py", "symbi-expected.json"})
        self.assertEqual(runner["ExecStart"], [
            "/usr/bin/python3 %d/symbi-runner.py %d/symbi-landlock.py "
            "%d/vertical_slice.py %d/symbi-expected.json",
        ])
        self.assertIn("/run/symbi-qualification/report",
                      runner["ReadWritePaths"][0].split())
        relay = settings("r.service")
        self.assertNotIn("Requires", relay)
        self.assertEqual(relay["After"], ["p.service l.service"])
        self.assertEqual(relay["SuccessAction"], ["poweroff"])
        self.assertEqual(relay["FailureAction"], ["poweroff"])
        self.assertEqual(set(relay["ImportCredential"]), {
            "symbi-report-relay.py", "symbi-expected.json", "symbi-runner.py",
            "symbi-landlock.py", "vertical_slice.py",
        })
        self.assertEqual(relay["ExecStart"],
                         ["/usr/bin/python3 -I -B %d/symbi-report-relay.py "
                          "%d/symbi-expected.json %d/symbi-runner.py "
                          "%d/symbi-landlock.py %d/vertical_slice.py"])
        self.assertEqual(relay["User"], ["root"])
        self.assertEqual(relay["CapabilityBoundingSet"], [""])
        self.assertEqual(relay["AmbientCapabilities"], [""])
        self.assertEqual(relay["NoNewPrivileges"], ["yes"])
        self.assertEqual(relay["PrivateDevices"], ["no"])
        self.assertEqual(relay["DevicePolicy"], ["closed"])
        self.assertEqual(relay["DeviceAllow"],
                         ["/dev/virtio-ports/org.symbi.qualification w"])
        self.assertEqual(relay["ReadOnlyPaths"],
                         ["-/run/symbi-qualification/report"])
        self.assertNotIn("ReadWritePaths", relay)
        self.assertEqual(relay["MemorySwapMax"], ["0"])
        guest = (ROOT / "image/qualification/guest.py").read_text()
        self.assertNotIn("/dev/virtio-ports", guest)
        self.assertIn('/run/symbi-qualification/report', guest)

    def test_pre_script_and_activation_failures_still_reach_the_relay(self):
        for name in ("d.service", "m.service", "p.service", "u.service"):
            self.assertNotIn("FailureAction", settings(name))
        orchestrator = settings("o.service")
        self.assertEqual(orchestrator["ExecStart"][:2], [
            "-/usr/bin/systemctl start d.service",
            "-/usr/bin/systemctl start l.service",
        ])
        self.assertEqual(orchestrator["ExecStart"][-1],
                         "/usr/bin/systemctl start r.service")
        relay = settings("r.service")
        self.assertNotIn("Requires", relay)
        self.assertEqual(relay["ReadOnlyPaths"],
                         ["-/run/symbi-qualification/report"])

    def test_user_manager_activation_is_fixed_bounded_and_identity_stable(self):
        activate = activate_user_module()
        runtime = {"device": 17, "inode": 23, "mode": 0o040700,
                   "uid": 10001, "gid": 10001, "links": 2}
        observations = iter((None, runtime, runtime))
        calls = []

        def runner(command, **kwargs):
            calls.append((command, kwargs))
            stdout = b"active\n" if command[1] == "is-active" else b""
            return subprocess.CompletedProcess(command, 0, stdout, b"")

        result = activate.activate_user_manager(
            runner=runner, observe_runtime=lambda: next(observations))
        self.assertEqual(result, runtime)
        self.assertEqual([call[0] for call in calls], [
            ["/usr/bin/systemctl", "start", "user-runtime-dir@10001.service"],
            ["/usr/bin/systemctl", "start", "user@10001.service"],
            ["/usr/bin/systemctl", "is-active", "user@10001.service"],
        ])
        self.assertEqual([kwargs["timeout"] for _command, kwargs in calls],
                         [30, 120, 10])
        self.assertGreater(int(settings("u.service")["TimeoutStartSec"][0]),
                           sum(kwargs["timeout"] for _command, kwargs in calls))
        for _command, kwargs in calls:
            self.assertIs(kwargs["stdin"], subprocess.DEVNULL)
            self.assertTrue(kwargs["capture_output"])
            self.assertEqual(kwargs["env"],
                             {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"})

    def test_user_manager_activation_allows_delayed_start_within_budget(self):
        activate = activate_user_module()
        runtime = {"device": 17, "inode": 23, "mode": 0o040700,
                   "uid": 10001, "gid": 10001, "links": 2}
        observations = iter((None, runtime, runtime))
        calls = []

        def delayed_runner(command, **kwargs):
            calls.append((command, kwargs["timeout"]))
            if command[1:] == ["start", "user@10001.service"]:
                simulated_elapsed = 90
                if simulated_elapsed > kwargs["timeout"]:
                    raise subprocess.TimeoutExpired(command, kwargs["timeout"])
            stdout = b"active\n" if command[1] == "is-active" else b""
            return subprocess.CompletedProcess(command, 0, stdout, b"")

        self.assertEqual(
            activate.activate_user_manager(
                runner=delayed_runner,
                observe_runtime=lambda: next(observations)),
            runtime,
        )
        self.assertEqual([timeout for _command, timeout in calls], [30, 120, 10])

    def test_user_manager_timeout_stops_state_check_and_downstream_units(self):
        activate = activate_user_module()
        runtime = {"device": 17, "inode": 23, "mode": 0o040700,
                   "uid": 10001, "gid": 10001, "links": 2}
        observations = iter((None, runtime))
        calls = []

        def timeout_runner(command, **kwargs):
            calls.append((command, kwargs["timeout"]))
            if command[1:] == ["start", "user@10001.service"]:
                raise subprocess.TimeoutExpired(command, kwargs["timeout"])
            return subprocess.CompletedProcess(command, 0, b"", b"")

        with self.assertRaises(subprocess.TimeoutExpired):
            activate.activate_user_manager(
                runner=timeout_runner,
                observe_runtime=lambda: next(observations))
        self.assertEqual(calls, [
            (["/usr/bin/systemctl", "start",
              "user-runtime-dir@10001.service"], 30),
            (["/usr/bin/systemctl", "start", "user@10001.service"], 120),
        ])
        for unit in ("q.socket", "q.service", "l.service"):
            controls = settings(unit)
            self.assertIn("u.service", controls["Requires"][0].split())
            self.assertIn("u.service", controls["After"][0].split())

    def test_user_manager_activation_fails_closed_before_widening_work(self):
        activate = activate_user_module()
        safe = {"device": 17, "inode": 23, "mode": 0o040700,
                "uid": 10001, "gid": 10001, "links": 2}

        calls = []

        def failed_runner(command, **kwargs):
            calls.append(command)
            return subprocess.CompletedProcess(command, 1, b"", b"failed")

        with self.assertRaisesRegex(ValueError, "user runtime service failed"):
            activate.activate_user_manager(
                runner=failed_runner, observe_runtime=lambda: None)
        self.assertEqual(calls, [["/usr/bin/systemctl", "start",
                                  "user-runtime-dir@10001.service"]])

        with self.assertRaisesRegex(ValueError, "must be absent"):
            activate.activate_user_manager(
                runner=lambda *_args, **_kwargs: self.fail("systemctl ran"),
                observe_runtime=lambda: safe)

        observations = iter((None, {**safe, "uid": 0}))
        calls.clear()
        with self.assertRaisesRegex(ValueError, "runtime directory is unsafe"):
            activate.activate_user_manager(
                runner=lambda command, **_kwargs: (
                    calls.append(command) or subprocess.CompletedProcess(
                        command, 0, b"", b"")),
                observe_runtime=lambda: next(observations))
        self.assertEqual(len(calls), 1)

    def test_user_manager_activation_rejects_path_replacement_and_output_abuse(self):
        activate = activate_user_module()
        safe = {"device": 17, "inode": 23, "mode": 0o040700,
                "uid": 10001, "gid": 10001, "links": 2}
        changed = {**safe, "inode": 24}
        observations = iter((None, safe, changed))

        def runner(command, **_kwargs):
            stdout = b"active\n" if command[1] == "is-active" else b""
            return subprocess.CompletedProcess(command, 0, stdout, b"")

        with self.assertRaisesRegex(ValueError, "runtime directory changed"):
            activate.activate_user_manager(
                runner=runner, observe_runtime=lambda: next(observations))

        def noisy_runner(command, **_kwargs):
            return subprocess.CompletedProcess(command, 0, b"x" * 4097, b"")

        with self.assertRaisesRegex(ValueError, "output exceeded"):
            activate.activate_user_manager(
                runner=noisy_runner, observe_runtime=lambda: None)

    def test_staged_driver_imports_validator_without_repository_package(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            credentials = root / "credentials"
            unrelated = root / "unrelated"
            credentials.mkdir()
            unrelated.mkdir()
            shutil.copyfile(ROOT / "image/qualification/landlock.py",
                            credentials / "symbi-landlock.py")
            shutil.copyfile(ROOT / "image/qualification/vertical_slice.py",
                            credentials / "vertical_slice.py")
            result = subprocess.run(
                [sys.executable, "-E", "-s", "-B", str(credentials / "symbi-landlock.py"),
                 "--help"],
                cwd=unrelated,
                env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"},
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("--expected-revision", result.stdout)

    def test_staged_driver_refuses_absent_or_non_sibling_validator(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            credentials = root / "credentials"
            unrelated = root / "unrelated"
            other = root / "other"
            credentials.mkdir()
            unrelated.mkdir()
            other.mkdir()
            driver = credentials / "symbi-landlock.py"
            shutil.copyfile(ROOT / "image/qualification/landlock.py", driver)

            absent = subprocess.run(
                [sys.executable, "-E", "-s", "-B", str(driver), "--help"],
                cwd=unrelated,
                env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"},
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertNotEqual(absent.returncode, 0)
            self.assertIn("vertical_slice", absent.stderr)

            validator = other / "vertical_slice.py"
            validator.write_text("def validate_vertical_slice(*args):\n    return {}\n")
            non_sibling = subprocess.run(
                [sys.executable, "-E", "-s", "-B",
                 str(ROOT / "image/qualification/guest.py"), str(driver),
                 str(validator), str(credentials / "symbi-expected.json")],
                cwd=unrelated,
                env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"},
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertNotEqual(non_sibling.returncode, 0)
            self.assertIn("fixed sibling qualification driver and validator", non_sibling.stderr)

    def test_guest_runner_passes_authenticated_revision_without_repository_state(self):
        driver = (ROOT / "image/qualification/landlock.py").read_text()
        runner = (ROOT / "image/qualification/guest.py").read_text()
        self.assertNotIn("upstream/symbiont.toml", driver)
        self.assertNotIn("import tomllib", driver)
        self.assertIn('"--expected-revision", expected["source_revision"]', runner)

    def test_driver_rejects_malformed_authenticated_revision_before_filesystem_use(self):
        arguments = [
            "symbi-landlock.py", "--source", "/unreachable/source",
            "--binary", "/unreachable/symbi", "--expected-revision", "B" * 40,
            "--expected-binary-sha256", "c" * 64,
            "--variant", "generic",
            "--image-ref", "ghcr.io/thirdkeyai/symbiont-os@sha256:" + "d" * 64,
            "--expected-abi", "6", "--bootc-status-trigger",
            "/run/symbi-qualification/status.request", "--output", "/unreachable/output",
        ]
        output = io.StringIO()
        with mock.patch.object(landlock_driver, "host_details", return_value={"fixture": True}), \
                mock.patch.object(sys, "argv", arguments), redirect_stdout(output):
            self.assertEqual(landlock_driver.main(), 1)
        report = json.loads(output.getvalue())
        self.assertEqual(report["error"], "invalid runtime source revision")
        self.assertNotIn("runtime_revision", report)

    def test_vertical_slice_report_crosses_the_guest_allowlist(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            raw = b'{"passed":true}\n'
            (output / "vertical-slice.json").write_bytes(raw)
            (output / "vertical-slice.json").chmod(0o600)
            reports = collect_public_artifacts(output, {"public_reports": {
                "vertical-slice.json": hashlib.sha256(raw).hexdigest(),
            }})
            self.assertEqual(reports["vertical-slice.json"]["bytes"], len(raw))
            self.assertEqual(reports["vertical-slice.json"]["sha256"], hashlib.sha256(raw).hexdigest())

    def test_qemu_has_no_network_login_or_host_share(self):
        command = qemu_command(Path("/inputs"), Path("/output"))
        joined = " ".join(command)
        self.assertIn("-net none", joined)
        self.assertIn("-m 2048M", joined)
        self.assertIn("-accel tcg,thread=multi", joined)
        self.assertIn("-smp cpus=2,sockets=1,cores=2,threads=1", joined)
        self.assertNotIn("tcg,thread=single", joined)
        self.assertNotIn("-smp 1", joined)
        self.assertIn("product=Symbi-Hosted-Landlock-Probe", joined)
        self.assertIn("-boot strict=on", joined)
        root_drive = "file=/output/guest.qcow2,format=qcow2,if=none,id=symbi-atomic-root"
        root_device = ("virtio-blk-pci,drive=symbi-atomic-root,"
                       "id=symbi-atomic-root-device,serial=SYMBIROOT,bootindex=1")
        source_drive = ("file=/inputs/source.raw,format=raw,if=none,"
                        "id=symbi-qualification-source,readonly=on")
        source_device = ("virtio-blk-pci,drive=symbi-qualification-source,"
                         "id=symbi-qualification-source-device,serial=SYMBIQUAL")
        self.assertIn(root_drive, command)
        self.assertIn(root_device, command)
        self.assertIn(source_drive, command)
        self.assertIn(source_device, command)
        self.assertEqual(command.index("-boot") + 1,
                         command.index("strict=on"))
        self.assertLess(command.index(root_drive), command.index(root_device))
        self.assertLess(command.index(root_device), command.index(source_drive))
        self.assertLess(command.index(source_drive), command.index(source_device))
        self.assertNotIn("bootindex=", source_device)
        self.assertEqual(sum("bootindex=" in value for value in command), 1)
        self.assertNotIn("snapshot=on", joined)
        self.assertNotIn("file=/inputs/atomic.raw", joined)
        self.assertIn("-qmp unix:/output/qmp.sock,server=on,wait=off", joined)
        self.assertEqual(overlay_command(), [
            "/usr/bin/qemu-img", "create", "-f", "qcow2", "-F", "raw",
            "-b", "/inputs/atomic.raw", "/output/guest.qcow2",
        ])
        for forbidden in ("-virtfs", "-fsdev", "hostfwd", "-nic", "-kernel", "-initrd"):
            self.assertNotIn(forbidden, command)

    def test_guest_host_contract_requires_exactly_two_cpus(self):
        if not __debug__:
            with self.assertRaisesRegex(ValueError,
                                        "Python assertions must remain enabled"):
                landlock_driver.host_details("generic")
            return

        def inspect_host(cpu_count=2, system="Linux", machine="x86_64",
                         euid=10001, virt="qemu", container_return=1,
                         memory_kib=2 * 1024 * 1024, cgroup_v2=True,
                         selinux="Enforcing", release=None):
            release = (dict(landlock_driver.EXPECTED_OS_RELEASE)
                       if release is None else release)
            meminfo = mock.Mock()
            meminfo.read_text.return_value = f"MemTotal: {memory_kib} kB\n"
            controllers = mock.Mock()
            controllers.is_file.return_value = cgroup_v2

            def path(value):
                if value == "/proc/meminfo":
                    return meminfo
                if value == "/sys/fs/cgroup/cgroup.controllers":
                    return controllers
                raise AssertionError("unexpected host-details path: " + str(value))

            def output(command, cwd=None):
                self.assertIsNone(cwd)
                if command == ["systemd-detect-virt", "--vm"]:
                    return virt
                if command == ["getenforce"]:
                    return selinux
                raise AssertionError("unexpected host-details command: "
                                     + repr(command))

            def run(command, timeout):
                self.assertEqual(command, [
                    "systemd-detect-virt", "--container", "--quiet"])
                self.assertEqual(timeout, 10)
                return mock.Mock(returncode=container_return)

            observed_cpus = mock.Mock(return_value=cpu_count)
            with mock.patch.object(landlock_driver.platform, "system",
                                   return_value=system), \
                    mock.patch.object(landlock_driver.platform, "machine",
                                      return_value=machine), \
                    mock.patch.object(landlock_driver.platform,
                                      "freedesktop_os_release",
                                      return_value=release), \
                    mock.patch.object(landlock_driver.platform, "release",
                                      return_value="6.12.0-test"), \
                    mock.patch.object(landlock_driver.os, "geteuid",
                                      return_value=euid), \
                    mock.patch.object(landlock_driver.os, "cpu_count",
                                      observed_cpus), \
                    mock.patch.object(landlock_driver, "Path",
                                      side_effect=path), \
                    mock.patch.object(landlock_driver, "command_output",
                                      side_effect=output), \
                    mock.patch.object(landlock_driver.subprocess, "run",
                                      side_effect=run):
                try:
                    return landlock_driver.host_details("generic")
                finally:
                    if system == "Linux" and machine == "x86_64" and euid != 0 \
                            and release == landlock_driver.EXPECTED_OS_RELEASE \
                            and virt in ("qemu", "kvm") and container_return == 1:
                        observed_cpus.assert_called_once_with()

        observed = inspect_host()
        self.assertEqual(observed["cpus"], 2)
        self.assertEqual(observed["memory_kib"], 2 * 1024 * 1024)
        self.assertEqual(observed["virtualization"], "qemu")
        self.assertEqual(observed["selinux"], "Enforcing")
        for value in (1, 3, 2.0, None, True, False):
            with self.subTest(cpu_count=value), self.assertRaisesRegex(
                    ValueError, "guest must expose exactly two CPUs"):
                inspect_host(cpu_count=value)

        prerequisites = (
            ({"system": "Darwin"}, "Linux x86-64 required"),
            ({"machine": "aarch64"}, "Linux x86-64 required"),
            ({"euid": 0}, "qualification must run as the non-root runtime user"),
            ({"release": {"ID": "fedora"}},
             "selected secureblue Fedora 45 generic image required"),
            ({"virt": "none"}, "disposable QEMU/KVM guest required"),
            ({"container_return": 0},
             "containers are not Fedora boot qualification"),
            ({"memory_kib": 2 * 1024 * 1024 + 1},
             "guest exceeds the 2 GiB memory ceiling"),
            ({"cgroup_v2": False}, "cgroup v2 required"),
            ({"selinux": "Permissive"}, "SELinux must remain enforcing"),
        )
        for changes, message in prerequisites:
            with self.subTest(changes=changes), self.assertRaisesRegex(
                    ValueError, message):
                inspect_host(**changes)

    def test_image_owned_source_rule_is_exact_and_required(self):
        rule_path = (ROOT / "image/overlay/usr/lib/udev/rules.d/"
                     "61-symbi-qualification-source.rules")
        raw = rule_path.read_text()
        self.assertEqual(validate_udev_rule(raw), EXPECTED_UDEV_RULE)
        hardener = (ROOT / "image/harden-image.sh").read_text()
        digest = hashlib.sha256(rule_path.read_bytes()).hexdigest()
        self.assertIn("61-symbi-qualification-source.rules", hardener)
        self.assertIn("qualification_rule_sha256=" + digest, hardener)
        self.assertIn('sha256sum < "$qualification_rule"', hardener)
        mutations = {
            "broad serial": raw.replace('ATTR{serial}=="SYMBIQUAL"',
                                        'ATTR{serial}=="?*"'),
            "parent serial": raw.replace('ATTR{serial}=="SYMBIQUAL"',
                                         'ATTRS{serial}=="SYMBIQUAL"'),
            "dynamic link": raw.replace("virtio-SYMBIQUAL", "virtio-$attr{serial}", 1),
            "all kernel names": raw.replace('KERNEL=="vd*", ', ""),
            "all transports": raw.replace(', DRIVERS=="virtio_blk"', ""),
            "partitions": raw.replace('ENV{DEVTYPE}=="disk"', 'ENV{DEVTYPE}=="partition"'),
            "extra rule": raw + raw,
            "suffix without final newline": raw + "BROKEN",
        }
        for name, changed in mutations.items():
            with self.subTest(name=name):
                self.assertNotEqual(hashlib.sha256(changed.encode()).hexdigest(), digest)
                with self.assertRaisesRegex(ValueError, "udev rule"):
                    validate_udev_rule(changed)
        with self.assertRaisesRegex(ValueError, "rule is absent"):
            validate_installed_udev_rule(
                Path("/usr/lib/udev/rules.d/61-symbi-missing-fixture.rules"))

        diagnostic = DIAGNOSTIC_PATH.read_bytes()
        diagnostic_hash = hashlib.sha256(diagnostic).hexdigest()
        self.assertTrue(DIAGNOSTIC_PATH.stat().st_mode & 0o111)
        self.assertIn("qualification_diagnostic_sha256=" + diagnostic_hash, hardener)
        self.assertIn('sha256sum < "$qualification_diagnostic"', hardener)

    def diagnostic_disk(self, *, serial="SYMBIQUAL", driver="virtio_blk",
                        devlinks=""):
        empty = hashlib.sha256(b"").hexdigest()
        properties = {"DEVNAME": "/dev/vdb", "DEVTYPE": "disk"}
        if devlinks:
            properties["DEVLINKS"] = devlinks
        return {
            "name": "vdb", "major_minor": "252:16", "read_only": True,
            "sysfs_path": "/sys/devices/pci0000:00/virtio2/block/vdb",
            "event_serial": serial, "parent_serial": None,
            "transport_subsystem": "virtio", "transport_driver": driver,
            "uevent": {"bytes": 0, "sha256": empty, "properties": {}},
            "udev": {"returncode": 0, "stdout_bytes": 0,
                     "stdout_sha256": empty, "stderr_bytes": 0,
                     "stderr_sha256": empty, "properties": properties},
        }

    @staticmethod
    def diagnostic_link(exists=False):
        return {
            "exists": exists, "is_symlink": exists, "uid": 0 if exists else None,
            "gid": 0 if exists else None, "nlink": 1 if exists else None,
            "target": "../../vdb" if exists else None,
            "resolved": "/dev/vdb" if exists else None,
        }

    def diagnostic_record(self, disk=None, *, rule_exact=True, before=False,
                          after=False):
        disk = self.diagnostic_disk() if disk is None else disk
        digest = hashlib.sha256(source_diagnostic.EXPECTED_RULE).hexdigest()
        rule = {
            "path": str(source_diagnostic.RULE), "exists": True,
            "regular": True, "root_owned": True, "mode": "0644",
            "bytes": len(source_diagnostic.EXPECTED_RULE), "sha256": digest,
            "expected_sha256": digest, "exact_match": rule_exact,
        }
        empty = hashlib.sha256(b"").hexdigest()
        settled = {"timeout_seconds": 10, "returncode": 0, "elapsed_ms": 25,
                   "stdout_bytes": 0, "stdout_sha256": empty,
                   "stderr_bytes": 0, "stderr_sha256": empty}
        return source_diagnostic.build_record(
            disks=[disk], rule=rule, before=self.diagnostic_link(before),
            after=self.diagnostic_link(after), settled=settled)

    def test_source_diagnostic_distinguishes_each_udev_boundary_without_selecting(self):
        record = self.diagnostic_record()
        observed = validate_source_diagnostic(record)
        self.assertFalse(observed["selector_applied"])
        self.assertFalse(observed["qualified"])
        self.assertTrue(observed["diagnosis"]["source_serial_on_read_only_disk"])
        self.assertTrue(observed["diagnosis"]["source_serial_driver_match"])
        self.assertFalse(observed["diagnosis"]["udev_database_has_fixed_link"])
        self.assertFalse(observed["diagnosis"]["filesystem_link_after_settle"])

        missing_serial = self.diagnostic_record(
            self.diagnostic_disk(serial=None))
        self.assertFalse(missing_serial["diagnosis"]["source_serial_on_read_only_disk"])
        parent_only = self.diagnostic_disk(serial=None)
        parent_only["parent_serial"] = "SYMBIQUAL"
        parent_only = self.diagnostic_record(parent_only)
        self.assertFalse(parent_only["diagnosis"]["source_serial_on_read_only_disk"])
        self.assertFalse(parent_only["diagnosis"]["source_serial_driver_match"])
        wrong_driver = self.diagnostic_record(
            self.diagnostic_disk(driver="virtio_scsi"))
        self.assertTrue(wrong_driver["diagnosis"]["source_serial_on_read_only_disk"])
        self.assertFalse(wrong_driver["diagnosis"]["source_serial_driver_match"])
        wrong_rule = self.diagnostic_record(rule_exact=False)
        self.assertFalse(wrong_rule["diagnosis"]["installed_rule_exact"])
        database_only = self.diagnostic_record(self.diagnostic_disk(
            devlinks="/dev/disk/by-id/virtio-SYMBIQUAL"))
        self.assertTrue(database_only["diagnosis"]["udev_database_has_fixed_link"])
        self.assertFalse(database_only["diagnosis"]["filesystem_link_after_settle"])
        appeared = self.diagnostic_record(before=False, after=True)
        self.assertTrue(appeared["diagnosis"]["filesystem_link_appeared_during_settle"])

    def test_source_diagnostic_settle_uses_service_wall_bound(self):
        completed = subprocess.CompletedProcess([], 0, b"", b"")
        runner = mock.Mock(return_value=completed)
        observed = source_diagnostic.settle(
            runner=runner, clock=mock.Mock(side_effect=(10, 38)))
        self.assertEqual(observed["elapsed_ms"], 28_000)
        self.assertEqual(source_diagnostic.MAX_SETTLE_ELAPSED_MS, 120_000)
        self.assertEqual(source_diagnostic.MAX_SETTLE_ELAPSED_MS,
                         MAX_SETTLE_ELAPSED_MS)
        runner.assert_called_once_with(
            ["/usr/bin/udevadm", "settle", "--timeout=10",
             "--exit-if-exists=/dev/disk/by-id/virtio-SYMBIQUAL"],
            stdin=subprocess.DEVNULL, capture_output=True, timeout=12,
            env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C.UTF-8"})

        record = self.diagnostic_record()
        record["settle"] = observed
        self.assertEqual(validate_source_diagnostic(record), record)
        record["settle"]["elapsed_ms"] = MAX_SETTLE_ELAPSED_MS
        self.assertEqual(validate_source_diagnostic(record), record)
        record["settle"]["elapsed_ms"] += 1
        with self.assertRaisesRegex(ValueError, "settle result"):
            validate_source_diagnostic(record)

        with self.assertRaisesRegex(ValueError, "bounded udev settle result"):
            source_diagnostic.settle(
                runner=mock.Mock(return_value=completed),
                clock=mock.Mock(side_effect=(0, 121)))

    def test_source_diagnostic_serial_record_is_bounded_and_non_authorizing(self):
        record = self.diagnostic_record()
        with tempfile.TemporaryDirectory() as directory:
            serial = Path(directory) / "serial.log"
            serial.write_bytes(
                b"boot output\nSYMBI_SOURCE_DIAGNOSTIC="
                + json.dumps(record, sort_keys=True, separators=(",", ":")).encode()
                + b"\nmore boot output\n")
            self.assertEqual(extract_source_diagnostic(serial), record)
            serial.write_bytes(serial.read_bytes() + b"SYMBI_SOURCE_DIAGNOSTIC={}\n")
            with self.assertRaisesRegex(ValueError, "ambiguous"):
                extract_source_diagnostic(serial)
        for field in ("qualified", "selector_applied"):
            changed = copy.deepcopy(record)
            changed[field] = True
            with self.subTest(field=field), self.assertRaises(ValueError):
                validate_source_diagnostic(changed)
        for path, wrong_value in (
                (("schema",), True),
                (("qualified",), 0),
                (("selector_applied",), 0),
                (("diagnosis", "read_only_whole_disk_count"), True),
                (("diagnosis", "source_serial_on_read_only_disk"), 1),
                (("diagnosis", "source_serial_driver_pair_count"), -1)):
            changed = copy.deepcopy(record)
            parent = changed
            for component in path[:-1]:
                parent = parent[component]
            parent[path[-1]] = wrong_value
            with self.subTest(path=path, wrong_value=wrong_value), \
                    self.assertRaises(ValueError):
                validate_source_diagnostic(changed)
        malformed_links = (
            {**record["link_before_settle"], "exists": True,
             "is_symlink": True, "uid": 0, "gid": 0, "nlink": 1},
            {**record["link_before_settle"], "exists": True,
             "uid": -1, "gid": 0, "nlink": 1},
            {**record["link_before_settle"], "exists": True,
             "uid": 0, "gid": 0, "nlink": 0},
        )
        for link in malformed_links:
            changed = copy.deepcopy(record)
            changed["link_before_settle"] = link
            with self.subTest(link=link), self.assertRaises(ValueError):
                validate_source_diagnostic(changed)
        malformed_rules = (
            {**record["rule"], "bytes": -1, "exact_match": False},
            {**record["rule"], "exists": False, "regular": False,
             "root_owned": False, "exact_match": False},
        )
        for rule in malformed_rules:
            changed = copy.deepcopy(record)
            changed["rule"] = rule
            with self.subTest(rule=rule), self.assertRaises(ValueError):
                validate_source_diagnostic(changed)
        changed = copy.deepcopy(record)
        changed["diagnosis"]["filesystem_link_after_settle"] = True
        with self.assertRaisesRegex(ValueError, "inconsistent"):
            validate_source_diagnostic(changed)

        string_paths = (
            ("purpose",), ("product",), ("source_link_path",),
            ("rule", "path"), ("rule", "mode"), ("rule", "sha256"),
            ("rule", "expected_sha256"),
            ("settle", "stdout_sha256"), ("settle", "stderr_sha256"),
            ("whole_disks", 0, "name"),
            ("whole_disks", 0, "major_minor"),
            ("whole_disks", 0, "sysfs_path"),
            ("whole_disks", 0, "event_serial"),
            ("whole_disks", 0, "parent_serial"),
            ("whole_disks", 0, "transport_subsystem"),
            ("whole_disks", 0, "transport_driver"),
            ("whole_disks", 0, "uevent", "sha256"),
            ("whole_disks", 0, "udev", "stdout_sha256"),
            ("whole_disks", 0, "udev", "stderr_sha256"),
            ("whole_disks", 0, "udev", "properties", "DEVNAME"),
        )
        for path in string_paths:
            for wrong_type in (1, True, {}, []):
                changed = copy.deepcopy(record)
                parent = changed
                for component in path[:-1]:
                    parent = parent[component]
                parent[path[-1]] = wrong_type
                with self.subTest(path=path, wrong_type=type(wrong_type).__name__), \
                        self.assertRaises(ValueError):
                    validate_source_diagnostic(changed)
        changed = copy.deepcopy(record)
        changed["whole_disks"][0]["udev"]["properties"] = {
            1: "/dev/vdb"
        }
        with self.assertRaises(ValueError):
            validate_source_diagnostic(changed)

        primary = "TimeoutError: primary qualification failure"
        for error in (TypeError("wrong diagnostic type"),
                      KeyError("missing diagnostic key"),
                      RuntimeError("diagnostic parser failure")):
            retained = {"passed": False, "failure": primary}
            retain_source_diagnostic(
                retained, Path("unused"),
                extractor=mock.Mock(side_effect=error))
            self.assertEqual(retained["failure"], primary)
            self.assertNotIn("source_diagnostic", retained)
            self.assertTrue(retained["source_diagnostic_error"].startswith(
                type(error).__name__ + ":"))
        for error in (KeyboardInterrupt(), SystemExit(), GeneratorExit()):
            retained = {"passed": False, "failure": primary}
            with self.subTest(process_control=type(error).__name__), \
                    self.assertRaises(type(error)):
                retain_source_diagnostic(
                    retained, Path("unused"),
                    extractor=mock.Mock(side_effect=error))
            self.assertEqual(retained["failure"], primary)

    def test_source_diagnostic_observes_exact_sysfs_and_udev_properties(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            sys_block = root / "sys/class/block"
            sys_block.mkdir(parents=True)
            entry = sys_block / "vdb"
            device = entry / "device"
            device.mkdir(parents=True)
            (entry / "dev").write_text("252:16\n")
            (entry / "ro").write_text("1\n")
            (entry / "uevent").write_text(
                "MAJOR=252\nMINOR=16\nDEVNAME=vdb\nDEVTYPE=disk\n")
            (entry / "serial").write_text("SYMBIQUAL\n")
            subsystem = root / "devices/virtio"
            driver = root / "devices/virtio_blk"
            subsystem.mkdir(parents=True)
            driver.mkdir()
            (device / "subsystem").symlink_to(subsystem)
            (device / "driver").symlink_to(driver)
            properties = (b"DEVNAME=/dev/vdb\nDEVTYPE=disk\n"
                          b"DEVLINKS=/dev/disk/by-id/virtio-SYMBIQUAL\n")
            completed = subprocess.CompletedProcess([], 0, properties, b"")
            rows = source_diagnostic.observe_whole_disks(
                sys_block, runner=mock.Mock(return_value=completed))
        self.assertEqual(rows[0]["event_serial"], "SYMBIQUAL")
        self.assertIsNone(rows[0]["parent_serial"])
        self.assertEqual(rows[0]["transport_driver"], "virtio_blk")
        self.assertEqual(rows[0]["uevent"]["properties"]["DEVTYPE"], "disk")
        self.assertEqual(rows[0]["udev"]["properties"]["DEVLINKS"],
                         "/dev/disk/by-id/virtio-SYMBIQUAL")

    def test_source_block_identity_uses_exact_serial_not_device_order(self):
        inventory, link = self.block_identity_fixture()
        self.assertEqual(validate_block_identity(inventory, link), {
            "link": "/dev/disk/by-id/virtio-SYMBIQUAL",
            "link_target": "../../vdb",
            "path": "/dev/vdb",
            "sysfs_name": "vdb",
            "serial": "SYMBIQUAL",
            "major_minor": "252:16",
            "read_only": True,
            "transport_subsystem": "virtio",
            "transport_driver": "virtio_blk",
            "root_path": "/dev/vda",
            "root_sysfs_name": "vda",
            "root_serial": "SYMBIROOT",
            "root_major_minor": "252:0",
            "root_read_only": False,
            "root_transport_subsystem": "virtio",
            "root_transport_driver": "virtio_blk",
        })
        reversed_inventory = list(reversed(inventory))
        self.assertEqual(validate_block_identity(reversed_inventory, link)["path"],
                         "/dev/vdb")

    def test_source_inventory_reads_the_virtio_event_serial(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            sys_block = root / "sys/class/block"
            dev_root = root / "dev"
            entry = sys_block / "vda"
            (entry / "device").mkdir(parents=True)
            dev_root.mkdir()
            (entry / "serial").write_text("SYMBIROOT")
            (entry / "device/serial").write_text("CONFLICTING-PARENT")
            (entry / "dev").write_text("252:0\n")
            (entry / "ro").write_text("0\n")
            (dev_root / "vda").touch()
            rows = observe_block_inventory(sys_block, dev_root)
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["serial"], "SYMBIROOT")
            (entry / "serial").unlink()
            self.assertEqual(observe_block_inventory(sys_block, dev_root), [])

    def test_source_block_identity_rejects_adversarial_aliases(self):
        inventory, link = self.block_identity_fixture()
        cases = {}
        cases["absent source"] = (inventory[:1], link)
        duplicate = copy.deepcopy(inventory)
        duplicate.append({**duplicate[1], "name": "vdc", "path": "/dev/vdc",
                          "major_minor": "252:32", "node_major_minor": "252:32"})
        cases["duplicate source serial"] = (duplicate, link)
        wrong_serial = copy.deepcopy(inventory)
        wrong_serial[1]["serial"] = "WRONG"
        cases["wrong source serial"] = (wrong_serial, link)
        root_alias = copy.deepcopy(inventory)
        root_alias[1]["major_minor"] = root_alias[0]["major_minor"]
        root_alias[1]["node_major_minor"] = root_alias[0]["major_minor"]
        cases["root major alias"] = (root_alias, link)
        cases["link points at root"] = (
            inventory, {**link, "target": "../../vda", "resolved": "/dev/vda"})
        cases["absolute preexisting link"] = (
            inventory, {**link, "target": "/dev/vdb"})
        cases["non-symlink source path"] = (
            inventory, {**link, "is_symlink": False})
        non_block = copy.deepcopy(inventory)
        non_block[1]["node_block"] = False
        non_block[1]["node_major_minor"] = None
        cases["non-block target"] = (non_block, link)
        wrong_major = copy.deepcopy(inventory)
        wrong_major[1]["node_major_minor"] = "252:17"
        cases["mismatched major minor"] = (wrong_major, link)
        writable = copy.deepcopy(inventory)
        writable[1]["read_only"] = False
        cases["writable source"] = (writable, link)
        partition = copy.deepcopy(inventory)
        partition[1]["whole_disk"] = False
        cases["source partition"] = (partition, link)
        for name, (changed_inventory, changed_link) in cases.items():
            with self.subTest(name=name), self.assertRaises(ValueError):
                validate_block_identity(changed_inventory, changed_link)

    def test_source_identity_and_controller_cleanup_fail_closed(self):
        expected = self.expected()["source_disk"]
        raw = ("DEVNAME=/dev/vdb\nTYPE=ext4\nLABEL=SYMBIQUAL\nUUID="
               + expected["uuid"] + "\n")
        self.assertEqual(validate_source_identity(raw, expected), {
            "TYPE": "ext4", "LABEL": "SYMBIQUAL", "UUID": expected["uuid"],
        })
        for changed in (raw.replace("TYPE=ext4", "TYPE=xfs"),
                        raw.replace("LABEL=SYMBIQUAL", "LABEL=OTHER"),
                        raw.replace(expected["uuid"], "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa")):
            with self.subTest(raw=changed), self.assertRaises(ValueError):
                validate_source_identity(changed, expected)

        identity = {"pid": 4242, "ppid": 1, "starttime": 777,
                    "executable_device": 8, "executable_inode": 9,
                    "uid": 10001, "gid": 10001, "pidfd": 10}
        child = mock.Mock(pid=4242)
        child.poll.return_value = None
        send_signal = mock.Mock(side_effect=PermissionError(
            errno.EACCES, "Permission denied"))
        failure = "TimeoutError: Landlock guest did not report"
        qmp = mock.Mock(side_effect=ValueError(
            "unexpected QMP response schema"))
        prove_exit = mock.Mock(return_value=False)
        record = {"failure": failure,
                  "child_cleanup": stop_child(
                      child, identity, {"path": Path("/output/qmp.sock")},
                      request=qmp, prove_exit=prove_exit,
                      verify=mock.Mock(return_value=None),
                      send_signal=send_signal)}
        self.assertEqual(record["failure"], failure)
        self.assertTrue(record["child_cleanup"]["attempted"])
        self.assertFalse(record["child_cleanup"]["qmp_quit"])
        self.assertFalse(record["child_cleanup"]["exit_proven"])
        self.assertEqual(record["child_cleanup"]["errors"], [
            "ValueError: unexpected QMP response schema",
            "PermissionError: [Errno 13] Permission denied",
            "PermissionError: [Errno 13] Permission denied",
        ])
        qmp.assert_called_once_with({"path": Path("/output/qmp.sock")}, "quit")
        self.assertEqual(send_signal.call_args_list, [
            mock.call(identity, signal.SIGTERM),
            mock.call(identity, signal.SIGKILL),
        ])
        child.terminate.assert_not_called()
        child.kill.assert_not_called()

        controlled = mock.Mock(pid=4242)
        controlled.poll.return_value = None
        qmp = mock.Mock(return_value={})
        cleanup = stop_child(
            controlled, identity, {"path": Path("/output/qmp.sock")},
            request=qmp, prove_exit=mock.Mock(side_effect=(False, True)),
            verify=mock.Mock(return_value=None), send_signal=mock.Mock())
        self.assertTrue(cleanup["qmp_quit"])
        self.assertTrue(cleanup["exit_proven"])
        self.assertFalse(cleanup["terminated"])
        self.assertFalse(cleanup["killed"])
        controlled.terminate.assert_not_called()
        controlled.kill.assert_not_called()

        # QEMU documents that quit may close QMP before returning a response.
        # Exact pidfd plus direct-child exit proof is sufficient for cleanup;
        # a signal fallback must not run after that proof succeeds.
        eof_child = mock.Mock(pid=4242)
        eof_child.poll.return_value = None
        qmp = mock.Mock(side_effect=EOFError("synthetic QMP close after quit"))
        send_signal = mock.Mock(side_effect=PermissionError("must not signal"))
        cleanup = stop_child(
            eof_child, identity, {"path": Path("/output/qmp.sock")},
            request=qmp, prove_exit=mock.Mock(side_effect=(False, True)),
            verify=mock.Mock(return_value=None), send_signal=send_signal)
        self.assertTrue(cleanup["exit_proven"])
        self.assertFalse(cleanup["qmp_quit"])
        self.assertFalse(cleanup["terminated"])
        self.assertFalse(cleanup["killed"])
        self.assertEqual(cleanup["errors"],
                         ["EOFError: synthetic QMP close after quit"])
        send_signal.assert_not_called()
        eof_child.terminate.assert_not_called()
        eof_child.kill.assert_not_called()

        reused = mock.Mock(pid=4242)
        reused.poll.return_value = None
        cleanup = stop_child(
            reused, identity, {"path": Path("/output/qmp.sock")},
            request=mock.Mock(), prove_exit=mock.Mock(return_value=False),
            verify=mock.Mock(side_effect=ValueError("PID identity changed")),
            send_signal=mock.Mock())
        self.assertFalse(cleanup["exit_proven"])
        reused.terminate.assert_not_called()
        reused.kill.assert_not_called()

        with tempfile.TemporaryDirectory() as directory:
            qmp_path = Path(directory) / "qmp.sock"
            channel = socket.socket(socket.AF_UNIX)
            channel.bind(str(qmp_path))
            os.chmod(qmp_path, 0o700)
            qmp_identity = path_identity(qmp_path.lstat())
            overlay = Path(directory) / "guest.qcow2"
            overlay.write_bytes(b"synthetic overlay")
            overlay_identity = path_identity(overlay.stat())
            self.assertFalse(discard_control_socket(
                qmp_path, qmp_identity, exit_proven=False)["removed"])
            self.assertFalse(discard_overlay(
                overlay, overlay_identity, exit_proven=False)["removed"])
            self.assertTrue(qmp_path.exists())
            self.assertTrue(overlay.exists())
            channel.close()
            cleanup = discard_control_socket(
                qmp_path, qmp_identity, exit_proven=True)
            self.assertEqual(cleanup, {"attempted": True, "removed": True,
                                       "errors": []})
            cleanup = discard_overlay(
                overlay, overlay_identity, exit_proven=True)
            self.assertEqual(cleanup, {"attempted": True, "removed": True,
                                       "errors": []})
            self.assertFalse(overlay.exists())

    def test_qmp_protocol_is_exact_and_bounded(self):
        class Stream:
            def __init__(self, lines):
                self.lines = iter(lines)
                self.writes = []

            def readline(self, _maximum):
                value = next(self.lines, b"")
                if isinstance(value, Exception):
                    raise value
                return value

            def write(self, raw):
                self.writes.append(raw)

            def flush(self):
                pass

        greeting = (b'{"QMP":{"version":{"qemu":{"major":9,"minor":2,'
                    b'"micro":0},"package":""},"capabilities":["oob"]}}\n')
        capabilities = b'{"return":{},"id":"symbi-qmp-capabilities"}\n'
        legacy_status = (b'{"return":{"running":true,"singlestep":false,'
                         b'"status":"running"},"id":"symbi-query-status"}\n')
        current_status = (b'{"return":{"running":true,"status":"running"},'
                          b'"id":"symbi-query-status"}\n')
        running_event = (b'{"event":"RESUME","timestamp":{"seconds":1,'
                         b'"microseconds":2}}\n')
        for name, status, expected in (
            ("legacy singlestep", legacy_status,
             {"running": True, "singlestep": False, "status": "running"}),
            ("current", current_status,
             {"running": True, "status": "running"}),
        ):
            with self.subTest(name=name):
                stream = Stream([greeting, capabilities, status])
                self.assertEqual(qmp_request(stream, "query-status"), expected)
                self.assertEqual(len(stream.writes), 2)
        event_stream = Stream([
            greeting, capabilities, running_event, current_status])
        self.assertEqual(qmp_request(event_stream, "query-status"),
                         {"running": True, "status": "running"})
        bounded_stream = Stream([
            greeting, capabilities,
            *([running_event] * (MAX_QMP_MESSAGES_PER_CALL - 1)),
            current_status,
        ])
        self.assertEqual(qmp_request(bounded_stream, "query-status"),
                         {"running": True, "status": "running"})
        quit_stream = Stream([
            greeting, capabilities,
            b'{"event":"SHUTDOWN","data":{"guest":false,'
            b'"reason":"host-qmp-quit"},"timestamp":{"seconds":1,'
            b'"microseconds":3}}\n',
            b'{"return":{},"id":"symbi-quit"}\n'])
        self.assertEqual(qmp_request(quit_stream, "quit"), {})
        blocks = [
            {"device": "symbi-atomic-root", "qdev": ROOT_BACKEND_QDEV,
             "inserted": {"file": "/output/guest.qcow2", "drv": "qcow2",
                          "ro": False, "backing_file": "/inputs/atomic.raw"}},
            {"device": "symbi-qualification-source",
             "qdev": SOURCE_BACKEND_QDEV,
             "inserted": {"file": "/inputs/source.raw", "drv": "raw",
                          "ro": True}},
        ]

        def response(value, request_id):
            return (json.dumps({"return": value, "id": request_id},
                               separators=(",", ":")) + "\n").encode()

        topology_stream = Stream([
            greeting, capabilities, response(blocks, "symbi-query-block"),
            response(1, "symbi-root-bootindex"),
            response(-1, "symbi-source-bootindex"),
        ])
        topology = qmp_request(topology_stream, "query-block-topology")
        self.assertEqual(topology, validate_qmp_topology_record(topology))
        self.assertEqual(topology_stream.writes, [
            b'{"execute":"qmp_capabilities","id":"symbi-qmp-capabilities"}\n',
            b'{"execute":"query-block","id":"symbi-query-block"}\n',
            (b'{"execute":"qom-get","id":"symbi-root-bootindex",'
             b'"arguments":{"path":"/machine/peripheral/'
             b'symbi-atomic-root-device","property":"bootindex"}}\n'),
            (b'{"execute":"qom-get","id":"symbi-source-bootindex",'
             b'"arguments":{"path":"/machine/peripheral/'
             b'symbi-qualification-source-device","property":"bootindex"}}\n'),
        ])
        for forbidden in ("qmp_capabilities", "stop", "cont", "system_reset"):
            with self.subTest(forbidden=forbidden), self.assertRaises(ValueError):
                qmp_request(Stream([]), forbidden)

        expected = validate_qmp_block_topology(blocks, 1, -1)
        mutations = {
            "blocks not list": {},
            "missing source": blocks[:1],
            "duplicate root": [blocks[0], blocks[0]],
            "root drive": [{**blocks[0], "device": "other"}, blocks[1]],
            "root parent qdev": [
                {**blocks[0], "qdev": "symbi-atomic-root-device"}, blocks[1]],
            "root backend under another parent": [
                {**blocks[0], "qdev":
                 "/machine/peripheral/other/virtio-backend"}, blocks[1]],
            "root inserted": [{**blocks[0], "inserted": []}, blocks[1]],
            "root file": [{**blocks[0], "inserted": {
                **blocks[0]["inserted"], "file": "/inputs/source.raw"}}, blocks[1]],
            "root format": [{**blocks[0], "inserted": {
                **blocks[0]["inserted"], "drv": "raw"}}, blocks[1]],
            "root readonly": [{**blocks[0], "inserted": {
                **blocks[0]["inserted"], "ro": True}}, blocks[1]],
            "root backing": [{**blocks[0], "inserted": {
                **blocks[0]["inserted"], "backing_file": "/other"}}, blocks[1]],
            "source drive": [blocks[0], {**blocks[1], "device": "other"}],
            "source parent qdev": [
                blocks[0],
                {**blocks[1], "qdev": "symbi-qualification-source-device"}],
            "source backend under another parent": [
                blocks[0], {**blocks[1], "qdev":
                            "/machine/peripheral/other/virtio-backend"}],
            "source writable": [blocks[0], {**blocks[1], "inserted": {
                **blocks[1]["inserted"], "ro": False}}],
            "source backing": [blocks[0], {**blocks[1], "inserted": {
                **blocks[1]["inserted"], "backing_file": "/other"}}],
        }
        for name, changed in mutations.items():
            with self.subTest(topology_mutation=name), self.assertRaises(ValueError):
                validate_qmp_block_topology(changed, 1, -1)
        for name, root_index, source_index in (
            ("root bool", True, -1), ("root missing", None, -1),
            ("root wrong", 2, -1), ("source bool", 1, False),
            ("source included", 1, 2), ("source missing", 1, None),
        ):
            with self.subTest(bootindex_mutation=name), self.assertRaises(ValueError):
                validate_qmp_block_topology(blocks, root_index, source_index)
        for key, value in (("schema", True), ("strict_boot", 1),
                           ("root", []), ("source", None)):
            changed = copy.deepcopy(expected)
            changed[key] = value
            with self.subTest(record_mutation=key), self.assertRaises(ValueError):
                validate_qmp_topology_record(changed)
        changed = copy.deepcopy(expected)
        changed["root"]["bootindex"] = True
        with self.assertRaises(ValueError):
            validate_qmp_topology_record(changed)
        changed = copy.deepcopy(expected)
        changed["root"]["qdev"] = "symbi-atomic-root-device"
        with self.assertRaises(ValueError):
            validate_qmp_topology_record(changed)

        invalid = {
            "extra greeting field": (
                greeting.replace(b'"QMP":', b'"extra":1,"QMP":'),
                capabilities, current_status),
            "extra capabilities field": (
                greeting, b'{"return":{},"id":"symbi-qmp-capabilities","extra":1}\n',
                current_status),
            "event before capabilities": (
                greeting, running_event, capabilities, current_status),
            "wrong response id": (
                greeting, capabilities,
                current_status.replace(b"symbi-query-status", b"other")),
            "extra status field": (
                greeting, capabilities,
                current_status.replace(b'"status":"running"',
                                       b'"status":"running","extra":1')),
            "invalid legacy singlestep": (
                greeting, capabilities,
                legacy_status.replace(b'"singlestep":false',
                                      b'"singlestep":"false"')),
            "inconsistent state": (
                greeting, capabilities,
                current_status.replace(b'"running":true', b'"running":false')),
            "invalid event timestamp": (
                greeting, capabilities,
                running_event.replace(b'"microseconds":2',
                                      b'"microseconds":1000000'),
                current_status),
            "extra event field": (
                greeting, capabilities,
                running_event.replace(b'"event":"RESUME"',
                                      b'"event":"RESUME","extra":1'),
                current_status),
            "invalid event name": (
                greeting, capabilities,
                running_event.replace(b'"RESUME"', b'"resume"'),
                current_status),
            "invalid event data": (
                greeting, capabilities,
                running_event.replace(b'"timestamp":', b'"data":[],"timestamp":'),
                current_status),
            "too many events": (
                greeting, capabilities,
                *([running_event] * MAX_QMP_MESSAGES_PER_CALL),
                current_status),
            "malformed json": (b'{not-json}\n',),
            "truncated json": (greeting.removesuffix(b"\n"),),
            "oversized json": (b"{" + b"x" * MAX_QMP_MESSAGE_BYTES + b"}\n",),
            "timeout": (TimeoutError("synthetic timeout"),),
        }
        for constant in (b"NaN", b"Infinity", b"-Infinity"):
            invalid["event data " + constant.decode()] = (
                greeting, capabilities,
                running_event.replace(
                    b'"timestamp":',
                    b'"data":{"value":' + constant + b'},"timestamp":'),
                current_status,
            )
        for name, lines in invalid.items():
            with self.subTest(name=name), self.assertRaises((ValueError, TimeoutError)):
                qmp_request(Stream(lines), "query-status")

    def test_qmp_topology_observation_retries_only_socket_startup(self):
        topology = validate_qmp_block_topology([
            {"device": "symbi-atomic-root", "qdev": ROOT_BACKEND_QDEV,
             "inserted": {"file": "/output/guest.qcow2", "drv": "qcow2",
                          "ro": False, "backing_file": "/inputs/atomic.raw"}},
            {"device": "symbi-qualification-source",
             "qdev": SOURCE_BACKEND_QDEV,
             "inserted": {"file": "/inputs/source.raw", "drv": "raw",
                          "ro": True}},
        ], 1, -1)
        request = mock.Mock(side_effect=(
            FileNotFoundError(errno.ENOENT, "synthetic absent socket"),
            ConnectionRefusedError(errno.ECONNREFUSED, "synthetic startup"),
            topology,
        ))
        clock = mock.Mock(side_effect=(0.0, 0.1, 0.2))
        sleep = mock.Mock()
        missing_socket = mock.Mock()
        missing_socket.lstat.side_effect = FileNotFoundError(
            errno.ENOENT, "synthetic absent socket")
        self.assertEqual(observe_qmp_topology(
            {"path": missing_socket}, clock=clock, sleep=sleep,
            request=request), topology)
        self.assertEqual(request.call_count, 3)
        self.assertEqual(sleep.call_args_list, [mock.call(0.1), mock.call(0.1)])

        with self.assertRaisesRegex(ValueError, "synthetic malformed"):
            observe_qmp_topology(
                {}, request=mock.Mock(side_effect=ValueError("synthetic malformed")))
        with self.assertRaisesRegex(PermissionError, "synthetic denied"):
            observe_qmp_topology(
                {}, request=mock.Mock(side_effect=PermissionError(
                    errno.EACCES, "synthetic denied")))
        with self.assertRaisesRegex(TimeoutError, "within 30 seconds"):
            observe_qmp_topology(
                {"path": missing_socket},
                clock=mock.Mock(side_effect=(0.0, 30.0)),
                sleep=mock.Mock(), request=mock.Mock(side_effect=FileNotFoundError(
                    errno.ENOENT, "synthetic absent socket")))
        existing_socket = mock.Mock()
        existing_socket.lstat.return_value = mock.Mock()
        with self.assertRaisesRegex(FileNotFoundError, "synthetic process gone"):
            observe_qmp_topology(
                {"path": existing_socket}, request=mock.Mock(
                    side_effect=FileNotFoundError(
                        errno.ENOENT, "synthetic process gone")))

    def test_qmp_topology_failures_retain_only_fixed_predicate_results(self):
        blocks = [
            {"device": "symbi-atomic-root", "qdev": ROOT_BACKEND_QDEV,
             "inserted": {"file": "/output/guest.qcow2", "drv": "qcow2",
                          "ro": False, "backing_file": "/inputs/atomic.raw"}},
            {"device": "symbi-qualification-source",
             "qdev": SOURCE_BACKEND_QDEV,
             "inserted": {"file": "/inputs/source.raw", "drv": "raw",
                          "ro": True}},
        ]
        expected = qmp_topology_observation(blocks, 1, -1)
        self.assertEqual(validate_qmp_topology_observation(expected), expected)
        for section in ("inventory", "root", "source"):
            self.assertEqual(set(expected[section].values()), {"pass"})

        mapping_mutations = {
            ("root", "qdev"): [
                {**blocks[0], "qdev": "unreviewed-sensitive-value"}, blocks[1]],
            ("root", "inserted"): [
                {**blocks[0], "inserted": []}, blocks[1]],
            ("root", "file"): [
                {**blocks[0], "inserted": {
                    **blocks[0]["inserted"], "file": "/unreviewed/root"}}, blocks[1]],
            ("root", "format"): [
                {**blocks[0], "inserted": {
                    **blocks[0]["inserted"], "drv": "unreviewed-format"}}, blocks[1]],
            ("root", "read_only_type"): [
                {**blocks[0], "inserted": {
                    **blocks[0]["inserted"], "ro": 0}}, blocks[1]],
            ("root", "read_only"): [
                {**blocks[0], "inserted": {
                    **blocks[0]["inserted"], "ro": True}}, blocks[1]],
            ("root", "backing_file"): [
                {**blocks[0], "inserted": {
                    **blocks[0]["inserted"],
                    "backing_file": "/unreviewed/backing"}}, blocks[1]],
            ("source", "qdev"): [
                blocks[0], {**blocks[1], "qdev": "unreviewed-sensitive-value"}],
            ("source", "inserted"): [
                blocks[0], {**blocks[1], "inserted": None}],
            ("source", "file"): [
                blocks[0], {**blocks[1], "inserted": {
                    **blocks[1]["inserted"], "file": "/unreviewed/source"}}],
            ("source", "format"): [
                blocks[0], {**blocks[1], "inserted": {
                    **blocks[1]["inserted"], "drv": "unreviewed-format"}}],
            ("source", "read_only_type"): [
                blocks[0], {**blocks[1], "inserted": {
                    **blocks[1]["inserted"], "ro": 1}}],
            ("source", "read_only"): [
                blocks[0], {**blocks[1], "inserted": {
                    **blocks[1]["inserted"], "ro": False}}],
            ("source", "backing_file"): [
                blocks[0], {**blocks[1], "inserted": {
                    **blocks[1]["inserted"],
                    "backing_file": "/unreviewed/backing"}}],
        }
        for (section, predicate), changed in mapping_mutations.items():
            with self.subTest(section=section, predicate=predicate):
                with self.assertRaisesRegex(ValueError, "mapping differs") as caught:
                    validate_qmp_block_topology(changed, 1, -1)
                observation = caught.exception.qmp_topology_observation
                self.assertEqual(observation[section][predicate], "fail")
                retained = json.dumps(observation, sort_keys=True)
                self.assertNotIn("unreviewed", retained)
                self.assertEqual(
                    validate_qmp_topology_observation(observation), observation)

        index_mutations = (
            ("root", "bootindex_type", True, -1),
            ("root", "bootindex", 2, -1),
            ("source", "bootindex_type", 1, False),
            ("source", "bootindex", 1, 2),
        )
        for section, predicate, root_index, source_index in index_mutations:
            with self.subTest(section=section, predicate=predicate):
                with self.assertRaisesRegex(ValueError, "boot indexes differ") as caught:
                    validate_qmp_block_topology(blocks, root_index, source_index)
                self.assertEqual(
                    caught.exception.qmp_topology_observation[section][predicate],
                    "fail")

    def test_qmp_topology_row_failures_are_distinct_and_content_free(self):
        root = {"device": "symbi-atomic-root",
                "qdev": ROOT_BACKEND_QDEV,
                "inserted": {"file": "/output/guest.qcow2", "drv": "qcow2",
                             "ro": False,
                             "backing_file": "/inputs/atomic.raw"}}
        source = {"device": "symbi-qualification-source",
                  "qdev": SOURCE_BACKEND_QDEV,
                  "inserted": {"file": "/inputs/source.raw", "drv": "raw",
                               "ro": True}}
        cases = (
            ("not-list", {}, (("inventory", "is_list"),)),
            ("absent", [root], (
                ("inventory", "count"),
                ("inventory", "exact_devices"),
                ("source", "drive"),
            )),
            ("duplicate", [root, root], (
                ("inventory", "devices_unique"),
                ("inventory", "exact_devices"),
                ("root", "drive"),
                ("source", "drive"),
            )),
            ("unexpected", [root, {**source, "device": "unreviewed-device"}],
             (("inventory", "only_expected_devices"),
              ("inventory", "exact_devices"),
              ("source", "drive"))),
            ("non-object", [root, []],
             (("inventory", "rows_are_objects"),)),
            ("non-string-device", [root, {**source, "device": []}],
             (("inventory", "device_fields_are_strings"),)),
        )
        for name, changed, expected_failures in cases:
            with self.subTest(name=name):
                with self.assertRaises(ValueError) as caught:
                    validate_qmp_block_topology(changed, 1, -1)
                observation = caught.exception.qmp_topology_observation
                for section, predicate in expected_failures:
                    self.assertEqual(observation[section][predicate], "fail")
                self.assertNotIn(
                    "unreviewed", json.dumps(observation, sort_keys=True))
                validate_qmp_topology_observation(observation)

    def test_qmp_topology_observation_schema_rejects_mutations(self):
        blocks = [
            {"device": "symbi-atomic-root", "qdev": ROOT_BACKEND_QDEV,
             "inserted": {"file": "/output/guest.qcow2", "drv": "qcow2",
                          "ro": False, "backing_file": "/inputs/atomic.raw"}},
            {"device": "symbi-qualification-source",
             "qdev": SOURCE_BACKEND_QDEV,
             "inserted": {"file": "/inputs/source.raw", "drv": "raw",
                          "ro": True}},
        ]
        valid = qmp_topology_observation(blocks, 1, -1)
        mutations = (
            {**valid, "schema": True},
            {**valid, "extra": "fail"},
            {**valid, "inventory": {**valid["inventory"], "raw": "/secret"}},
            {**valid, "root": {**valid["root"], "file": True}},
            {**valid, "source": {**valid["source"], "format": "unknown"}},
        )
        for changed in mutations:
            with self.subTest(changed=changed), self.assertRaises(ValueError):
                validate_qmp_topology_observation(changed)

    def test_qmp_topology_failure_is_retained_before_result_write(self):
        blocks = [
            {"device": "symbi-atomic-root", "qdev": "changed-qdev",
             "inserted": {"file": "/output/guest.qcow2", "drv": "qcow2",
                          "ro": False, "backing_file": "/inputs/atomic.raw"}},
            {"device": "symbi-qualification-source",
             "qdev": SOURCE_BACKEND_QDEV,
             "inserted": {"file": "/inputs/source.raw", "drv": "raw",
                          "ro": True}},
        ]
        with self.assertRaisesRegex(ValueError, "mapping differs") as caught:
            validate_qmp_block_topology(blocks, 1, -1)
        record = {"passed": False}
        self.assertTrue(retain_qmp_topology_failure(record, caught.exception))
        self.assertEqual(record["block_topology_observation"]["root"]["qdev"],
                         "fail")
        self.assertNotIn("changed-qdev", json.dumps(record, sort_keys=True))
        self.assertFalse(retain_qmp_topology_failure({}, ValueError("other")))
        with self.assertRaisesRegex(ValueError, "duplicate"):
            retain_qmp_topology_failure(record, caught.exception)
        caught.exception.qmp_topology_observation["root"]["qdev"] = []
        with self.assertRaisesRegex(ValueError, "invalid QMP topology"):
            retain_qmp_topology_failure({}, caught.exception)

    def test_host_acceptance_requires_exact_qmp_boot_topology(self):
        with tempfile.TemporaryDirectory() as directory:
            output, expected, inputs, runtime = self.outer_landlock_fixture(directory)
            proof = validate_landlock_controller_result(
                0, output, expected, inputs, runtime)
            self.assertEqual(proof["landlock_abi"], 6)
            self.assertEqual(set(proof["public_reports"]),
                             set(json.loads((output / "result.json").read_text())[
                                 "public_reports"]))
            self.assertEqual(set(proof["retention_bindings"]),
                             set(SUCCESS_RETAINED_PATHS))
            for name, binding in proof["retention_bindings"].items():
                self.assertEqual(binding, _binding((output / name).read_bytes()))
            controller = json.loads((output / "result.json").read_text())
            cases = (
                ("exit", 1, controller),
                ("bool exit", False, controller),
                ("missing topology", 0,
                 {key: value for key, value in controller.items()
                  if key != "block_topology"}),
                ("wrong topology", 0, {**controller, "block_topology": {
                    **controller["block_topology"], "strict_boot": False}}),
                ("unqualified", 0, {**controller,
                                    "qualification_qualified": False}),
            )
            for name, exit_code, changed in cases:
                with self.subTest(name=name):
                    (output / "result.json").write_text(
                        json.dumps(changed, indent=2) + "\n")
                    with self.assertRaises(ValueError):
                        validate_landlock_controller_result(
                            exit_code, output, expected, inputs, runtime)
            (output / "result.json").write_text(
                json.dumps(controller, indent=2) + "\n")

    def test_outer_landlock_proof_rejects_forged_summary_without_reports(self):
        with tempfile.TemporaryDirectory() as directory:
            output, expected, inputs, runtime = self.outer_landlock_fixture(directory)
            shutil.rmtree(output / "evidence")
            (output / "report.json").unlink()
            controller = json.loads((output / "result.json").read_text())
            controller.update(passed=True, qualification_qualified=True)
            (output / "result.json").write_text(
                json.dumps(controller, indent=2) + "\n")
            with self.assertRaises(ValueError):
                validate_landlock_controller_result(
                    0, output, expected, inputs, runtime)

    def test_outer_landlock_proof_rejects_altered_omitted_and_extra_reports(self):
        def omitted(artifacts):
            artifacts.pop("release/managed.json")

        def extra(artifacts):
            artifacts["release/unexpected.json"] = b'{"passed":true}\n'

        for name, mutator in (("omitted", omitted), ("extra", extra)):
            with self.subTest(name=name), tempfile.TemporaryDirectory() as directory:
                output, expected, inputs, runtime = self.outer_landlock_fixture(
                    directory, mutator)
                with self.assertRaises(ValueError):
                    validate_landlock_controller_result(
                        0, output, expected, inputs, runtime)
        with tempfile.TemporaryDirectory() as directory:
            output, expected, inputs, runtime = self.outer_landlock_fixture(directory)
            (output / "evidence/platform.json").write_bytes(b'{"passed":false}\n')
            with self.assertRaises(ValueError):
                validate_landlock_controller_result(
                    0, output, expected, inputs, runtime)

    def test_outer_landlock_proof_rederives_source_drivers_and_test_counts(self):
        def changed_release(field, value):
            def mutate(artifacts):
                release = json.loads(artifacts["release/qualification.json"])
                if field == "source":
                    release["sha"] = value
                elif field == "driver":
                    release["cases"][0]["driver_sha256"] = value
                artifacts["release/qualification.json"] = (
                    json.dumps(release, indent=2) + "\n").encode()
            return mutate

        def changed_count(artifacts):
            path = "release/external-effects-verification.json"
            report = json.loads(artifacts[path])
            report["cases"] = 4
            artifacts[path] = (json.dumps(report, indent=2) + "\n").encode()

        for name, mutator in (
                ("source", changed_release("source", "0" * 40)),
                ("driver", changed_release("driver", "0" * 64)),
                ("count", changed_count)):
            with self.subTest(name=name), tempfile.TemporaryDirectory() as directory:
                output, expected, inputs, runtime = self.outer_landlock_fixture(
                    directory, mutator)
                with self.assertRaises(ValueError):
                    validate_landlock_controller_result(
                        0, output, expected, inputs, runtime)

    def test_outer_landlock_proof_binds_controller_inputs_and_report_claims(self):
        with tempfile.TemporaryDirectory() as directory:
            output, expected, inputs, runtime = self.outer_landlock_fixture(directory)
            controller = json.loads((output / "result.json").read_text())
            mutations = {
                "input": {**controller, "inputs": {
                    **controller["inputs"], "guest.py": "0" * 64}},
                "source disk": {**controller, "source_disk": {
                    **controller["source_disk"], "uuid": "changed"}},
                "ABI": {**controller, "landlock_abi": 7},
                "public report": {**controller, "public_reports": {
                    **controller["public_reports"], "platform.json": "0" * 64}},
            }
            for name, changed in mutations.items():
                with self.subTest(name=name):
                    (output / "result.json").write_text(
                        json.dumps(changed, indent=2) + "\n")
                    with self.assertRaises(ValueError):
                        validate_landlock_controller_result(
                            0, output, expected, inputs, runtime)

    def test_unique_json_rejects_constants_and_duplicate_keys(self):
        for constant in ("NaN", "Infinity", "-Infinity"):
            with self.subTest(constant=constant), self.assertRaisesRegex(
                    ValueError, "non-RFC JSON constant"):
                unique_json('{"nested":[{"value":' + constant + '}]}')
        with self.assertRaisesRegex(ValueError,
                                    "duplicate qualification report key"):
            unique_json('{"nested":{"value":1,"value":2}}')

    def test_qmp_peer_socket_and_process_identity_are_exact(self):
        identity = {"pid": 4242, "ppid": 1, "starttime": 777,
                    "executable_device": 8, "executable_inode": 9,
                    "executable": "/usr/bin/qemu-system-x86_64",
                    "cmdline_sha256": "a" * 64, "cmdline_bytes": 128,
                    "cgroup": "0::/qualification", "uid": 10001,
                    "gid": 10001, "pidfd": 10,
                    "proc_exe_verified": False}
        raw = struct.pack("=iII", 4242, 10001, 10001)
        self.assertEqual(validate_peer_credentials(raw, identity),
                         {"pid": 4242, "uid": 10001, "gid": 10001})
        for values in ((4243, 10001, 10001), (4242, 10002, 10001),
                       (4242, 10001, 10002)):
            with self.subTest(values=values), self.assertRaises(ValueError):
                validate_peer_credentials(struct.pack("=iII", *values), identity)
        validate_process_state(identity, {
            "pid": 4242, "ppid": 1, "starttime": 777,
            "cmdline_sha256": "a" * 64, "cmdline_bytes": 128,
            "cgroup": "0::/qualification", "uid": 10001, "gid": 10001,
            "proc_exe_verified": False,
        })
        changed = {key: identity[key] for key in
                   ("pid", "ppid", "starttime", "cmdline_sha256", "cmdline_bytes",
                    "cgroup", "uid", "gid", "proc_exe_verified")}
        for key, value in (("ppid", 2), ("starttime", 778),
                           ("cmdline_sha256", "b" * 64),
                           ("cmdline_bytes", 129),
                           ("cgroup", "0::/reused"), ("uid", 10002)):
            candidate = dict(changed)
            candidate[key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                validate_process_state(identity, candidate)
        executable_denied = dict(changed)
        executable_denied["proc_exe_verified"] = False
        executable_verified = dict(identity, proc_exe_verified=True)
        with self.assertRaises(ValueError):
            validate_process_state(executable_verified, executable_denied)
        unavailable = dict(identity, pidfd=None)
        reader = mock.Mock()
        with self.assertRaisesRegex(ValueError, "pidfd"):
            verify_process_identity(unavailable, reader=reader)
        reader.assert_not_called()

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "qmp.sock"
            with socket.socket(socket.AF_UNIX) as channel:
                channel.bind(str(path))
                os.chmod(path, 0o700)
                info = path.lstat()
                expected = path_identity(info)
                self.assertEqual(validate_socket_info(
                    info, os.geteuid(), os.getegid(), expected), expected)
                os.chmod(path, 0o770)
                with self.assertRaises(ValueError):
                    validate_socket_info(path.lstat(), os.geteuid(),
                                         os.getegid(), expected)
                os.chmod(path, 0o700)
                swapped = tuple(value + 1 if index == 1 else value
                                for index, value in enumerate(expected))
                with self.assertRaises(ValueError):
                    validate_socket_info(path.lstat(), os.geteuid(),
                                         os.getegid(), swapped)

    def test_process_identity_survives_proc_exe_denial_and_rejects_pid_reuse(self):
        command = [sys.executable, "-c", "import time; time.sleep(30)"]
        cgroup = Path("/proc/self/cgroup").read_text().strip()
        prepared = prepare_process_identity(command, cgroup)
        child = subprocess.Popen(command)
        identity = None
        try:
            with mock.patch("image.qualification.boot.os.pidfd_open", None):
                with self.assertRaisesRegex(ValueError, "pidfd"):
                    capture_process_identity(child, prepared)
            with mock.patch("image.qualification.boot.signal.getsignal",
                            return_value=signal.SIG_IGN):
                with self.assertRaisesRegex(ValueError, "pidfd"):
                    capture_process_identity(child, prepared)

            changed = dict(prepared)
            changed["cmdline_sha256"] = "0" * 64
            with self.assertRaisesRegex(ValueError, "identity changed"):
                capture_process_identity(child, changed)

            changed = dict(prepared)
            changed["executable_inode"] += 1
            with self.assertRaisesRegex(ValueError, "executable identity changed"):
                capture_process_identity(child, changed)

            proc_exe = Path("/proc") / str(child.pid) / "exe"
            original_stat = Path.stat

            def deny_proc_exe(path, *args, **kwargs):
                if path == proc_exe:
                    raise PermissionError(errno.EACCES, "synthetic proc denial",
                                          str(path))
                return original_stat(path, *args, **kwargs)

            def forbid_proc_exe(path, *args, **kwargs):
                if path == proc_exe:
                    raise PermissionError(errno.EPERM, "synthetic proc refusal",
                                          str(path))
                return original_stat(path, *args, **kwargs)

            with mock.patch.object(Path, "stat", forbid_proc_exe):
                with self.assertRaises(PermissionError):
                    capture_process_identity(child, prepared)

            with mock.patch.object(Path, "stat", deny_proc_exe):
                identity = capture_process_identity(child, prepared)
                self.assertFalse(identity["proc_exe_verified"])
                self.assertIsInstance(identity["pidfd"], int)
                verify_process_identity(identity)

            cleanup = stop_child(child, identity)
            self.assertTrue(cleanup["terminated"])
            self.assertFalse(cleanup["killed"])
            self.assertTrue(cleanup["exit_proven"])
            self.assertEqual(cleanup["errors"], [])
            observed = {key: identity[key] for key in
                        ("pid", "ppid", "starttime", "cmdline_sha256", "cmdline_bytes",
                         "cgroup", "uid", "gid", "proc_exe_verified")}
            reader = mock.Mock(return_value=observed)
            with self.assertRaisesRegex(ValueError, "exited"):
                verify_process_identity(identity, reader=reader)
            reader.assert_not_called()
        finally:
            if child.poll() is None:
                child.terminate()
                child.wait(timeout=5)
            if identity is not None and identity["pidfd"] is not None:
                os.close(identity["pidfd"])

    def test_process_identity_opens_pidfd_before_poll_or_proc_reads(self):
        command = [sys.executable, "-c", "pass"]
        prepared = prepare_process_identity(
            command, Path("/proc/self/cgroup").read_text().strip())
        events = []
        child = mock.Mock(pid=4242, args=command)
        child.poll.side_effect = lambda: events.append("poll")
        observed = {"pid": 4242, "ppid": os.getpid(), "starttime": 777,
                    "cmdline_sha256": prepared["cmdline_sha256"],
                    "cmdline_bytes": prepared["cmdline_bytes"],
                    "cgroup": prepared["cgroup"], "uid": os.geteuid(),
                    "gid": os.getegid(), "proc_exe_verified": False}
        observations = [observed, dict(observed, proc_exe_verified=True)]
        reader = mock.Mock(
            side_effect=lambda *_: (events.append("proc"), observations.pop(0))[1])
        real_pidfd_open = os.pidfd_open

        def open_pidfd(pid, flags):
            self.assertEqual((pid, flags), (4242, 0))
            events.append("pidfd")
            return real_pidfd_open(os.getpid(), 0)

        identity = None
        try:
            with mock.patch("image.qualification.boot.os.pidfd_open", open_pidfd):
                identity = capture_process_identity(child, prepared, reader=reader)
            self.assertEqual(events, ["pidfd", "proc", "proc", "poll"])
            self.assertTrue(identity["proc_exe_verified"])
        finally:
            if identity is not None:
                os.close(identity["pidfd"])

    def test_process_identity_rejects_changed_popen_argv_before_proc_reads(self):
        command = [sys.executable, "-c", "pass"]
        prepared = prepare_process_identity(
            command, Path("/proc/self/cgroup").read_text().strip())
        child = mock.Mock(pid=4242,
                          args=[sys.executable, "-c", "raise SystemExit(1)"])
        reader = mock.Mock()
        real_pidfd_open = os.pidfd_open

        def open_pidfd(pid, flags):
            self.assertEqual((pid, flags), (4242, 0))
            return real_pidfd_open(os.getpid(), 0)

        with mock.patch("image.qualification.boot.os.pidfd_open", open_pidfd), \
                self.assertRaisesRegex(ValueError,
                                       "QEMU Popen command identity changed"):
            capture_process_identity(child, prepared, reader=reader)
        reader.assert_not_called()
        child.poll.assert_not_called()

    def test_failed_cleanup_residue_does_not_hide_regular_evidence(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "source"
            evidence = Path(directory) / "evidence"
            destination = evidence / "guest"
            source.mkdir(mode=0o700)
            evidence.mkdir(mode=0o700)
            (evidence / "result.json").write_text(json.dumps({
                "passed": False,
                "qualified": False,
                "retention_deferred_until_outer_container_absence": True,
            }))
            (source / "result.json").write_text('{"passed":false}\n')
            (source / "progress.jsonl").write_text('{"sample":0}\n')
            expected_bytes = sum((source / name).stat().st_size
                                 for name in ("result.json", "progress.jsonl"))
            (source / "guest.qcow2").write_bytes(b"private overlay")
            (source / "report.raw").write_bytes(b'{"unexpected_private":"secret"}\n')
            with socket.socket(socket.AF_UNIX) as channel:
                channel.bind(str(source / "qmp.sock"))
                retained = retain_deferred_landlock_output(
                    source, evidence, {
                        "symbi-landlock-qemu": {
                            "removed": True, "absent": True}})
            self.assertTrue(retained["attempted"])
            self.assertEqual(retained["bytes"], expected_bytes)
            self.assertEqual(set(retained["cleanup_residue"]),
                             {"guest.qcow2", "qmp.sock", "report.raw"})
            self.assertTrue((destination / "result.json").is_file())
            self.assertTrue((destination / "progress.jsonl").is_file())
            self.assertFalse((destination / "guest.qcow2").exists())
            self.assertFalse((destination / "qmp.sock").exists())
            self.assertFalse((destination / "report.raw").exists())
            outer = json.loads((evidence / "result.json").read_text())
            self.assertFalse(outer["passed"])
            self.assertFalse(outer["qualified"])
            self.assertTrue(outer["outer_container_absence_proven"])
            self.assertFalse(
                outer["retention_deferred_until_outer_container_absence"])

    def test_landlock_retention_rejects_linked_source_and_destination_paths(self):
        def source_final(root):
            outside = root / "outside.json"
            outside.write_bytes(b'{}\n')
            source = root / "source"
            source.mkdir()
            (source / "result.json").symlink_to(outside)
            return source, root / "retained", outside

        def source_parent(root):
            source = root / "real-source"
            source.mkdir()
            (source / "result.json").write_bytes(b'{}\n')
            linked = root / "linked-source"
            linked.symlink_to(source, target_is_directory=True)
            return linked, root / "retained", None

        def destination_final(root):
            source = root / "source"
            source.mkdir()
            (source / "result.json").write_bytes(b'{}\n')
            outside = root / "outside"
            outside.write_bytes(b"unchanged")
            target = root / "retained"
            target.symlink_to(outside)
            return source, target, outside

        def destination_parent(root):
            source = root / "source"
            source.mkdir()
            (source / "result.json").write_bytes(b'{}\n')
            real = root / "real-parent"
            real.mkdir()
            linked = root / "linked-parent"
            linked.symlink_to(real, target_is_directory=True)
            return source, linked / "retained", None

        for label, prepare in (("source final", source_final),
                               ("source parent", source_parent),
                               ("destination final", destination_final),
                               ("destination parent", destination_parent)):
            with self.subTest(label=label), \
                    tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                source, destination, outside = prepare(root)
                original = outside.read_bytes() if outside is not None else None
                with self.assertRaises((OSError, ValueError)):
                    _retain_bounded_output(source, destination)
                if outside is not None:
                    self.assertEqual(outside.read_bytes(), original)
                if label != "destination final":
                    self.assertFalse(destination.exists())

    def test_landlock_retention_rejects_hardlink_and_public_mutation(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "source"
            source.mkdir()
            result = source / "result.json"
            result.write_bytes(b'{}\n')
            os.link(result, root / "second-link")
            with self.assertRaises(ValueError):
                _retain_bounded_output(source, root / "retained")
            self.assertFalse((root / "retained").exists())

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "source"
            source.mkdir()
            changing = source / "result.json"
            changing.write_bytes(b"original")
            real_read = retention.os.read
            changed = False

            def append_after_read(descriptor, maximum):
                nonlocal changed
                raw = real_read(descriptor, maximum)
                if raw and not changed:
                    changed = True
                    with changing.open("ab") as stream:
                        stream.write(b"changed")
                return raw

            with mock.patch.object(
                    retention.os, "read", side_effect=append_after_read), \
                    self.assertRaises(ValueError):
                _retain_bounded_output(source, root / "retained")
            self.assertFalse((root / "retained").exists())

    def test_landlock_retention_rechecks_excluded_private_metadata(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "source"
            source.mkdir()
            (source / "result.json").write_bytes(b"public")
            private = source / "guest.qcow2"
            private.write_bytes(b"private")
            real_read = retention.os.read
            changed = False

            def mutate_private_after_public_read(descriptor, maximum):
                nonlocal changed
                raw = real_read(descriptor, maximum)
                if raw and not changed:
                    changed = True
                    with private.open("ab") as stream:
                        stream.write(b"changed")
                return raw

            with mock.patch.object(
                    retention.os, "read",
                    side_effect=mutate_private_after_public_read), \
                    self.assertRaisesRegex(ValueError, "Excluded evidence changed"):
                _retain_bounded_output(source, root / "retained")
            self.assertFalse((root / "retained").exists())

    def test_landlock_retention_binding_matches_exact_retained_bytes(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "source"
            source.mkdir()
            result = source / "result.json"
            original = b'{"passed":false}\n'
            result.write_bytes(original)
            expected = {"result.json": _binding(original)}
            retained = _retain_bounded_output(
                source, root / "retained", expected)
            self.assertEqual(retained["public_files"], expected)
            self.assertEqual((root / "retained/result.json").read_bytes(),
                             original)

            result.write_bytes(b'{"passed":true}\n')
            with self.assertRaisesRegex(
                    ValueError, "differs from validated bytes"):
                _retain_bounded_output(source, root / "changed", expected)
            self.assertFalse((root / "changed").exists())

    def test_wrapper_late_parent_failure_removes_exact_retained_tree(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "source"
            source.mkdir()
            (source / "result.json").write_bytes(b'{}\n')
            with mock.patch.object(
                    retention, "_recheck_directory_path",
                    side_effect=(None, ValueError("late parent change"))), \
                    self.assertRaisesRegex(ValueError, "late parent change"):
                _retain_bounded_output(source, root / "retained")
            self.assertFalse((root / "retained").exists())

    def test_failure_retention_rejects_unexpected_public_filename(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "source"
            evidence = root / "evidence"
            source.mkdir()
            evidence.mkdir(mode=0o700)
            (evidence / "result.json").write_text(json.dumps({
                "passed": False, "qualified": False,
                "retention_deferred_until_outer_container_absence": True,
            }))
            (source / "result.json").write_bytes(b'{}\n')
            (source / "private-copy.txt").write_bytes(b"must not upload")
            with self.assertRaisesRegex(ValueError, "unexpected public file"):
                retain_deferred_landlock_output(source, evidence, {
                    "symbi-landlock-qemu": {
                        "removed": True, "absent": True}})
            self.assertFalse((evidence / "guest").exists())
            observed = json.loads((evidence / "result.json").read_text())
            self.assertFalse(observed["passed"])
            self.assertFalse(observed["qualified"])

    def test_outer_absence_precedes_any_landlock_retention(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "source"
            evidence = root / "evidence"
            source.mkdir()
            evidence.mkdir(mode=0o700)
            (evidence / "result.json").write_text(json.dumps({
                "passed": True, "qualified": True,
                "retention_deferred_until_outer_container_absence": True,
            }))
            with mock.patch(
                    "image.qualification.hosted._retain_bounded_output") as copy, \
                    self.assertRaisesRegex(ValueError, "absence is not proven"):
                retain_deferred_landlock_output(source, evidence, {
                    "symbi-landlock-qemu": {
                        "removed": True, "absent": False}})
            copy.assert_not_called()
            self.assertFalse((evidence / "guest").exists())
            observed = json.loads((evidence / "result.json").read_text())
            self.assertFalse(observed["passed"])
            self.assertFalse(observed["qualified"])

    def test_closed_relay_failure_is_retained_only_after_outer_absence(self):
        bindings = self.relay_bindings()
        relayed = []
        report = relay_once(
            bindings,
            reader=mock.Mock(side_effect=RelayDiagnosticError(
                "success", "source-mount", "untrusted mount detail")),
            opener=lambda: 7,
            writer=lambda _descriptor, raw: relayed.append(raw),
            closer=lambda _descriptor: None)
        self.assertEqual(
            (report["failure"], report["failure_stage"], report["failure_code"]),
            (FAILURE_INVALID_REPORT, "success", "source-mount"))

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "source"
            evidence = root / "evidence"
            source.mkdir()
            evidence.mkdir(mode=0o700)
            (source / "report.json").write_bytes(relayed[0])
            (evidence / "result.json").write_text(json.dumps({
                "passed": False, "qualified": False,
                "retention_deferred_until_outer_container_absence": True,
            }))
            with self.assertRaisesRegex(ValueError, "absence is not proven"):
                retain_deferred_landlock_output(source, evidence, {
                    "symbi-landlock-qemu": {
                        "removed": True, "absent": False}})
            self.assertFalse((evidence / "guest").exists())

            retained = retain_deferred_landlock_output(source, evidence, {
                "symbi-landlock-qemu": {"removed": True, "absent": True}})
            self.assertTrue(retained["attempted"])
            self.assertFalse(retained["passed"])
            retained_raw = (evidence / "guest" / "report.json").read_bytes()
            self.assertEqual(retained_raw, relayed[0])
            self.assertEqual(validate_relay_report(retained_raw, bindings), report)
            observed = json.loads((evidence / "result.json").read_text())
            self.assertTrue(observed["outer_container_absence_proven"])
            self.assertFalse(observed["passed"])
            self.assertFalse(observed["qualified"])

    def test_retention_failure_cannot_leave_a_qualified_claim(self):
        empty = _binding(b"")
        bindings = {name: dict(empty) for name in SUCCESS_RETAINED_PATHS}
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "source"
            evidence = root / "evidence"
            source.mkdir()
            evidence.mkdir(mode=0o700)
            (evidence / "result.json").write_text(json.dumps({
                "passed": False, "qualified": False,
                "candidate_validated": True,
                "retention_bindings": bindings,
                "retention_deferred_until_outer_container_absence": True,
            }))
            with mock.patch(
                    "image.qualification.hosted._retain_bounded_output",
                    side_effect=ValueError("retention failed")), \
                    self.assertRaisesRegex(ValueError, "retention failed"):
                retain_deferred_landlock_output(source, evidence, {
                    "symbi-landlock-qemu": {
                        "removed": True, "absent": True}})
            observed = json.loads((evidence / "result.json").read_text())
            self.assertFalse(observed["passed"])
            self.assertFalse(observed["qualified"])
            self.assertIn("retention failed", observed["retention_failure"])

    def test_qualification_is_finalized_only_after_bound_retention(self):
        empty = _binding(b"")
        bindings = {name: dict(empty) for name in SUCCESS_RETAINED_PATHS}
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "source"
            evidence = root / "evidence"
            source.mkdir()
            evidence.mkdir(mode=0o700)
            (evidence / "result.json").write_text(json.dumps({
                "passed": False, "qualified": False,
                "candidate_validated": True,
                "retention_bindings": bindings,
                "retention_deferred_until_outer_container_absence": True,
            }))
            retained = {"bytes": 0, "cleanup_residue": {},
                        "public_files": bindings}
            with mock.patch(
                    "image.qualification.hosted._retain_bounded_output",
                    return_value=retained):
                finalized = retain_deferred_landlock_output(
                    source, evidence, {"symbi-landlock-qemu": {
                        "removed": True, "absent": True}})
            self.assertTrue(finalized["passed"])
            self.assertTrue(finalized["qualified"])
            observed = json.loads((evidence / "result.json").read_text())
            self.assertTrue(observed["passed"])
            self.assertTrue(observed["qualified"])
            self.assertTrue(observed["outer_container_absence_proven"])

    def test_required_outer_evidence_failure_blocks_landlock_promotion(self):
        finalized = {"candidate_validated": True, "passed": True,
                     "qualified": True}
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            record = {"passed": False}
            with mock.patch(
                    "image.atomic.hosted.retain_bounded_path",
                    side_effect=ValueError("retention failed")):
                retained = _retain_public_evidence(
                    record, "guest-result", root / "source",
                    root / "retained", required=True,
                    max_files=1, max_directories=1, max_depth=1,
                    max_file_bytes=1024, max_total_bytes=1024)
            self.assertIsNone(retained)
            self.assertEqual(record["evidence_retention_errors"], [{
                "name": "guest-result", "error": "ValueError"}])
            self.assertFalse(_landlock_promotion_ready(
                record, True, True, finalized))

        self.assertTrue(_landlock_promotion_ready(
            {"passed": False}, True, True, finalized))
        self.assertFalse(_landlock_promotion_ready(
            {"passed": False}, False, True, finalized))
        self.assertFalse(_landlock_promotion_ready(
            {"passed": False, "failure": "earlier failure"},
            True, True, finalized))

    def test_progress_evidence_is_bounded(self):

        progress = io.BytesIO()
        sample = {"schema": 1, "sample": 0, "elapsed_seconds": 0,
                  "qemu": {"status": "starting"}, "outputs": {}}
        write_progress_sample(progress, sample)
        self.assertLess(len(progress.getvalue()), 8192)
        with self.assertRaises(ValueError):
            write_progress_sample(progress, {"oversized": "x" * 8192})

    def test_landlock_parent_keeps_four_gib_pressure_threshold_with_headroom(self):
        self.assertEqual(LANDLOCK_PARENT_LIMITS, {
            "memory.high": "4294967296", "memory.max": "5368709120",
            "memory.swap.max": "0", "cpu.max": "200000 100000",
            "pids.max": "256",
        })
        wrapper = (ROOT / "scripts/check-landlock-qualification.sh").read_text()
        self.assertIn("MemoryHigh=4G", wrapper)
        self.assertIn("MemoryMax=5G", wrapper)

    def test_kernel_mountinfo_binds_the_exact_source_mount(self):
        raw = ("36 25 252:16 / /run/symbi-qualification/source "
               "ro,nosuid,nodev,noexec,relatime shared:7 - ext4 /dev/vdb rw\n")
        observed = observe_mountinfo(raw, "/run/symbi-qualification/source", 36)
        self.assertEqual(observed["path_match_count"], 1)
        self.assertEqual(observed["selected_match_count"], 1)
        self.assertEqual(observed["visible_mount_id"], 36)
        self.assertEqual(observed["selected_mount_id"], 36)
        self.assertEqual(observed["mountpoint"], "/run/symbi-qualification/source")
        self.assertEqual(observed["root"], "/")
        self.assertEqual(observed["fstype"], "ext4")
        self.assertEqual(observed["source"], "/dev/vdb")
        self.assertEqual(observed["major_minor"], "252:16")
        self.assertEqual(observed["options"],
                         ["nodev", "noexec", "nosuid", "relatime", "ro"])
        self.assertRegex(observed["mountinfo_sha256"], r"^[a-f0-9]{64}$")
        self.assertEqual(
            validate_mount_observation(
                observed, mountpoint="/run/symbi-qualification/source",
                source="/dev/vdb", major_minor="252:16"),
            observed,
        )
        escaped = raw.replace("/run/symbi-qualification/source",
                              r"/run/symbi\040qualification/source")
        self.assertEqual(
            observe_mountinfo(escaped, "/run/symbi qualification/source", 36)["mountpoint"],
            "/run/symbi qualification/source",
        )

    def test_kernel_mountinfo_refuses_ambiguous_or_weakened_mounts(self):
        base = ("36 25 252:16 / /run/symbi-qualification/source "
                "ro,nosuid,nodev,noexec,relatime shared:7 - ext4 /dev/vdb rw\n")
        target = "/run/symbi-qualification/source"
        observations = [
            (base.replace("252:16", "252:17"), "/dev/vdb", "252:16"),
            (base.replace("252:16 / /run", "252:16 /sub /run"), "/dev/vdb", "252:16"),
            (base.replace(" - ext4 ", " - xfs "), "/dev/vdb", "252:16"),
            (base.replace(" /dev/vdb ", " /dev/vdc "), "/dev/vdb", "252:16"),
            (base.replace("ro,nosuid,nodev,noexec,relatime", "rw,nosuid,nodev,noexec"),
             "/dev/vdb", "252:16"),
        ]
        for raw, source, major_minor in observations:
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                validate_mount_observation(
                    observe_mountinfo(raw, target, 36), mountpoint=target,
                    source=source, major_minor=major_minor)
        for option in ("ro", "nosuid", "nodev", "noexec"):
            raw = base.replace(option + ",", "")
            with self.subTest(option=option), self.assertRaises(ValueError):
                validate_mount_observation(
                    observe_mountinfo(raw, target, 36), mountpoint=target,
                    source="/dev/vdb", major_minor="252:16")
        for raw in (
            base.replace("/run/symbi-qualification/source", r"/run/symbi\\04xsource"),
            base.replace("/run/symbi-qualification/source", r"/run/symbi\\000source"),
            base.replace("source", "source\x00", 1),
            base.rstrip("\n"),
            base.replace("\n", "\r\n"),
            base.replace("36 25", "36  25"),
            base.replace("/dev/vdb rw\n", "/dev/vdb rw extra\n"),
            "1 1 0:1 / /other ro - tmpfs tmpfs rw\n" * 4097,
            "x" * (1024 * 1024 + 1),
        ):
            with self.subTest(raw=raw[:100]), self.assertRaises(ValueError):
                observe_mountinfo(raw, target, 36)
        with self.assertRaises(ValueError):
            observe_mountinfo(base, "/run/symbi-qualification/sourc\N{LATIN SMALL LETTER E WITH ACUTE}", 36)

    def test_kernel_mountinfo_selects_visible_stacked_row_without_guessing(self):
        target = "/run/symbi-qualification/source"
        visible = ("36 25 252:16 / " + target
                   + " ro,nosuid,nodev,noexec - ext4 /dev/vdb rw\n")
        hidden_with_larger_id = ("99 25 0:31 / " + target
                                 + " rw,nosuid,nodev - tmpfs tmpfs rw\n")
        observed = observe_mountinfo(hidden_with_larger_id + visible, target, 36)
        self.assertEqual(observed["path_match_count"], 2)
        self.assertEqual(observed["selected_mount_id"], 36)
        self.assertEqual(observed["source"], "/dev/vdb")
        self.assertEqual(validate_mount_observation(
            observed, mountpoint=target, source="/dev/vdb", major_minor="252:16"),
            observed)
        for raw, visible_id in (
            (visible + visible, 36),
            (visible, 37),
            (visible.replace(target, "/other"), 36),
        ):
            with self.subTest(visible_id=visible_id), self.assertRaises(ValueError):
                validate_mount_observation(
                    observe_mountinfo(raw, target, visible_id), mountpoint=target,
                    source="/dev/vdb", major_minor="252:16")

    def test_fdinfo_mount_id_parser_is_bounded_and_unambiguous(self):
        self.assertEqual(parse_visible_mount_id(b"pos:\t0\nflags:\t010000000\nmnt_id:\t36\n"), 36)
        for raw in (
            b"pos:\t0\n",
            b"mnt_id:\t36\nmnt_id:\t36\n",
            b"mnt_id:\t0\n",
            b"mnt_id:\t036\n",
            b"mnt_id:\t-1\n",
            b"mnt_id:\tbad\n",
            b"mnt_id:\t36\x00\n",
            b"mnt_id:\t36",
            b"x: y\n" * 65,
            b"x" * 4097,
        ):
            with self.subTest(raw=raw[:40]), self.assertRaises(ValueError):
                parse_visible_mount_id(raw)

    def test_visible_mount_open_binds_fdinfo_mountinfo_and_named_path(self):
        target = Path("/run/symbi-qualification/source")
        raw = (b"36 25 252:16 / /run/symbi-qualification/source "
               b"ro,nosuid,nodev,noexec - ext4 /dev/vdb rw\n")
        directory = mock.Mock(st_mode=0o040755, st_dev=252, st_ino=7)
        observed = observe_visible_mount(
            target,
            opener=mock.Mock(return_value=9),
            descriptor_stat=mock.Mock(return_value=directory),
            path_lstat=mock.Mock(side_effect=[directory, directory]),
            closer=mock.Mock(),
            fdinfo_reader=mock.Mock(return_value=36),
            mountinfo_reader=mock.Mock(return_value=raw),
        )
        self.assertEqual(observed["selected_mount_id"], 36)
        opener = mock.Mock(return_value=9)
        observe_visible_mount(
            target, opener=opener,
            descriptor_stat=mock.Mock(return_value=directory),
            path_lstat=mock.Mock(side_effect=[directory, directory]),
            closer=mock.Mock(), fdinfo_reader=mock.Mock(return_value=36),
            mountinfo_reader=mock.Mock(return_value=raw))
        flags = opener.call_args.args[1]
        self.assertEqual(flags & os.O_DIRECTORY, os.O_DIRECTORY)
        self.assertEqual(flags & os.O_CLOEXEC, os.O_CLOEXEC)
        self.assertEqual(flags & os.O_PATH, os.O_PATH)
        self.assertEqual(flags & os.O_NOFOLLOW, os.O_NOFOLLOW)
        changed = mock.Mock(st_mode=0o040755, st_dev=252, st_ino=8)
        for before, after in ((changed, directory), (directory, changed)):
            with self.subTest(before=before.st_ino, after=after.st_ino), \
                    self.assertRaises(ValueError):
                observe_visible_mount(
                    target, opener=mock.Mock(return_value=9),
                    descriptor_stat=mock.Mock(return_value=directory),
                    path_lstat=mock.Mock(side_effect=[before, after]),
                    closer=mock.Mock(), fdinfo_reader=mock.Mock(return_value=36),
                    mountinfo_reader=mock.Mock(return_value=raw))
        symlink = mock.Mock(st_mode=0o120777, st_dev=252, st_ino=7)
        with self.assertRaises(ValueError):
            observe_visible_mount(
                target, opener=mock.Mock(return_value=9),
                descriptor_stat=mock.Mock(return_value=directory),
                path_lstat=mock.Mock(side_effect=[symlink, symlink]),
                closer=mock.Mock(), fdinfo_reader=mock.Mock(return_value=36),
                mountinfo_reader=mock.Mock(return_value=raw))

    def test_real_host_fdinfo_mount_id_selects_visible_root(self):
        descriptor = os.open("/", os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC
                             | os.O_NOFOLLOW)
        try:
            visible_mount_id = read_visible_mount_id(descriptor)
        finally:
            os.close(descriptor)
        observed = observe_mountinfo(
            read_mountinfo(), "/", visible_mount_id)
        self.assertGreaterEqual(observed["path_match_count"], 1)
        self.assertEqual(observed["selected_match_count"], 1)
        self.assertEqual(observed["selected_mount_id"], visible_mount_id)
        with self.assertRaises(ValueError):
            read_mountinfo(Path("/tmp/not-mountinfo"))

    def test_mountinfo_reader_uses_fixed_bounded_no_follow_descriptor(self):
        raw = b"1 1 0:1 / / ro - tmpfs tmpfs rw\n"
        with mock.patch("image.qualification.symbi_mountinfo.os.open",
                        return_value=8) as opener, \
                mock.patch("image.qualification.symbi_mountinfo.os.read",
                           side_effect=[raw, b""]), \
                mock.patch("image.qualification.symbi_mountinfo.os.close") as closer:
            self.assertEqual(read_mountinfo(), raw)
        self.assertEqual(opener.call_args.args[0], Path("/proc/self/mountinfo"))
        flags = opener.call_args.args[1]
        self.assertEqual(flags, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
        closer.assert_called_once_with(8)

    def test_host_rejects_malformed_visible_mount_evidence(self):
        changes = {
            "path_match_count": True,
            "selected_match_count": True,
            "visible_mount_id": "36",
            "selected_mount_id": True,
            "options": ["ro", "nosuid", "nodev", "noexec", {}],
            "super_options": [],
            "mountinfo_sha256": 1,
        }
        for field, value in changes.items():
            with self.subTest(field=field):
                report = self.report()
                report["source_mount_observation"][field] = value
                with self.assertRaises(ValueError):
                    validate_guest_report(report, self.expected(), "f" * 64,
                                          "1" * 64, "2" * 64, "3" * 64)
        for options in (["ro", "nosuid", "nodev", "noexec"],
                        ["nodev", "noexec", "nosuid", "ro", "ro"]):
            with self.subTest(options=options):
                report = self.report()
                report["source_mount_observation"]["options"] = options
                with self.assertRaises(ValueError):
                    validate_guest_report(report, self.expected(), "f" * 64,
                                          "1" * 64, "2" * 64, "3" * 64)
        report = self.report()
        oversized = "12345678:16"
        report["source_device"]["major_minor"] = oversized
        report["source_mount_observation"]["major_minor"] = oversized
        with self.assertRaises(ValueError):
            validate_guest_report(report, self.expected(), "f" * 64,
                                  "1" * 64, "2" * 64, "3" * 64)

    def test_guest_source_device_binding_is_required(self):
        mutations = {
            "filesystem UUID": ("UUID", "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"),
            "source serial": ("serial", "OTHER"),
            "root serial": ("root_serial", "OTHER"),
            "source read only": ("read_only", False),
            "root alias": ("root_major_minor", "252:16"),
            "link target": ("link_target", "../../vda"),
            "transport": ("transport_driver", "other"),
            "root transport": ("root_transport_driver", "other"),
        }
        for name, (field, value) in mutations.items():
            with self.subTest(name=name):
                report = self.report()
                report["source_device"][field] = value
                with self.assertRaisesRegex(ValueError, "source-device"):
                    validate_guest_report(report, self.expected(), "f" * 64,
                                          "1" * 64, "2" * 64, "3" * 64)

    def test_landlock_controller_uses_only_its_fixed_extended_runner(self):
        command = self.landlock_controller_command()
        self.assertEqual(validate_landlock_controller_command(
            command, self.landlock_cgroup, self.landlock_image), command)
        completed = subprocess.CompletedProcess(command, 0, "", "")
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with self.assertRaises(ValueError):
                run_bounded(command, root / "shared-out", root / "shared-err",
                            TIMEOUT_SECONDS, 1024**2)
            with mock.patch("image.atomic.hosted.run_landlock_controller",
                            return_value=completed) as dedicated, \
                    mock.patch("image.atomic.hosted.run_bounded") as shared:
                observed = run_hosted_command(
                    "landlock", "landlock-qualification", command,
                    root / "out", root / "err", TIMEOUT_SECONDS,
                    self.landlock_cgroup, self.landlock_image)
            self.assertIs(observed, completed)
            dedicated.assert_called_once_with(
                command, root / "out", root / "err",
                self.landlock_cgroup, self.landlock_image)
            shared.assert_not_called()
            with self.assertRaises(ValueError):
                run_hosted_command("landlock", "landlock-qualification", command,
                                   root / "out", root / "err", TIMEOUT_SECONDS - 1,
                                   self.landlock_cgroup, self.landlock_image)
            with self.assertRaises(ValueError):
                run_hosted_command("", "landlock-qualification", command,
                                   root / "out", root / "err", TIMEOUT_SECONDS,
                                   self.landlock_cgroup, self.landlock_image)

    def test_landlock_extended_runner_rejects_command_shape_mutations(self):
        command = self.landlock_controller_command()
        mutations = []
        changed = copy.deepcopy(command)
        changed.insert(1, "--remote")
        mutations.append(changed)
        changed = copy.deepcopy(command)
        changed[3] = "/tmp/other/atomic-disk-storage/root"
        mutations.append(changed)
        changed = copy.deepcopy(command)
        changed[changed.index("--memory=3g")] = "--memory=4g"
        mutations.append(changed)
        changed = copy.deepcopy(command)
        changed.insert(changed.index("--entrypoint=/usr/bin/python3"), "--privileged")
        mutations.append(changed)
        changed = copy.deepcopy(command)
        changed[changed.index("--mount") + 1] = \
            "type=bind,src=/tmp/other,dst=/inputs,ro"
        mutations.append(changed)
        changed = copy.deepcopy(command)
        changed[-2] = "latest"
        mutations.append(changed)
        changed = copy.deepcopy(command)
        changed[changed.index("--cgroup-parent=" + self.landlock_cgroup)] = \
            "--cgroup-parent=/escape.slice/" + self.landlock_unit + ".service"
        mutations.append(changed)
        changed = copy.deepcopy(command)
        changed[-2] = "sha256:" + "8" * 64
        mutations.append(changed)
        completed = subprocess.CompletedProcess(command, 0, "", "")
        def validate_only(candidate, _stdout, _stderr, expected_cgroup, expected_image):
            validate_landlock_controller_command(candidate, expected_cgroup, expected_image)
            return completed
        for changed in mutations:
            with self.subTest(command=changed), self.assertRaises(ValueError):
                validate_landlock_controller_command(
                    changed, self.landlock_cgroup, self.landlock_image)
            with mock.patch("image.atomic.hosted.run_landlock_controller",
                            side_effect=validate_only):
                with self.subTest(dispatch=changed), self.assertRaises(ValueError):
                    run_hosted_command(
                        "landlock", "landlock-qualification", changed,
                        Path("/tmp/out"), Path("/tmp/err"), TIMEOUT_SECONDS,
                        self.landlock_cgroup, self.landlock_image)

    def test_landlock_deadlines_remain_nested_and_bounded(self):
        self.assertEqual(TIMEOUT_SECONDS, 7620)
        self.assertEqual(QEMU_TIMEOUT_SECONDS, 7440)
        self.assertEqual(DRIVER_TIMEOUT_SECONDS, 6240)
        boot = (ROOT / "image/qualification/boot.py").read_text()
        guest = (ROOT / "image/qualification/guest.py").read_text()
        driver = (ROOT / "image/qualification/landlock.py").read_text()
        atomic_hosted = (ROOT / "image/atomic/hosted.py").read_text()
        landlock_hosted = (ROOT / "image/qualification/hosted.py").read_text()
        runner = settings("l.service")
        relay = settings("r.service")
        orchestrator = settings("o.service")
        diagnostic = settings("d.service")
        mount = settings("m.service")
        prepare = settings("p.service")
        activation = settings("u.service")
        status_socket = settings("q.socket")
        status = settings("q.service")
        fstab = (ROOT / "image/qualification/fstab.extra").read_text()
        wrapper = (ROOT / "scripts/check-landlock-qualification.sh").read_text()
        preflight_wrapper = (ROOT / "scripts/check-atomic-image.sh").read_text()
        container_wrapper = (ROOT / "scripts/check-container-qualification.sh").read_text()
        documentation = (ROOT / "image/qualification/README.md").read_text()
        atomic = atomic_hosted
        workflow = (ROOT / ".github/workflows/landlock-qualification.yml").read_text()
        self.assertIn("time.monotonic() - started >= QEMU_TIMEOUT_SECONDS", boot)

        def function(tree, name):
            return next(
                node for node in ast.walk(tree)
                if isinstance(node, ast.FunctionDef) and node.name == name)

        def call_timeout(node, attribute):
            call = next(
                item for item in ast.walk(node)
                if (isinstance(item, ast.Call)
                    and isinstance(item.func, ast.Attribute)
                    and item.func.attr == attribute))
            return ast.literal_eval(next(
                keyword.value for keyword in call.keywords
                if keyword.arg == "timeout"))

        driver_tree = ast.parse(driver)
        command_timeout = call_timeout(
            function(driver_tree, "command_output"), "check_output")
        host_details = function(driver_tree, "host_details")
        host_command_calls = sum(
            isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
            and node.func.id == "command_output"
            for node in ast.walk(host_details))
        container_check_timeout = call_timeout(host_details, "run")
        source_validator = function(driver_tree, "validate_source")
        source_command_calls = sum(
            isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
            and node.func.id == "command_output"
            for node in ast.walk(source_validator))
        status_client = function(driver_tree, "read_bootc_status")
        status_operation_timeout = ast.literal_eval(next(
            node.value.right for node in status_client.body
            if (isinstance(node, ast.Assign)
                and any(isinstance(target, ast.Name) and target.id == "deadline"
                        for target in node.targets)
                and isinstance(node.value, ast.BinOp)
                and isinstance(node.value.op, ast.Add))))
        self.assertIn("deadline = time.monotonic() + 120", driver)
        driver_main = function(driver_tree, "main")
        source_validation_calls = sum(
            isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
            and node.func.id == "validate_source"
            for node in ast.walk(driver_main))
        status_calls = sum(
            isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
            and node.func.id == "read_bootc_status"
            for node in ast.walk(driver_main))
        native_driver_timeouts = [
            ast.literal_eval(node.args[2]) for node in ast.walk(driver_main)
            if (isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
                and node.func.id == "run_driver")
        ]
        self.assertEqual((command_timeout, host_command_calls,
                          container_check_timeout, source_command_calls,
                          source_validation_calls, status_operation_timeout,
                          status_calls, native_driver_timeouts),
                         (30, 2, 10, 2, 2, 120, 2, [180, 5400]))
        bounded_driver_budget = (
            command_timeout * (host_command_calls
                               + source_command_calls * source_validation_calls)
            + container_check_timeout
            + status_operation_timeout * status_calls
            + sum(native_driver_timeouts))
        self.assertEqual(bounded_driver_budget, 6010)
        driver_local_work_margin = DRIVER_TIMEOUT_SECONDS - bounded_driver_budget
        self.assertEqual(driver_local_work_margin, 230)
        self.assertGreaterEqual(driver_local_work_margin, 180)

        between_status_requests = (
            sum(native_driver_timeouts) + source_command_calls * command_timeout)
        trigger_interval = int(
            status_socket["TriggerLimitIntervalSec"][0].removesuffix("min")) * 60
        self.assertEqual((trigger_interval, between_status_requests),
                         (6900, 5640))
        self.assertGreaterEqual(
            trigger_interval - between_status_requests,
            driver_local_work_margin)
        self.assertEqual(status_socket["TriggerLimitBurst"], ["2"])
        self.assertEqual(status["TimeoutStartSec"], ["90"])
        self.assertLess(int(status["TimeoutStartSec"][0]), status_operation_timeout)

        guest_tree = ast.parse(guest)
        guest_main = function(guest_tree, "main")
        manager_timeout = call_timeout(guest_main, "run")
        wait_socket = function(guest_tree, "wait_status_trigger")
        socket_wait_timeout = ast.literal_eval(next(
            node.right for node in ast.walk(wait_socket)
            if (isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add)
                and isinstance(node.right, ast.Constant))))
        runner_timeout = int(runner["TimeoutStartSec"][0])
        relay_timeout = int(relay["TimeoutStartSec"][0])
        orchestrator_timeout = int(orchestrator["TimeoutStartSec"][0])
        runner_margin = (runner_timeout - DRIVER_TIMEOUT_SECONDS
                         - DRIVER_KILL_TIMEOUT_SECONDS
                         - manager_timeout - socket_wait_timeout)
        self.assertEqual((manager_timeout, socket_wait_timeout, runner_margin),
                         (20, 30, 115))
        self.assertGreaterEqual(runner_margin, 90)
        units = (diagnostic, mount, prepare, activation, runner, relay)
        activation_budget = sum(int(unit["TimeoutStartSec"][0]) for unit in units)
        stop_budget = sum(int(unit["TimeoutStopSec"][0]) for unit in units)
        device_budget = int(fstab.split("x-systemd.device-timeout=", 1)[1].split("s", 1)[0])
        orchestrator_margin = (orchestrator_timeout - activation_budget
                               - stop_budget - device_budget)
        self.assertEqual((activation_budget, stop_budget, device_budget,
                          orchestrator_margin), (6945, 85, 30, 200))
        self.assertGreaterEqual(orchestrator_margin, 120)
        self.assertGreaterEqual(QEMU_TIMEOUT_SECONDS - orchestrator_timeout, 120)
        self.assertGreaterEqual(TIMEOUT_SECONDS - QEMU_TIMEOUT_SECONDS, 120)
        self.assertEqual(status_socket["TriggerLimitIntervalSec"], ["115min"])
        self.assertGreaterEqual(
            int(status_socket["TriggerLimitIntervalSec"][0].removesuffix("min")) * 60
            - runner_timeout, 120)

        def run_timeouts(source, default_timeout):
            tree = ast.parse(source)
            constants = {}

            def integer_expression(node):
                if (isinstance(node, ast.Constant)
                        and type(node.value) is int):
                    return node.value
                if isinstance(node, ast.Name):
                    return constants[node.id]
                if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mult):
                    return integer_expression(node.left) * integer_expression(node.right)
                raise ValueError("not a fixed integer expression")

            for statement in tree.body:
                if (not isinstance(statement, ast.Assign)
                        or len(statement.targets) != 1
                        or not isinstance(statement.targets[0], ast.Name)):
                    continue
                try:
                    constants[statement.targets[0].id] = integer_expression(
                        statement.value)
                except (KeyError, ValueError):
                    continue
            calls = {}
            for node in ast.walk(tree):
                if (not isinstance(node, ast.Call)
                        or not isinstance(node.func, ast.Name)
                        or node.func.id != "run" or not node.args
                        or not isinstance(node.args[0], ast.Constant)
                        or not isinstance(node.args[0].value, str)):
                    continue
                timeout = default_timeout
                if len(node.args) >= 3:
                    try:
                        timeout = integer_expression(node.args[2])
                    except (KeyError, ValueError):
                        continue
                if type(timeout) is int:
                    calls[node.args[0].value] = timeout
            return calls

        atomic_tree = ast.parse(atomic_hosted)
        landlock_tree = ast.parse(landlock_hosted)
        shared_runner = next(
            node for node in ast.walk(atomic_tree)
            if (isinstance(node, ast.FunctionDef) and node.name == "run"
                and [argument.arg for argument in node.args.args]
                == ["name", "command", "timeout", "check"])
        )
        shared_timeout = ast.literal_eval(shared_runner.args.defaults[0])
        self.assertEqual(shared_timeout, 60)
        git_function = next(
            node for node in ast.walk(landlock_tree)
            if isinstance(node, ast.FunctionDef) and node.name == "_git")
        git_subprocess = next(
            node for node in ast.walk(git_function)
            if (isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and node.func.attr == "check_output"))
        git_timeout = ast.literal_eval(next(
            keyword.value for keyword in git_subprocess.keywords
            if keyword.arg == "timeout"))
        source_validator = next(
            node for node in ast.walk(landlock_tree)
            if (isinstance(node, ast.FunctionDef)
                and node.name == "validate_source_checkout"))
        source_git_calls = [
            node for node in ast.walk(source_validator)
            if (isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
                and node.func.id == "_git")
        ]
        self.assertEqual((git_timeout, len(source_git_calls)), (120, 4))
        source_checkout_budget = git_timeout * len(source_git_calls)
        atomic_timeouts = run_timeouts(atomic_hosted, shared_timeout)
        landlock_timeouts = run_timeouts(landlock_hosted, shared_timeout)
        predecessor_timeouts = {
            name: atomic_timeouts[name]
            for name in (
                "load-image", "inspect-image", "sign-source", "install",
                "disk-loops-after-install", "boot",
            )
        }
        predecessor_timeouts.update({
            name: landlock_timeouts[name]
            for name in (
                "landlock-source-filesystem",
                "landlock-source-filesystem-identity",
            )
        })
        self.assertEqual(predecessor_timeouts, {
            "load-image": 1800,
            "inspect-image": 60,
            "sign-source": 480,
            "install": 2400,
            "disk-loops-after-install": 60,
            "boot": 960,
            "landlock-source-filesystem": 600,
            "landlock-source-filesystem-identity": 30,
        })
        predecessor_budget = (
            sum(predecessor_timeouts.values()) + source_checkout_budget)
        self.assertEqual(predecessor_budget, 6870)
        cleanup_timeouts = {
            name: atomic_timeouts[name]
            for name in (
                "disk-loops-cleanup", "disk-loops-absent", "remove-image",
                "image-absent",
            )
        }
        self.assertEqual(cleanup_timeouts, {
            "disk-loops-cleanup": 60,
            "disk-loops-absent": 60,
            "remove-image": 300,
            "image-absent": 60,
        })
        atomic_containers = re.findall(
            r"container='([^']+)';containers\.append\(container\)", atomic_hosted)
        self.assertEqual(atomic_containers, [
            "symbi-atomic-signer", "symbi-atomic-installer", "symbi-atomic-qemu",
        ])
        self.assertIn('name = "symbi-landlock-qemu"', landlock_hosted)
        self.assertIn("containers.append(name)", landlock_hosted)
        container_cleanup_budget = (
            (len(atomic_containers) + 1) * 2 * shared_timeout)
        supporting_cleanup_budget = (
            container_cleanup_budget + sum(cleanup_timeouts.values()))
        self.assertEqual(supporting_cleanup_budget, 960)

        unit_match = re.search(r"RuntimeMaxSec=([0-9]+)min", wrapper)
        selected_step_match = re.search(
            r"(?m)^      - name: Run the selected fail-closed native gate\n"
            r"        timeout-minutes: ([0-9]+)$", workflow)
        job_match = re.search(
            r"(?m)^    timeout-minutes: ([0-9]+)$", workflow)
        self.assertIsNotNone(unit_match)
        self.assertIsNotNone(selected_step_match)
        self.assertIsNotNone(job_match)
        unit_minutes = int(unit_match.group(1))
        selected_step_minutes = int(selected_step_match.group(1))
        job_minutes = int(job_match.group(1))
        self.assertEqual((unit_minutes, selected_step_minutes, job_minutes),
                         (300, 315, 360))
        unit_local_work_margin = (
            unit_minutes * 60 - predecessor_budget
            - TIMEOUT_SECONDS - supporting_cleanup_budget)
        self.assertEqual(unit_local_work_margin, 2550)
        self.assertGreaterEqual(unit_local_work_margin, 40 * 60)
        self.assertGreaterEqual(
            selected_step_minutes * 60 - unit_minutes * 60, 15 * 60)
        preflight_match = re.search(
            r"(?s)prepare\).*?RuntimeMaxSec=([0-9]+)min",
            preflight_wrapper)
        self.assertIsNotNone(preflight_match)
        preflight_minutes = int(preflight_match.group(1))
        transfer_timeouts = [int(value) for value in re.findall(
            r"(?m)^\s+timeout ([0-9]+) gh api ", workflow)]
        self.assertEqual(transfer_timeouts, [30, 30, 30, 900])
        workflow_predecessor_budget = (
            preflight_minutes * 60 + sum(transfer_timeouts))
        job_local_work_margin = (
            job_minutes * 60 - selected_step_minutes * 60
            - workflow_predecessor_budget)
        self.assertEqual(job_local_work_margin, 810)
        self.assertGreaterEqual(
            job_local_work_margin, 10 * 60)
        self.assertIn("MemoryHigh=4G", wrapper)
        self.assertIn("MemoryMax=5G", wrapper)
        self.assertIn("MemoryMax=4G", container_wrapper)
        self.assertIn("LANDLOCK_PARENT_LIMITS = {'memory.high':'4294967296','memory.max':'5368709120'", atomic)
        self.assertIn("LANDLOCK_PARENT_LIMITS if qualification=='landlock'", atomic)
        self.assertIn("timeout-minutes: 360", workflow)
        self.assertIn("workflow_dispatch:", workflow)
        self.assertNotIn("card/P0-04-source-device-fix", workflow)
        for current_bound in (
                "6,010 seconds", "6,240-second", "6,420-second",
                "6,000-second", "7,260-second", "7,440-second",
                "7,620-second"):
            self.assertIn(current_bound, documentation)
        self.assertNotIn("5,520-second", documentation)
        self.assertNotIn("5,700-second", documentation)
        self.assertIn(
            "require manual dispatch", " ".join(documentation.split()))

    def test_bounded_public_report_is_authenticated_and_expanded(self):
        report = self.report()
        files = validate_guest_report(report, self.expected(), "f" * 64, "1" * 64,
                                      "2" * 64, "3" * 64)
        self.assertEqual(files, {"platform.json": b'{"passed":true}\n'})

    def test_privileged_relay_accepts_only_canonical_bound_reports(self):
        report = self.report()
        raw = (json.dumps(report, sort_keys=True) + "\n").encode()
        bindings = self.relay_bindings()
        self.assertTrue(validate_relay_report(raw, bindings)["passed"])
        with self.assertRaisesRegex(ValueError, "canonical JSON"):
            validate_relay_report(json.dumps(report).encode() + b"\n", bindings)
        duplicate = raw.replace(b'{"artifacts":', b'{"schema":1,"artifacts":', 1)
        with self.assertRaisesRegex(ValueError, "duplicate qualification report key"):
            validate_relay_report(duplicate, bindings)
        failed = copy.deepcopy(report)
        failed["passed"] = False
        failed["qualified"] = False
        for key in set(failed) - set(bindings["base"]) - {"passed", "qualified"}:
            failed.pop(key)
        failed["failure"] = "qualification-runner-failed"
        self.assertFalse(validate_relay_report(
            (json.dumps(failed, sort_keys=True) + "\n").encode(), bindings)["passed"])
        failed.pop("failure")
        with self.assertRaisesRegex(ValueError, "failure schema"):
            validate_relay_report((json.dumps(failed, sort_keys=True) + "\n").encode(),
                                  bindings)

    def test_relay_mount_validation_matches_shared_validator(self):
        report = self.report()
        report["source_device"]["major_minor"] = "253:16"
        report["source_mount_observation"] = {
            "fstype": "ext4",
            "major_minor": "253:16",
            "mountinfo_sha256": (
                "8d3810af737de8fd9871c22b2c2572d8b0017ad333c1a8835a8879e4ab5d81b4"),
            "mountpoint": "/run/symbi-qualification/source",
            "options": ["nodev", "noexec", "nosuid", "relatime", "ro"],
            "path_match_count": 2,
            "root": "/",
            "selected_match_count": 1,
            "selected_mount_id": 520,
            "source": "/dev/vdb",
            "super_options": ["ro", "seclabel"],
            "visible_mount_id": 520,
        }
        bindings = self.relay_bindings()
        observed = report["source_mount_observation"]
        self.assertEqual(
            validate_mount_observation(
                observed, mountpoint="/run/symbi-qualification/source",
                source="/dev/vdb", major_minor="253:16"),
            observed,
        )
        raw = (json.dumps(report, sort_keys=True) + "\n").encode()
        self.assertTrue(validate_relay_report(raw, bindings)["passed"])

        mutations = {
            "writable mount": {
                "options": ["nodev", "noexec", "nosuid", "relatime", "ro", "rw"],
            },
            "missing required option": {
                "options": ["nodev", "nosuid", "relatime", "ro"],
            },
            "ambiguous selected mount ID": {"selected_match_count": 2},
            "mismatched selected mount ID": {"selected_mount_id": 521},
        }
        for name, mutation in mutations.items():
            candidate = copy.deepcopy(report)
            candidate["source_mount_observation"].update(mutation)
            candidate_observation = candidate["source_mount_observation"]
            with self.subTest(name=name):
                with self.assertRaises(ValueError):
                    validate_mount_observation(
                        candidate_observation,
                        mountpoint="/run/symbi-qualification/source",
                        source="/dev/vdb", major_minor="253:16")
                candidate_raw = (json.dumps(candidate, sort_keys=True) + "\n").encode()
                with self.assertRaisesRegex(ValueError, "source mount differs"):
                    validate_relay_report(candidate_raw, bindings)

    def test_relay_rejects_extra_private_fields_and_wrong_bindings(self):
        bindings = self.relay_bindings()
        for mutation in ("extra", "nonce", "source", "image", "artifact-extra",
                         "private-artifact"):
            report = self.report()
            if mutation == "extra":
                report["unexpected_private"] = "secret"
            elif mutation == "nonce":
                report["nonce"] = "0" * 32
            elif mutation == "source":
                report["source_revision"] = "0" * 40
            elif mutation == "image":
                report["image_ref"] = "ghcr.io/thirdkeyai/symbiont-os@sha256:" + "0" * 64
            elif mutation == "artifact-extra":
                report["artifacts"]["platform.json"]["private"] = "secret"
            else:
                item = report["artifacts"].pop("platform.json")
                digest = report["summary"]["public_reports"].pop("platform.json")
                report["artifacts"]["private-actions/key.pem"] = item
                report["summary"]["public_reports"]["private-actions/key.pem"] = digest
            raw = (json.dumps(report, sort_keys=True) + "\n").encode()
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                validate_relay_report(raw, bindings)

    def test_relay_synthesizes_exact_failure_when_spool_is_missing_or_invalid(self):
        bindings = self.relay_bindings()
        written = []
        for error, expected_failure, expected_pair in (
                (FileNotFoundError("missing"), FAILURE_MISSING_REPORT,
                 MISSING_REPORT_DIAGNOSTIC),
                (RelayDiagnosticError("spool", "file-metadata", "unsafe"),
                 FAILURE_INVALID_REPORT, ("spool", "file-metadata"))):
            with self.subTest(error=type(error).__name__):
                report = relay_once(bindings, reader=mock.Mock(side_effect=error),
                                    opener=lambda: 7,
                                    writer=lambda descriptor, raw: written.append(
                                        (descriptor, validate_relay_report(raw, bindings))),
                                    closer=lambda _descriptor: None)
                self.assertEqual(set(report),
                                 set(bindings["base"]) | {
                                     "passed", "qualified", "failure",
                                     "failure_stage", "failure_code"})
                self.assertEqual(report["failure"], expected_failure)
                self.assertEqual(
                    (report["failure_stage"], report["failure_code"]),
                    expected_pair)
                self.assertFalse(report["passed"])
        self.assertEqual([item[1]["failure"] for item in written],
                         [FAILURE_MISSING_REPORT, FAILURE_INVALID_REPORT])

    def test_guest_failure_envelope_round_trips_through_relay_schema(self):
        expected = {"schema": 1, **self.expected(), "minimum_landlock_abi": 6}
        expected["source_disk"] = {
            "bytes": 2 * 1024**3,
            "sha256": "9" * 64,
            **expected["source_disk"],
        }
        captured = []
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            driver = root / "symbi-landlock.py"
            validator = root / "vertical_slice.py"
            expected_path = root / "expected.json"
            driver.write_bytes(b"driver fixture\n")
            validator.write_bytes(b"validator fixture\n")
            expected_path.write_text(json.dumps(expected, sort_keys=True) + "\n")

            def file_digest(path):
                with Path(path).open("rb") as stream:
                    return hashlib.file_digest(stream, "sha256").hexdigest()

            with mock.patch.object(
                    sys, "argv", ["symbi-runner.py", str(driver), str(validator),
                                  str(expected_path)]), \
                    mock.patch.object(qualification_guest.Path, "read_text",
                                      side_effect=[
                                          "Symbi-Hosted-Landlock-Probe\n",
                                          "CapEff:\t0000000000000000\n"
                                          "CapPrm:\t0000000000000000\n"
                                          "CapBnd:\t0000000000000000\n"
                                          "NoNewPrivs:\t1\n",
                                      ]), \
                    mock.patch.object(qualification_guest.os, "geteuid", return_value=0), \
                    mock.patch.object(qualification_guest, "write_report",
                                      side_effect=lambda record: captured.append(
                                          copy.deepcopy(record))), \
                    mock.patch.object(sys, "stderr", io.StringIO()):
                self.assertEqual(qualification_guest.main(), 1)

            self.assertEqual(len(captured), 1)
            report = captured[0]
            bindings = build_bindings(
                expected,
                file_digest(expected_path),
                file_digest(Path(qualification_guest.__file__)),
                file_digest(driver),
                file_digest(validator),
            )
            raw = (json.dumps(report, sort_keys=True) + "\n").encode()
            self.assertEqual(
                validate_relay_report(
                    raw, bindings, allow_synthetic_failures=False),
                report,
            )
            self.assertEqual(report, {
                **bindings["base"],
                "passed": False,
                "qualified": False,
                "failure": FAILURE_RUNNER,
            })

    def test_relay_failure_diagnostic_vocabulary_is_closed(self):
        self.assertEqual(FAILURE_DIAGNOSTIC_PAIRS, frozenset({
            ("spool", "runtime-open"),
            ("spool", "runtime-metadata"),
            ("spool", "directory-open"),
            ("spool", "directory-metadata"),
            ("spool", "report-missing"),
            ("spool", "file-metadata"),
            ("spool", "file-changed"),
            ("spool", "read-io"),
            ("syntax", "size"),
            ("syntax", "json"),
            ("syntax", "duplicate-key"),
            ("syntax", "noncanonical"),
            ("binding", "base"),
            ("success", "schema"),
            ("success", "result"),
            ("success", "abi"),
            ("success", "source-device"),
            ("success", "source-mount"),
            ("success", "public-schema"),
            ("success", "artifact-path"),
            ("success", "artifact-schema"),
            ("success", "artifact-encoding"),
            ("success", "artifact-size"),
            ("success", "driver-metadata"),
            ("success", "driver-result"),
            ("failure", "schema"),
            ("relay", "internal"),
        }))
        self.assertEqual(
            INVALID_REPORT_DIAGNOSTICS,
            FAILURE_DIAGNOSTIC_PAIRS - {MISSING_REPORT_DIAGNOSTIC})

    def test_relay_maps_every_report_predicate_to_one_closed_diagnostic(self):
        bindings = self.relay_bindings()

        def canonical(value):
            return (json.dumps(value, sort_keys=True) + "\n").encode()

        def observed(raw):
            writes = []
            result = relay_once(
                bindings, reader=lambda: raw, opener=lambda: 7,
                writer=lambda _descriptor, value: writes.append(value),
                closer=lambda _descriptor: None)
            self.assertEqual(len(writes), 1)
            self.assertEqual(validate_relay_report(writes[0], bindings), result)
            self.assertEqual(result["failure"], FAILURE_INVALID_REPORT)
            return result["failure_stage"], result["failure_code"]

        duplicate = canonical(self.report()).replace(
            b'{"artifacts":', b'{"schema":1,"artifacts":', 1)
        noncanonical = json.dumps(self.report()).encode() + b"\n"
        bound = self.report()
        bound["nonce"] = "0" * 32
        runner = {**bindings["base"], "passed": False, "qualified": False,
                  "failure": FAILURE_RUNNER, "unexpected": False}
        fixed = (
            (b"", ("syntax", "size")),
            (b"\xff\n", ("syntax", "json")),
            (duplicate, ("syntax", "duplicate-key")),
            (noncanonical, ("syntax", "noncanonical")),
            (canonical(bound), ("binding", "base")),
            (canonical(runner), ("failure", "schema")),
        )
        for raw, pair in fixed:
            with self.subTest(pair=pair):
                self.assertEqual(observed(raw), pair)

        cases = []

        def changed(pair, mutate):
            value = self.report()
            mutate(value)
            cases.append((pair, canonical(value)))

        changed(("success", "schema"),
                lambda value: value.__setitem__("unexpected", False))
        changed(("success", "result"),
                lambda value: value.__setitem__("qualified", False))
        changed(("success", "abi"),
                lambda value: value.__setitem__("landlock_abi", 5))
        changed(("success", "source-device"),
                lambda value: value["source_device"].__setitem__("sysfs_name", 7))
        changed(("success", "source-mount"),
                lambda value: value["source_mount_observation"].__setitem__(
                    "selected_match_count", 2))
        changed(("success", "public-schema"),
                lambda value: value["summary"].__setitem__("qualified", False))

        def unsafe_path(value):
            item = value["artifacts"].pop("platform.json")
            digest = value["summary"]["public_reports"].pop("platform.json")
            value["artifacts"]["../private"] = item
            value["summary"]["public_reports"]["../private"] = digest

        changed(("success", "artifact-path"), unsafe_path)
        changed(("success", "artifact-schema"),
                lambda value: value["artifacts"]["platform.json"].__setitem__(
                    "private", "secret"))
        changed(("success", "artifact-encoding"),
                lambda value: value["artifacts"]["platform.json"].__setitem__(
                    "zlib_base64", "!"))
        changed(("success", "artifact-size"),
                lambda value: value["artifacts"]["platform.json"].__setitem__(
                    "zlib_bytes", 0))
        changed(("success", "driver-metadata"),
                lambda value: value.__setitem__("driver_stdout_bytes", -1))
        changed(("success", "driver-result"),
                lambda value: value.__setitem__("driver_exit_code", 1))
        for pair, raw in cases:
            with self.subTest(pair=pair):
                self.assertEqual(observed(raw), pair)

    def test_relay_rejects_diagnostics_on_wrong_failure_kinds_and_pairings(self):
        bindings = self.relay_bindings()
        ordinary = {**bindings["base"], "passed": False, "qualified": False,
                    "failure": FAILURE_RUNNER}
        missing = failure_report(
            bindings, FAILURE_MISSING_REPORT, *MISSING_REPORT_DIAGNOSTIC)
        invalid = failure_report(
            bindings, FAILURE_INVALID_REPORT, "syntax", "json")
        for accepted in (ordinary, missing, invalid):
            raw = (json.dumps(accepted, sort_keys=True) + "\n").encode()
            self.assertEqual(validate_relay_report(raw, bindings), accepted)

        for synthesized in (missing, invalid):
            raw = (json.dumps(synthesized, sort_keys=True) + "\n").encode()
            written = []
            observed = relay_once(
                bindings, reader=lambda: raw, opener=lambda: 7,
                writer=lambda _descriptor, value: written.append(value),
                closer=lambda _descriptor: None)
            self.assertEqual(
                (observed["failure"], observed["failure_stage"],
                 observed["failure_code"]),
                (FAILURE_INVALID_REPORT, "failure", "schema"))
            self.assertEqual(validate_relay_report(written[0], bindings), observed)

        mutations = []
        mutations.append({**ordinary, "failure_stage": "relay",
                          "failure_code": "internal"})
        mutations.append({key: value for key, value in missing.items()
                          if key not in {"failure_stage", "failure_code"}})
        mutations.append({**missing, "failure_stage": "relay",
                          "failure_code": "internal"})
        mutations.append({**invalid, "failure_stage": "spool",
                          "failure_code": "report-missing"})
        mutations.append({**invalid, "failure_stage": "syntax",
                          "failure_code": "base"})
        mutations.append({**invalid, "private": "secret"})
        for index, value in enumerate(mutations):
            raw = (json.dumps(value, sort_keys=True) + "\n").encode()
            with self.subTest(index=index), self.assertRaisesRegex(
                    RelayDiagnosticError, "failure schema") as caught:
                validate_relay_report(raw, bindings)
            self.assertEqual(
                (caught.exception.failure_stage, caught.exception.failure_code),
                ("failure", "schema"))

    def test_report_spool_filesystem_predicates_are_distinct(self):
        def info(mode, uid, gid, *, inode=1, size=0):
            return mock.Mock(
                st_dev=1, st_ino=inode, st_mode=mode, st_uid=uid, st_gid=gid,
                st_nlink=1, st_size=size, st_mtime_ns=1, st_ctime_ns=1)

        runtime = info(stat.S_IFDIR | 0o755, 0, 0)
        directory = info(stat.S_IFDIR | 0o711, report_relay.UID, report_relay.UID)
        before = info(stat.S_IFREG | 0o644, report_relay.UID, report_relay.UID,
                      inode=3, size=3)
        changed = info(stat.S_IFREG | 0o644, report_relay.UID, report_relay.UID,
                       inode=4, size=3)
        secret = "/private/runner/token-value"
        cases = (
            (("spool", "runtime-open"), [PermissionError(secret)], [], [], []),
            (("spool", "runtime-metadata"), [10], [OSError(secret)], [], []),
            (("spool", "directory-open"), [10, PermissionError(secret)],
             [runtime], [], []),
            (("spool", "directory-metadata"), [10, 11],
             [runtime, OSError(secret)], [], []),
            (("spool", "report-missing"), [10, 11, FileNotFoundError(secret)],
             [runtime, directory], [], []),
            (("spool", "file-metadata"), [10, 11, 12],
             [runtime, directory, OSError(secret)], [], []),
            (("spool", "read-io"), [10, 11, 12],
             [runtime, directory, before], [OSError(secret)], []),
            (("spool", "file-changed"), [10, 11, 12],
             [runtime, directory, before, changed], [b"{}\n", b""], [before]),
        )
        for pair, opens, fstats, reads, stats in cases:
            with self.subTest(pair=pair), \
                    mock.patch.object(report_relay.os, "open", side_effect=opens), \
                    mock.patch.object(report_relay.os, "fstat", side_effect=fstats), \
                    mock.patch.object(report_relay.os, "read", side_effect=reads), \
                    mock.patch.object(report_relay.os, "stat", side_effect=stats), \
                    mock.patch.object(report_relay.os, "close"), \
                    self.assertRaises(RelayDiagnosticError) as caught:
                read_report()
            self.assertEqual(
                (caught.exception.failure_stage, caught.exception.failure_code), pair)

    def test_report_spool_uses_path_only_descriptor_for_search_only_directory(self):
        def info(mode, uid, gid, *, inode=1, size=0):
            return mock.Mock(
                st_dev=1, st_ino=inode, st_mode=mode, st_uid=uid, st_gid=gid,
                st_nlink=1, st_size=size, st_mtime_ns=1, st_ctime_ns=1)

        runtime = info(stat.S_IFDIR | 0o755, 0, 0)
        directory = info(stat.S_IFDIR | 0o711, report_relay.UID, report_relay.UID,
                         inode=2)
        report = info(stat.S_IFREG | 0o644, report_relay.UID, report_relay.UID,
                      inode=3, size=3)
        opener = mock.Mock(side_effect=[10, 11, 12])
        with mock.patch.object(report_relay.os, "open", opener), \
                mock.patch.object(report_relay.os, "fstat",
                                  side_effect=[runtime, directory, report, report]), \
                mock.patch.object(report_relay.os, "read",
                                  side_effect=[b"{}\n", b""]), \
                mock.patch.object(report_relay.os, "stat", return_value=report), \
                mock.patch.object(report_relay.os, "close"):
            self.assertEqual(read_report(), b"{}\n")

        directory_open = opener.call_args_list[1]
        self.assertEqual(directory_open.args[0], "report")
        self.assertEqual(directory_open.kwargs, {"dir_fd": 10})
        self.assertEqual(
            directory_open.args[1],
            os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        report_open = opener.call_args_list[2]
        self.assertEqual(report_open.args[0], report_relay.REPORT_NAME)
        self.assertEqual(report_open.kwargs, {"dir_fd": 11})
        self.assertFalse(report_open.args[1] & os.O_PATH)

    def test_relay_round_trip_retains_only_fixed_diagnostic_not_secret_detail(self):
        bindings = self.relay_bindings()
        secret = "/run/private/key.pem token=do-not-retain"
        for error, pair in (
                (RelayDiagnosticError("spool", "read-io", secret),
                 ("spool", "read-io")),
                (RuntimeError(secret), ("relay", "internal"))):
            written = []
            report = relay_once(
                bindings, reader=mock.Mock(side_effect=error), opener=lambda: 7,
                writer=lambda _descriptor, raw: written.append(raw),
                closer=lambda _descriptor: None)
            with self.subTest(pair=pair):
                self.assertEqual(len(written), 1)
                self.assertNotIn(secret.encode(), written[0])
                self.assertNotIn(b"key.pem", written[0])
                self.assertEqual(validate_relay_report(written[0], bindings), report)
                self.assertEqual(
                    (report["failure"], report["failure_stage"],
                     report["failure_code"]),
                    (FAILURE_INVALID_REPORT, *pair))
                self.assertFalse(report["passed"])
                self.assertFalse(report["qualified"])
                self.assertFalse(report["os_qualified"])
                self.assertFalse(report["release_qualified"])

    def test_driver_timeout_is_bounded_and_becomes_a_fixed_failure(self):
        child = mock.Mock(pid=123, returncode=-signal.SIGKILL)
        child.communicate.side_effect = [
            subprocess.TimeoutExpired(["driver"], DRIVER_TIMEOUT_SECONDS),
            (b"", b""),
        ]
        with mock.patch("image.qualification.guest.os.killpg") as kill:
            with self.assertRaisesRegex(ValueError, "exceeded"):
                execute_driver(["driver"], {}, popen=lambda *args, **kwargs: child)
        kill.assert_called_once_with(123, signal.SIGKILL)
        self.assertEqual(child.communicate.call_args_list, [
            mock.call(timeout=DRIVER_TIMEOUT_SECONDS),
            mock.call(timeout=DRIVER_KILL_TIMEOUT_SECONDS),
        ])

    def test_validator_hash_substitution_is_rejected(self):
        report = self.report()
        report["validator_sha256"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "unbound, incomplete or falsely qualified"):
            validate_guest_report(report, self.expected(), "f" * 64, "1" * 64,
                                  "2" * 64, "3" * 64)

    def test_outer_validator_rejects_unexpected_fields_before_retention(self):
        for mutation in ("top-level", "summary", "artifact"):
            report = self.report()
            if mutation == "top-level":
                report["unexpected_private"] = "secret"
            elif mutation == "summary":
                report["summary"]["private"] = "secret"
            else:
                report["artifacts"]["platform.json"]["private"] = "secret"
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                validate_guest_report(report, self.expected(), "f" * 64, "1" * 64,
                                      "2" * 64, "3" * 64)

    def test_private_changed_or_excessive_report_is_rejected(self):
        cases = []
        private = self.report("release/private-actions/key.pem", b"private")
        cases.append(private)
        changed = self.report()
        changed["artifacts"]["platform.json"]["sha256"] = "0" * 64
        cases.append(changed)
        unlisted = self.report()
        unlisted["summary"]["public_reports"] = {}
        cases.append(unlisted)
        oversized = self.report(content=b"x" * (2 * 1024 * 1024 + 1))
        cases.append(oversized)
        for report in cases:
            with self.subTest(keys=list(report["artifacts"])), self.assertRaises(ValueError):
                validate_guest_report(report, self.expected(), "f" * 64, "1" * 64,
                                      "2" * 64, "3" * 64)

    def test_public_artifact_parent_symlink_cannot_escape(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            output = root / "output"
            outside = root / "outside"
            output.mkdir(mode=0o700)
            outside.mkdir(mode=0o700)
            content = b"private fixture\n"
            (outside / "qualification.json").write_bytes(content)
            (output / "release").symlink_to(outside, target_is_directory=True)
            summary = {"public_reports": {
                "release/qualification.json": hashlib.sha256(content).hexdigest()}}
            with self.assertRaises((OSError, ValueError)):
                collect_public_artifacts(output, summary)

    def test_source_checkout_must_be_exact_clean_and_free_of_credentials(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "source"
            source.mkdir()
            subprocess.run(["git", "init", "-q"], cwd=source, check=True)
            subprocess.run(["git", "config", "user.name", "Fixture"], cwd=source, check=True)
            subprocess.run(["git", "config", "user.email", "fixture@example.invalid"], cwd=source, check=True)
            (source / "Cargo.lock").write_text("fixture lock\n")
            (source / "script.py").write_text("print('fixture')\n")
            subprocess.run(["git", "add", "."], cwd=source, check=True)
            subprocess.run(["git", "commit", "-qm", "fixture"], cwd=source, check=True)
            revision = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=source, text=True).strip()
            manifest = validate_source_checkout(source, revision)
            self.assertEqual(manifest["source_revision"], revision)
            self.assertEqual(manifest["cargo_lock_sha256"], hashlib.sha256(b"fixture lock\n").hexdigest())
            (source / "dirty").write_text("untracked")
            with self.assertRaises(ValueError):
                validate_source_checkout(source, revision)
            (source / "dirty").unlink()
            subprocess.run(["git", "config", "http.https://github.com/.extraheader",
                            "AUTHORIZATION: basic synthetic-secret"], cwd=source, check=True)
            with self.assertRaises(ValueError):
                validate_source_checkout(source, revision)
            subprocess.run(["git", "config", "--unset-all",
                            "http.https://github.com/.extraheader"], cwd=source, check=True)
            (source / ".git/config.synthetic").symlink_to("config")
            with self.assertRaises(ValueError):
                validate_source_checkout(source, revision)

    def test_workflow_is_read_only_and_uses_the_exact_runtime_revision(self):
        workflow = (ROOT / ".github/workflows/landlock-qualification.yml").read_text()
        self.assertIn("contents: read", workflow)
        self.assertIn("actions: read", workflow)
        self.assertNotIn("packages: write", workflow)
        self.assertIn("deddb9e997244d2289c217ad76b8fde0e9b0339b", workflow)
        self.assertIn("persist-credentials: false", workflow)
        self.assertIn("SYMBI_QUALIFICATION: landlock", workflow)
        self.assertIn("workflow_dispatch:", workflow)
        self.assertNotIn("\n  push:", workflow)
        self.assertNotIn("\n  pull_request:", workflow)
        self.assertIn("cancel-in-progress: true", workflow)
        self.assertIn("include-hidden-files: true", workflow)

    def test_container_probe_security_gates_survive_optimized_python(self):
        source = (ROOT / "image/qualification/containers.py").read_text()
        module = ast.parse(source, filename="image/qualification/containers.py")
        payload = None
        for node in module.body:
            if (isinstance(node, ast.Assign)
                    and any(isinstance(target, ast.Name)
                            and target.id == "PAYLOAD"
                            for target in node.targets)):
                payload = ast.literal_eval(node.value)
                break
        self.assertIsInstance(payload, str)
        tree = ast.parse(payload, filename="container-smoke-payload.py")
        self.assertFalse(any(isinstance(node, ast.Assert) for node in ast.walk(tree)))
        compile(payload, "container-smoke-payload.py", "exec", optimize=2)


if __name__ == "__main__":
    unittest.main()
