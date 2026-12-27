"""Synthetic report validation tests, never runtime qualification evidence."""
import copy
import importlib.util
import json
import os
from pathlib import Path
import stat
import tempfile
import threading
import time
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[3]


class Qualification(unittest.TestCase):
    def setUp(self):
        spec = importlib.util.spec_from_file_location("landlock", ROOT / "image/qualification/landlock.py")
        self.module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.module)
        self.binary_hash = "a" * 64
        self.revision = "b" * 40
        self.platform = {"passed": True, "qualified": True, "expected": "usable",
                         "binary_sha256": self.binary_hash, "landlock_abi": 6,
                         "cleanup_confirmed": True, "binary_unchanged": True,
                         "policy_unchanged": True}
        self.release = {"passed": True, "profile": "full-linux", "dirty": False,
                        "sha": self.revision, "binary_sha256": self.binary_hash,
                        "binary_unchanged": True, "cases": [
                            {"name": name, "passed": True, "exit_code": 0}
                            for name in self.module.REQUIRED_CASES]}
        for row in self.release["cases"]:
            if row["name"] in ("broker", "lifecycle", "external-effects"):
                row.update(verification_exit_code=0, integrity_exit_code=0)

    def validate(self):
        self.module.validate_results(self.platform, self.release, self.binary_hash, self.revision, 6)

    def test_complete_synthetic_reports_validate(self):
        self.validate()

    def test_host_identity_requires_the_selected_secureblue_fedora_image(self):
        selected = self.module.EXPECTED_OS_RELEASES["generic"]
        nvidia = self.module.EXPECTED_OS_RELEASES["nvidia"]
        self.module.validate_os_release(selected, "generic")
        self.module.validate_os_release(nvidia, "nvidia")
        with self.assertRaises(ValueError):
            self.module.validate_os_release(selected, "nvidia")
        with self.assertRaises(ValueError):
            self.module.validate_os_release(nvidia, "generic")
        changes = [
            {**selected, "ID": "fedora"},
            {**selected, "ID": "unrelated", "ID_LIKE": "fedora"},
            {**selected, "ID_LIKE": "ubuntu fedora"},
            {**selected, "VERSION_ID": "46"},
            {**selected, "VARIANT_ID": "sericea-nvidia-hardened"},
            {**selected, "IMAGE_ID": "sericea-main-userns-hardened"},
        ]
        for release in changes:
            with self.subTest(release=release), self.assertRaises(ValueError):
                self.module.validate_os_release(release, "generic")

    def test_image_reference_is_owned_by_one_exact_variant(self):
        digest = "a" * 64
        generic = "ghcr.io/thirdkeyai/symbiont-os@sha256:" + digest
        nvidia = "ghcr.io/thirdkeyai/symbiont-os-nvidia@sha256:" + digest
        self.module.validate_image_reference(generic, "generic")
        self.module.validate_image_reference(nvidia, "nvidia")
        with self.assertRaises(ValueError):
            self.module.validate_image_reference(generic, "nvidia")
        with self.assertRaises(ValueError):
            self.module.validate_image_reference(nvidia, "generic")

    def test_fixed_status_trigger_supplies_two_fresh_bounded_reports(self):
        reports = [
            {"apiVersion": "org.containers.bootc/v1", "kind": "BootcHost", "sample": 1},
            {"apiVersion": "org.containers.bootc/v1", "kind": "BootcHost", "sample": 2},
        ]
        with tempfile.TemporaryDirectory() as tmp:
            trigger = Path(tmp) / "status.request"
            report = Path(tmp) / "status.records"
            # The test producer is the same unprivileged process; systemd owns
            # the read descriptor before applying the production write-only mode.
            os.mkfifo(trigger, 0o600)
            errors = []

            def producer():
                try:
                    for index, value in enumerate(reports):
                        with trigger.open("rb", buffering=0) as stream:
                            self.assertEqual(stream.read(1), b"\0")
                        mode = "ab" if index else "wb"
                        with report.open(mode) as stream:
                            raw = (json.dumps(value, indent=2) + "\n").encode()
                            split = raw.index(b"\n") + 1
                            stream.write(raw[:split])
                            stream.flush()
                            time.sleep(0.06)
                            stream.write(raw[split:])
                            stream.write(self.module.STATUS_COMPLETE_MARKER)
                except Exception as error:
                    errors.append(error)

            thread = threading.Thread(target=producer)
            thread.start()
            with (mock.patch.object(self.module, "STATUS_REPORT", report),
                  mock.patch.object(self.module, "validate_trigger_info"),
                  mock.patch.object(self.module, "validate_report_info")):
                self.assertEqual(self.module.read_bootc_status(trigger), reports[0])
                self.assertEqual(self.module.read_bootc_status(trigger), reports[1])
            thread.join(timeout=2)
            self.assertFalse(thread.is_alive())
            self.assertEqual(errors, [])

    def test_status_trigger_and_report_metadata_fail_closed(self):
        fifo = os.stat_result((stat.S_IFIFO | 0o200, 1, 2, 1, 10001, 10001, 0, 0, 0, 0))
        self.module.validate_trigger_info(fifo)
        regular = os.stat_result((stat.S_IFREG | 0o644, 2, 3, 1, 0, 0, 17, 0, 0, 0))
        self.module.validate_report_info(regular)
        trigger_changes = [
            os.stat_result((stat.S_IFREG | 0o200, 1, 2, 1, 10001, 10001, 0, 0, 0, 0)),
            os.stat_result((stat.S_IFIFO | 0o600, 1, 2, 1, 10001, 10001, 0, 0, 0, 0)),
            os.stat_result((stat.S_IFIFO | 0o200, 1, 2, 1, 0, 10001, 0, 0, 0, 0)),
            os.stat_result((stat.S_IFIFO | 0o200, 1, 2, 2, 10001, 10001, 0, 0, 0, 0)),
        ]
        report_changes = [
            os.stat_result((stat.S_IFIFO | 0o644, 2, 3, 1, 0, 0, 17, 0, 0, 0)),
            os.stat_result((stat.S_IFREG | 0o600, 2, 3, 1, 0, 0, 17, 0, 0, 0)),
            os.stat_result((stat.S_IFREG | 0o644, 2, 3, 1, 10001, 0, 17, 0, 0, 0)),
            os.stat_result((stat.S_IFREG | 0o644, 2, 3, 2, 0, 0, 17, 0, 0, 0)),
            os.stat_result((stat.S_IFREG | 0o644, 2, 3, 1, 0, 0,
                            self.module.MAX_STATUS_REPORT_BYTES + 1, 0, 0, 0)),
        ]
        for changed in trigger_changes:
            with self.subTest(trigger=changed), self.assertRaises(ValueError):
                self.module.validate_trigger_info(changed)
        for changed in report_changes:
            with self.subTest(report=changed), self.assertRaises(ValueError):
                self.module.validate_report_info(changed)

    def test_existing_status_report_is_bound_before_reopening(self):
        value = {"kind": "BootcHost", "sample": 1}
        raw = ((json.dumps(value) + "\n").encode()
               + self.module.STATUS_COMPLETE_MARKER)
        with tempfile.TemporaryDirectory() as tmp:
            trigger = Path(tmp) / "status.request"
            report = Path(tmp) / "status.records"
            replacement = Path(tmp) / "replacement"
            os.mkfifo(trigger, 0o600)
            report.write_bytes(raw)
            replacement.write_bytes(raw)
            errors = []

            def producer():
                try:
                    with trigger.open("rb", buffering=0) as stream:
                        self.assertEqual(stream.read(1), b"\0")
                except Exception as error:
                    errors.append(error)

            real_open = os.open
            replaced = False

            def replace_before_open(path, flags, *args, **kwargs):
                nonlocal replaced
                if Path(path) == report and not replaced:
                    replaced = True
                    replacement.replace(report)
                return real_open(path, flags, *args, **kwargs)

            thread = threading.Thread(target=producer)
            thread.start()
            with (mock.patch.object(self.module, "STATUS_REPORT", report),
                  mock.patch.object(self.module, "validate_trigger_info"),
                  mock.patch.object(self.module, "validate_report_info"),
                  mock.patch.object(self.module.os, "open", side_effect=replace_before_open),
                  self.assertRaisesRegex(ValueError, "changed before reading")):
                self.module.read_bootc_status(trigger)
            thread.join(timeout=2)
            self.assertFalse(thread.is_alive())
            self.assertEqual(errors, [])
            self.assertTrue(replaced)

    def test_status_json_rejects_duplicates_and_oversize_delta(self):
        with self.assertRaisesRegex(ValueError, "duplicate bootc status key"):
            self.module.decode_status_response(b'{"kind":"a","kind":"b"}\n')
        for raw in (b"", b"x" * (self.module.MAX_STATUS_BYTES + 1)):
            with self.subTest(bytes=len(raw)), self.assertRaisesRegex(
                    ValueError, "response exceeded its bound"):
                self.module.decode_status_response(raw)
        with self.assertRaisesRegex(ValueError, "response is incomplete"):
            self.module.decode_status_response(b'{"kind":"BootcHost"}')
        for raw in (b'{"kind":"BootcHost"}\n',
                    b'{"apiVersion":"org.containers.bootc/v1","kind":"Other"}\n'):
            with self.subTest(raw=raw), self.assertRaisesRegex(
                    ValueError, "unexpected bootc status schema"):
                self.module.decode_status_response(raw)

    def test_root_status_service_is_direct_bounded_and_never_relaxes_selinux(self):
        def settings(name):
            result = {}
            for line in (ROOT / "image/qualification" / name).read_text().splitlines():
                if "=" in line and not line.startswith("#"):
                    key, value = line.split("=", 1)
                    result.setdefault(key, []).append(value)
            return result

        service = settings("q.service")
        trigger = settings("q.socket")
        self.assertEqual(service["ExecStart"], ["/usr/bin/bootc status --json"])
        self.assertEqual(service["ExecStartPre"],
                         ["/usr/bin/dd if=/dev/stdin of=/dev/null bs=1 count=1 status=none"])
        self.assertEqual(service["ExecStartPost"],
                         ["/usr/bin/printf SYMBI_STATUS_COMPLETE"])
        self.assertNotIn("ImportCredential", service)
        self.assertEqual(service["CapabilityBoundingSet"], ["CAP_SYS_ADMIN"])
        self.assertEqual(service["AmbientCapabilities"], [""])
        self.assertEqual(service["NoNewPrivileges"], ["yes"])
        self.assertEqual(service["PrivatePIDs"], ["yes"])
        self.assertEqual(service["PrivateMounts"], ["yes"])
        self.assertEqual(service["PrivateNetwork"], ["yes"])
        self.assertEqual(service["MemoryMax"], ["256M"])
        self.assertEqual(service["MemorySwapMax"], ["0"])
        self.assertEqual(service["TasksMax"], ["32"])
        self.assertEqual(service["LimitFSIZE"], ["256K"])
        self.assertEqual(service["StandardInput"], ["socket"])
        self.assertEqual(service["StandardOutput"],
                         ["append:/run/symbi-qualification/status.records"])
        combined = (ROOT / "image/qualification/q.service").read_text()
        for forbidden in ("python", "/bin/sh", "/bin/bash", "runcon",
                          "SELinuxContext", "CAP_MAC_ADMIN", "setenforce"):
            self.assertNotIn(forbidden, combined)
        self.assertEqual(trigger["ListenFIFO"],
                         ["/run/symbi-qualification/status.request"])
        self.assertEqual(trigger["SocketUser"], ["symbi-qual"])
        self.assertEqual(trigger["SocketGroup"], ["symbi-qual"])
        self.assertEqual(trigger["SocketMode"], ["0200"])
        self.assertEqual(trigger["Accept"], ["no"])
        self.assertEqual(trigger["Service"], ["q.service"])
        self.assertEqual(trigger["FlushPending"], ["yes"])
        self.assertEqual(trigger["TriggerLimitIntervalSec"], ["115min"])
        self.assertEqual(trigger["TriggerLimitBurst"], ["2"])

    def test_status_activation_review_binds_the_observed_failure_and_sources(self):
        review = json.loads((
            ROOT / "image/qualification/status-activation-source-review.json"
        ).read_text())
        self.assertEqual(review["schema"], 1)
        self.assertEqual(review["failure_run"]["source_commit"],
                         "83f34b964f487d902a9484208f78063afa0567e0")
        self.assertEqual(review["failure_run"]["requested_qualification"], "landlock")
        self.assertIn("fsetxattr(security.selinux)",
                      review["failure_run"]["observed_error"])
        self.assertEqual(review["bootc"]["revision"],
                         "d01e723ae9480fa53aa9db09a7eff0439548e9f6")
        self.assertIn("prepare_for_write", review["bootc"]["status_path"])
        self.assertEqual(review["systemd"]["tag"], "v262.1")
        self.assertIn("PID 1", review["systemd"]["reviewed_behavior"])
        self.assertIn("StandardInput=socket", review["systemd"]["activation_behavior"])
        self.assertIn("permanent failure", review["systemd"]["trigger_limit_behavior"])
        self.assertIn("completes successfully",
                      review["systemd"]["post_success_behavior"])
        output_review = review["systemd"]["output_behavior_review"]
        self.assertEqual(output_review["path"],
                         "image/atomic/status-output-source-review.json")
        self.assertEqual(output_review["sha256"],
                         "9e3ca9bdc3b185d871b19806a4625aa15fd648f83b78118b22cec7d04436189a")
        self.assertEqual(review["firmware_constraint"]["accepted_name_bytes"], 55)
        self.assertEqual(review["firmware_constraint"]["rejected_template_name_bytes"], 56)
        self.assertEqual(review["replacement"], {
            "trigger": "/run/symbi-qualification/status.request",
            "report": "/run/symbi-qualification/status.records",
            "service_command": "/usr/bin/bootc status --json",
            "completion_marker": "SYMBI_STATUS_COMPLETE",
            "activation_limit": 2,
            "per_record_limit_bytes": 131072,
            "per_result_limit_bytes": 131051,
            "total_file_limit_bytes": 262144,
            "security": "No shell, Python server, SELinuxContext, runcon, "
                        "CAP_MAC_ADMIN, permissive fallback or network",
        })

    def test_successful_namespace_refusal_is_not_qualification(self):
        self.platform.update(expected="namespace-refused", qualified=False)
        with self.assertRaises(ValueError):
            self.validate()

    def test_missing_and_duplicate_suites_fail(self):
        original = copy.deepcopy(self.release["cases"])
        self.release["cases"].pop()
        with self.assertRaises(ValueError):
            self.validate()
        self.release["cases"] = original + [original[0]]
        with self.assertRaises(ValueError):
            self.validate()

    def test_top_level_pass_does_not_hide_failed_case(self):
        self.release["cases"][0]["exit_code"] = 1
        with self.assertRaises(ValueError):
            self.validate()

    def test_evidence_only_is_not_full_release_qualification(self):
        self.release["profile"] = "containment-evidence"
        with self.assertRaises(ValueError):
            self.validate()

    def test_failed_independent_verifier_is_not_hidden_by_pass(self):
        next(row for row in self.release["cases"] if row["name"] == "broker")["verification_exit_code"] = 1
        with self.assertRaises(ValueError):
            self.validate()

    def test_binary_source_and_cleanup_must_match(self):
        for report, field, bad in [(self.platform, "binary_sha256", "c" * 64),
                                   (self.release, "sha", "c" * 40),
                                   (self.platform, "cleanup_confirmed", False),
                                   (self.platform, "policy_unchanged", False),
                                   (self.release, "dirty", True)]:
            with self.subTest(field=field):
                old = report[field]
                report[field] = bad
                with self.assertRaises(ValueError):
                    self.validate()
                report[field] = old

    def test_unsigned_wrong_or_mutable_deployment_fails(self):
        ref = "ghcr.io/example/test@sha256:" + "d" * 64
        status = {"status": {"booted": {"incompatible": False,
                  "ostree": {"checksum": "e" * 64}, "image": {
                  "imageDigest": "sha256:" + "d" * 64,
                  "image": {"image": ref, "transport": "registry", "signature": "containerPolicy"}}}}}
        self.module.validate_deployment(status, ref)
        for field, bad in [("signature", "insecure"), ("image", "ghcr.io/example/test:latest")]:
            candidate = copy.deepcopy(status)
            candidate["status"]["booted"]["image"]["image"][field] = bad
            with self.assertRaises(ValueError):
                self.module.validate_deployment(candidate, ref)
        status["status"]["booted"]["image"]["imageDigest"] = "sha256:" + "e" * 64
        with self.assertRaises(ValueError):
            self.module.validate_deployment(status, ref)

    def test_private_action_files_are_never_selected_for_publication(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "release/private-actions").mkdir(parents=True)
            (root / "release/private-actions/private.pem").write_text("fake secret")
            (root / "release/qualification.json").write_text("{}")
            paths = self.module.public_reports(root)
            self.assertEqual(paths, [root / "release/qualification.json"])


if __name__ == "__main__":
    unittest.main()
