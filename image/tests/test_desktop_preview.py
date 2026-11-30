"""Acceptance tests for the deliberately narrow desktop-preview path."""
import json
from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[2]


class DesktopPreviewContractTests(unittest.TestCase):
    def source(self):
        return {
            "repository": "ThirdKeyAI/symbi-os",
            "source_commit": "a" * 40,
            "source_tree": "b" * 40,
            "image_source_commit": "c" * 40,
            "image_run_id": 41,
            "image_artifact_id": 42,
            "image_artifact_bytes": 1000,
            "image_artifact_sha256": "d" * 64,
            "image_manifest_sha256": "e" * 64,
            "oci_archive_name": "symbiont-os-generic.oci.tar.gz",
            "oci_archive_bytes": 900,
            "oci_archive_sha256": "f" * 64,
            "oci_image_id": "sha256:" + "1" * 64,
        }

    def test_source_binding_is_exact_and_rejects_extra_fields(self):
        from image.preview.contract import validate_source_binding
        source = self.source()
        self.assertEqual(validate_source_binding(source), source)
        for mutation in ({**source, "extra": True}, {**source, "image_artifact_bytes": True}):
            with self.assertRaises(ValueError):
                validate_source_binding(mutation)

    def test_every_qualification_flag_is_false(self):
        from image.preview.contract import QUALIFICATION_FLAGS, qualification_claims
        claims = qualification_claims()
        self.assertEqual(set(claims), set(QUALIFICATION_FLAGS))
        self.assertTrue(claims)
        self.assertTrue(all(value is False for value in claims.values()))

    def test_qemu_is_offline_and_has_bounded_boot_deadline(self):
        from image.preview.contract import (GUEST_BOOT_TIMEOUT_SECONDS,
                                            HOST_BOOT_BUDGET_SECONDS,
                                            qemu_arguments)
        command = qemu_arguments()
        self.assertEqual(GUEST_BOOT_TIMEOUT_SECONDS, 8 * 60)
        self.assertEqual(HOST_BOOT_BUDGET_SECONDS, 10 * 60)
        self.assertIn("-net", command)
        self.assertEqual(command[command.index("-net") + 1], "none")
        self.assertNotIn("user", command)

    def test_success_receipt_stays_preview_only(self):
        from image.preview.contract import (ARTIFACT_NAME, build_success_receipt,
                                            validate_receipt)
        artifact = {
            "name": ARTIFACT_NAME, "bytes": 123, "sha256": "2" * 64,
            "format": "qcow2", "virtual_bytes": 24 * 1024**3,
        }
        receipt = build_success_receipt(
            self.source(), artifact, "3" * 64, "sha256:" + "4" * 64,
            "5" * 64, run_id=7, run_attempt=2,
        )
        self.assertEqual(validate_receipt(receipt), receipt)
        self.assertTrue(receipt["preview_passed"])
        self.assertTrue(receipt["sddm_active"])
        self.assertTrue(receipt["hyprland_uid_1000"])
        self.assertTrue(all(value is False for value in receipt["qualification"].values()))

    def test_failure_receipt_has_only_fixed_diagnostics(self):
        from image.preview.contract import build_failure_receipt, validate_receipt
        receipt = build_failure_receipt(
            self.source(), "guest-boot", "TimeoutExpired", run_id=7, run_attempt=2,
        )
        self.assertEqual(validate_receipt(receipt), receipt)
        self.assertEqual(receipt["failure"], {
            "stage": "guest-boot", "error_class": "TimeoutExpired",
        })
        encoded = json.dumps(receipt)
        self.assertNotIn("command", encoded)
        self.assertNotIn("traceback", encoded.lower())


class DesktopPreviewStaticAcceptanceTests(unittest.TestCase):
    def test_workflow_is_separate_and_has_no_preflight_selector(self):
        workflow = (ROOT / ".github/workflows/desktop-preview.yml").read_text()
        self.assertIn("HIGHLY EXPERIMENTAL desktop preview", workflow)
        self.assertIn("scripts/check-atomic-image.sh prepare", workflow)
        self.assertIn("scripts/check-desktop-preview.sh", workflow)
        self.assertIn("Ensure one compact source-bound receipt exists", workflow)
        self.assertIn("image.preview.hosted --finalize", workflow)
        self.assertIn("image.preview.hosted --validate", workflow)
        self.assertNotIn("preflight.lock", workflow)
        self.assertNotIn("image.appliance.prerequisite", workflow)
        self.assertNotIn("interactive-appliance", workflow)

    def test_preview_does_not_claim_broader_checks(self):
        sources = "\n".join(
            path.read_text()
            for path in (ROOT / "image/preview").glob("*.py")
        ).lower()
        for forbidden in (
            "walker", "portal", "update_qualified = true",
            "rollback_qualified = true", "landlock_qualified = true",
            "container_qualified = true",
        ):
            self.assertNotIn(forbidden, sources)

    def test_guest_checks_exact_uid_and_hyprland_executable(self):
        verifier = (ROOT / "image/preview/verify.py").read_text()
        self.assertIn('EXPECTED_HYPRLAND = "/usr/lib/symbi/hyprland/bin/Hyprland"', verifier)
        self.assertIn("uids == (1000, 1000, 1000, 1000)", verifier)
        self.assertIn("os.seteuid(1000)", verifier)
        self.assertIn("os.seteuid(0)", verifier)
        self.assertIn('["/usr/bin/systemctl", "is-active", "sddm.service"]', verifier)
        service = (ROOT / "image/preview/v.service").read_text()
        self.assertIn("CapabilityBoundingSet=CAP_DAC_READ_SEARCH CAP_SETUID", service)

    def test_provision_and_host_contract_bind_the_same_sddm_configuration(self):
        from image.preview.contract import SDDM_CONFIGURATION as host_configuration
        from image.preview.provision import SDDM_CONFIGURATION as guest_configuration
        self.assertEqual(guest_configuration, host_configuration)

    def test_fixture_account_is_locked_and_non_admin(self):
        provision = (ROOT / "image/preview/provision.py").read_text()
        self.assertIn('"--uid", "1000"', provision)
        self.assertIn('["/usr/sbin/usermod", "--lock", USERNAME]', provision)
        self.assertNotIn("wheel", provision)
        self.assertNotIn("authorized_keys", provision)

    def test_wrapper_caps_cpu_memory_and_swap(self):
        wrapper = (ROOT / "scripts/check-desktop-preview.sh").read_text()
        self.assertIn("MemoryMax=5G", wrapper)
        self.assertIn("MemorySwapMax=0", wrapper)
        self.assertIn("CPUQuota=200%", wrapper)
        self.assertIn("TasksMax=256", wrapper)

    def test_existing_qualification_workflow_is_untouched_by_preview(self):
        appliance = (ROOT / ".github/workflows/interactive-appliance.yml").read_text()
        self.assertNotIn("desktop-preview", appliance)
        self.assertIn("image.appliance.prerequisite", appliance)


if __name__ == "__main__":
    unittest.main()
