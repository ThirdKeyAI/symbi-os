"""Tests for dormant discovery and the retained historical RPM selection."""
import copy
import json
from pathlib import Path
import shutil
import tempfile
import unittest

from image.atomic.selinux import artifact
from image.headless import selinux_package_inputs as inputs
from image.tests import headless_selinux_historical as historical


ROOT = Path(__file__).resolve().parents[2]


class HeadlessSelinuxInputTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.lock = json.loads(
            (ROOT / historical.SELECTED_LOCK_FIXTURE).read_text())
        cls.temporary = tempfile.TemporaryDirectory()
        cls.repository = historical.materialize(cls.temporary.name, ROOT)

    @classmethod
    def tearDownClass(cls):
        cls.temporary.cleanup()

    def test_live_root_is_current_source_pending_discovery(self):
        requirements = json.loads(
            (ROOT / inputs.REQUIREMENTS_PATH).read_text())
        self.assertEqual(
            requirements["source_sha256"][str(historical.LAUNCHER_PATH)],
            historical.CURRENT_LAUNCHER_SHA256)
        self.assertEqual(
            historical.digest(ROOT / historical.LAUNCHER_PATH),
            historical.CURRENT_LAUNCHER_SHA256)
        contract = inputs.load_discovery_contract(ROOT)
        self.assertEqual(contract["state"], "pending-discovery")
        self.assertEqual(contract["review"]["packages"], [])
        self.assertTrue(all(
            value is False for value in contract["claims"].values()))
        with self.assertRaises(ValueError) as caught:
            inputs.load_lock(ROOT)
        self.assertEqual(
            str(caught.exception),
            "headless SELinux RPM selection is pending discovery and review")

    def test_pending_discovery_rejects_selection_and_claim_mutations(self):
        contract = inputs.load_discovery_contract(ROOT)
        cases = []
        changed = copy.deepcopy(contract)
        changed["state"] = "ready"
        cases.append(changed)
        changed = copy.deepcopy(contract)
        changed["review"]["package_count"] = 1
        cases.append(changed)
        changed = copy.deepcopy(contract)
        changed["review"]["packages"] = [{"name": "gcc"}]
        cases.append(changed)
        changed = copy.deepcopy(contract)
        changed["claims"]["selected"] = True
        cases.append(changed)
        changed = copy.deepcopy(contract)
        changed["bindings"]["requirements"]["sha256"] = "0" * 64
        cases.append(changed)
        for changed in cases:
            with self.subTest(changed=changed), self.assertRaises(ValueError):
                inputs.validate_discovery_contract(changed, root=ROOT)

    def test_retained_lock_record_and_build_selection_are_bound(self):
        checked = inputs.load_lock(self.repository)
        selection = inputs.build_selection(
            checked, root=self.repository)
        record_path = (ROOT / "docs/security/reports/"
                       "P0-07-headless-selinux-packages/46247006776/record.json")
        record = json.loads(record_path.read_text())
        inputs.validate_evidence_record(record, checked)

        self.assertTrue(checked["selected"])
        self.assertTrue(checked["rpm_signatures_verified"])
        self.assertEqual(selection["rpm_lock_sha256"],
                         inputs.REVIEWED_LOCK_SHA256)
        self.assertEqual(selection["profile"], artifact.SELECTION_PROFILE)
        self.assertEqual(selection["tool_nevras"]["gcc"],
                         "gcc-16.2.1-3.fc45.x86_64")
        self.assertTrue(all(checked[name] is False
                            for name in inputs.FALSE_CLAIMS))

    def test_every_claim_and_provenance_class_is_immutable(self):
        mutations = {
            "selection": ("selected", False),
            "signature": ("rpm_signatures_verified", False),
            "install": ("installed", True),
            "build": ("build_executed", True),
            "artifact-production": ("selinux_artifacts_produced", True),
            "qualification": ("qualified", True),
            "os-qualification": ("os_qualified", True),
            "release": ("release_qualified", True),
        }
        for label, (field, value) in mutations.items():
            with self.subTest(label=label):
                changed = copy.deepcopy(self.lock)
                changed[field] = value
                with self.assertRaises(ValueError):
                    inputs.validate_lock(changed, root=self.repository)
        nested = [
            ("run", "id", 1),
            ("workflow", "id", 1),
            ("repository", "id", 1),
            ("bindings", "rpm_manifest_sha256", "0" * 64),
            ("base", "child", self.lock["base"]["index"]),
            ("key", "fingerprint", "0" * 40),
            ("resources", "parent", {}),
            ("cleanup", "host_state_restored", False),
        ]
        for outer, inner, value in nested:
            with self.subTest(field=outer + "." + inner):
                changed = copy.deepcopy(self.lock)
                changed[outer][inner] = value
                with self.assertRaises(ValueError):
                    inputs.validate_lock(changed, root=self.repository)
        for artifact_name in ("candidate", "evidence"):
            for field in ("id", "name", "bytes", "sha256", "expires_at"):
                with self.subTest(artifact=artifact_name, field=field):
                    changed = copy.deepcopy(self.lock)
                    changed["artifacts"][artifact_name][field] = None
                    with self.assertRaises(ValueError):
                        inputs.validate_lock(
                            changed, root=self.repository)
        for field in ("filename", "bytes", "sha256", "nevra",
                      "signature_verified", "key_fingerprint"):
            with self.subTest(package_field=field):
                changed = copy.deepcopy(self.lock)
                changed["packages"][0][field] = None
                with self.assertRaises(ValueError):
                    inputs.validate_lock(changed, root=self.repository)

    def test_retained_selinux_source_bytes_remain_bound(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory)
            paths = list(artifact.SOURCE_PATHS) + [
                str(inputs.REQUIREMENTS_PATH), str(inputs.TRUST_PATH),
                self.lock["key"]["path"],
            ]
            for relative in paths:
                source = self.repository / relative
                destination = target / relative
                destination.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(source, destination)
            changed = target / artifact.SOURCE_PATHS[0]
            changed.write_bytes(changed.read_bytes() + b"\n")
            with self.assertRaisesRegex(ValueError, "source bytes changed"):
                inputs.validate_lock(self.lock, root=target)


if __name__ == "__main__":
    unittest.main()
