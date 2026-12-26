"""Fail-closed tests for hosted container selector proposals."""
import copy
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

import yaml

from image.container import selector_proposal as proposal
from image.tests.retained_image_fixture import retained_runtime_fixture_root


SOURCE_ROOT = Path(__file__).resolve().parents[2]
ROOT = retained_runtime_fixture_root(SOURCE_ROOT)


class ContainerSelectorProposalTests(unittest.TestCase):
    def test_current_runtime_rejects_the_historical_fixture_selector(self):
        with self.assertRaisesRegex(ValueError, "reviewed fixture source pin"):
            proposal.validate_pending(SOURCE_ROOT, "native-fixture", "generic")

    def run_record(self, *, kind="native-fixture", run_id=46547608569,
                   branch="card/P0-integration-next"):
        return {
            "id": run_id,
            "run_attempt": 1,
            "event": "workflow_dispatch",
            "path": proposal.KINDS[kind]["workflow"],
            "workflow_id": 434000001,
            "head_sha": "8" * 40,
            "head_branch": branch,
            "status": "completed",
            "conclusion": "success",
            "repository": copy.deepcopy(proposal.REPOSITORY),
            "head_repository": copy.deepcopy(proposal.REPOSITORY),
        }

    def artifact_record(self, run, *, kind="native-fixture", artifact_id=15438833920):
        return {
            "id": artifact_id,
            "name": proposal.KINDS[kind]["artifact"],
            "size_in_bytes": 1024,
            "digest": "sha256:" + "a" * 64,
            "expired": False,
            "workflow_run": {
                "id": run["id"],
                "head_sha": run["head_sha"],
                "repository_id": proposal.REPOSITORY["id"],
                "head_repository_id": proposal.REPOSITORY["id"],
            },
        }

    def test_runtime_slot_is_pending_while_selected_fixture_refuses_reproposal(self):
        runtime = proposal.validate_pending(ROOT, "runtime-image", "generic")
        with self.assertRaisesRegex(
                ValueError, "native-fixture selector is not the reviewed pending slot"):
            proposal.validate_pending(ROOT, "native-fixture", "generic")
        fixture = json.loads((
            ROOT / proposal.KINDS["native-fixture"]["lock"]).read_text())
        self.assertEqual(runtime["state"], "pending")
        self.assertFalse(runtime["selected"])
        self.assertIsNone(runtime["producer"]["run_id"])
        self.assertIsNone(runtime["artifact"]["id"])
        self.assertEqual(fixture["state"], "selected")
        self.assertTrue(fixture["selected"])
        for selected in (runtime, fixture):
            for claim in ("qualified", "os_qualified", "release_qualified",
                          "signature_qualified"):
                self.assertFalse(selected[claim])
        self.assertEqual(fixture["producer"]["run_id"], 46547608569)
        self.assertEqual(fixture["artifact"]["id"], 15438833920)

    def test_exact_same_branch_success_and_unique_artifact_are_required(self):
        run = self.run_record()
        self.assertIs(
            proposal.validate_run(
                run, "native-fixture", run["id"], run["head_branch"],
                "generic"),
            run,
        )
        artifact = self.artifact_record(run)
        self.assertIs(
            proposal.select_artifact(
                {"total_count": 1, "artifacts": [artifact]},
                run, "native-fixture", "generic"),
            artifact,
        )
        run_faults = []
        for field, value in (
            ("event", "push"),
            ("path", ".github/workflows/other.yml"),
            ("head_branch", "main"),
            ("status", "in_progress"),
            ("conclusion", "failure"),
        ):
            changed = copy.deepcopy(run)
            changed[field] = value
            run_faults.append(changed)
        changed = copy.deepcopy(run)
        changed["repository"]["id"] += 1
        run_faults.append(changed)
        for changed in run_faults:
            with self.subTest(changed=changed), self.assertRaises(ValueError):
                proposal.validate_run(
                    changed, "native-fixture", run["id"], run["head_branch"],
                    "generic")

        artifact_faults = []
        for field, value in (
            ("expired", True),
            ("name", "different"),
            ("digest", "sha256:" + "0" * 63),
            ("size_in_bytes", proposal.KINDS["native-fixture"]["maximum"] + 1),
        ):
            changed = copy.deepcopy(artifact)
            changed[field] = value
            artifact_faults.append([changed])
        changed = copy.deepcopy(artifact)
        changed["workflow_run"]["id"] += 1
        artifact_faults.append([changed])
        artifact_faults.append([artifact, copy.deepcopy(artifact)])
        for rows in artifact_faults:
            with self.subTest(rows=rows), self.assertRaises(ValueError):
                proposal.select_artifact(
                    {"total_count": len(rows), "artifacts": rows},
                    run, "native-fixture", "generic")

    def test_artifact_inventory_must_be_complete_and_bounded(self):
        run = self.run_record()
        artifact = self.artifact_record(run)
        for inventory in (
            {"artifacts": [artifact]},
            {"total_count": 2, "artifacts": [artifact]},
            {"total_count": 101, "artifacts": [artifact]},
            {"total_count": True, "artifacts": [artifact]},
        ):
            with self.subTest(inventory=inventory), self.assertRaises(ValueError):
                proposal.select_artifact(
                    inventory, run, "native-fixture", "generic")

    def test_native_fixture_refuses_nvidia_route(self):
        with self.assertRaisesRegex(ValueError, "does not support the NVIDIA"):
            proposal._spec("native-fixture", "nvidia")

    def test_metadata_output_is_new_private_and_does_not_follow_links(self):
        run = self.run_record(kind="runtime-image")
        artifact = self.artifact_record(run, kind="runtime-image")
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            run_path = root / "run.json"
            inventory_path = root / "artifacts.json"
            output = root / "artifact.json"
            run_path.write_text(json.dumps(run) + "\n")
            inventory_path.write_text(json.dumps({
                "total_count": 1, "artifacts": [artifact]}) + "\n")
            with mock.patch.object(
                    proposal, "validate_pending", return_value={"state": "pending"}):
                selected, observed_run = proposal.write_artifact_metadata(
                    ROOT, "runtime-image", run_path, inventory_path, output,
                    run["id"], run["head_branch"], "generic")
            self.assertEqual(selected, artifact)
            self.assertEqual(observed_run, run)
            self.assertEqual(json.loads(output.read_text()), artifact)
            self.assertEqual(output.stat().st_mode & 0o777, 0o600)
            with mock.patch.object(
                    proposal, "validate_pending", return_value={"state": "pending"}), \
                    self.assertRaises(ValueError):
                proposal.write_artifact_metadata(
                    ROOT, "runtime-image", run_path, inventory_path, output,
                    run["id"], run["head_branch"], "generic")
            linked = root / "linked"
            outside = root / "outside"
            outside.mkdir()
            linked.symlink_to(outside, target_is_directory=True)
            with self.assertRaises(ValueError):
                proposal._write_new_json(linked / "proposal.json", {})
            self.assertEqual(list(outside.iterdir()), [])

    def test_record_routes_both_kinds_and_writes_false_claims_receipt(self):
        for kind in sorted(proposal.KINDS):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as directory:
                root = Path(directory).resolve()
                run = self.run_record(kind=kind)
                artifact = self.artifact_record(run, kind=kind)
                run_path = root / "run.json"
                artifact_path = root / "artifact.json"
                bundle_path = root / "bundle.zip"
                proposal_path = root / "proposal.json"
                receipt_path = root / "receipt.json"
                run_path.write_text(json.dumps(run) + "\n")
                artifact_path.write_text(json.dumps(artifact) + "\n")
                bundle_path.write_bytes(b"x" * artifact["size_in_bytes"])
                expected = {"schema": 1, "state": "ready", "kind": kind}
                pending = {"schema": 1, "state": "pending"}
                fixture_backend = mock.Mock(return_value=expected)
                image_backend = mock.Mock(return_value=expected)
                validator = object()
                with mock.patch.object(
                        proposal, "validate_pending", return_value=pending), \
                     mock.patch.object(
                        proposal.native_fixture_inputs,
                        "propose_fixture_selection", fixture_backend), \
                     mock.patch.object(
                        proposal.native_image_inputs,
                        "propose_candidate_selection", image_backend), \
                     mock.patch.object(
                        proposal.native_image_inputs,
                        "_real_contract_validator", return_value=validator):
                    observed, receipt = proposal.record_proposal(
                        ROOT, kind, run_path, artifact_path, bundle_path,
                        proposal_path, receipt_path, run["head_branch"],
                        "generic")
                self.assertEqual(observed, expected)
                self.assertEqual(json.loads(proposal_path.read_text()), expected)
                self.assertEqual(json.loads(receipt_path.read_text()), receipt)
                self.assertEqual(proposal_path.stat().st_mode & 0o777, 0o600)
                self.assertEqual(receipt_path.stat().st_mode & 0o777, 0o600)
                self.assertTrue(receipt["passed"])
                self.assertEqual(receipt["kind"], kind)
                self.assertEqual(receipt["producer"]["run_id"], run["id"])
                self.assertEqual(receipt["artifact"]["id"], artifact["id"])
                for claim in (
                    "selected", "qualified", "container_qualified",
                    "os_qualified", "release_qualified",
                    "signature_qualified",
                ):
                    self.assertFalse(receipt[claim])
                if kind == "native-fixture":
                    fixture_backend.assert_called_once()
                    image_backend.assert_not_called()
                else:
                    image_backend.assert_called_once()
                    fixture_backend.assert_not_called()

    def test_record_rejects_unsafe_bundle_and_existing_output(self):
        run = self.run_record()
        artifact = self.artifact_record(run)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            run_path = root / "run.json"
            artifact_path = root / "artifact.json"
            bundle_path = root / "bundle.zip"
            linked_bundle = root / "linked.zip"
            proposal_path = root / "proposal.json"
            receipt_path = root / "receipt.json"
            run_path.write_text(json.dumps(run) + "\n")
            artifact_path.write_text(json.dumps(artifact) + "\n")
            bundle_path.write_bytes(b"x" * artifact["size_in_bytes"])
            linked_bundle.symlink_to(bundle_path)
            backend = mock.Mock(return_value={"schema": 1, "state": "ready"})
            with mock.patch.object(
                    proposal, "validate_pending",
                    return_value={"state": "pending"}), \
                 mock.patch.object(
                    proposal.native_fixture_inputs,
                    "propose_fixture_selection", backend):
                with self.assertRaises(ValueError):
                    proposal.record_proposal(
                        ROOT, "native-fixture", run_path, artifact_path,
                        linked_bundle, proposal_path, receipt_path,
                        run["head_branch"], "generic")
                backend.assert_not_called()
                proposal.record_proposal(
                    ROOT, "native-fixture", run_path, artifact_path,
                    bundle_path, proposal_path, receipt_path,
                    run["head_branch"], "generic")
                with self.assertRaises(ValueError):
                    proposal.record_proposal(
                        ROOT, "native-fixture", run_path, artifact_path,
                        bundle_path, proposal_path, receipt_path,
                        run["head_branch"], "generic")

    def test_workflow_has_read_only_manual_bounded_proposal_path(self):
        path = ROOT / ".github/workflows/container-selector-proposal.yml"
        text = path.read_text()
        document = yaml.safe_load(text)
        self.assertEqual(set(document[True]), {"workflow_dispatch"})
        inputs = document[True]["workflow_dispatch"]["inputs"]
        self.assertEqual(inputs["kind"]["options"],
                         ["native-fixture", "runtime-image"])
        self.assertEqual(inputs["producer_run_id"]["type"], "string")
        self.assertEqual(document["permissions"],
                         {"contents": "read", "actions": "read"})
        job = document["jobs"]["propose"]
        self.assertEqual(job["runs-on"], "ubuntu-24.04")
        self.assertEqual(job["timeout-minutes"], 90)
        self.assertIn("persist-credentials: false", text)
        self.assertIn("fetch-depth: 0", text)
        self.assertIn("unset SYMBI_GITHUB_TOKEN GH_TOKEN GITHUB_TOKEN", text)
        self.assertIn("git merge-base --is-ancestor", text)
        self.assertIn("--expected-bytes", text)
        self.assertIn("--expected-sha256", text)
        self.assertIn("insufficient disk for the bounded selector proposal", text)
        self.assertLess(text.index("rm -f -- .cache/producer-artifact.zip"),
                        text.index("Retain only the bounded review proposal"))
        upload = job["steps"][-1]
        self.assertTrue(upload["uses"].startswith(
            "actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02"))
        retained = upload["with"]["path"]
        self.assertNotIn("producer-artifact.zip", retained)
        self.assertIn("selector-proposal.json", retained)
        self.assertIn("selector-proposal-receipt.json", retained)


if __name__ == "__main__":
    unittest.main()
