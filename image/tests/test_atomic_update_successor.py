"""Fail-closed tests for the schema-2 Atomic update successor path."""
import copy
import fnmatch
import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from image.atomic import git_ancestry
from image.desktop import update_successor as successor
from image.toolchain.reuse import unique_json


ROOT = Path(__file__).resolve().parents[2]


class AtomicUpdateSuccessorTests(unittest.TestCase):
    def plan(self):
        return unique_json((ROOT / successor.PLAN).read_bytes())

    def test_frozen_plan_is_exact_schema_two_stale_predecessor(self):
        with self.assertRaisesRegex(
                ValueError, "selected predecessor changed"):
            successor.validate_plan(ROOT, "generic", require_current=True)
        plan = successor.validate_plan(
            ROOT, "generic", require_current=False)
        predecessor = plan["predecessor"]
        self.assertEqual(predecessor["preflight"]["controller"]["schema"], 2)
        self.assertEqual(predecessor["image"]["run_id"], 46694026092)
        self.assertEqual(predecessor["preflight"]["run_id"], 46697027185)
        self.assertEqual(
            predecessor["controller_identity_sha256"],
            hashlib.sha256(json.dumps(
                predecessor["preflight"]["controller"], sort_keys=True,
                separators=(",", ":")).encode()).hexdigest())
        self.assertEqual(plan["successor"], {
            "image": None, "preflight": None, "selected": False})
        self.assertTrue(all(value is False for value in plan["claims"].values()))
        self.assertNotIn("control_ids", plan)

    def test_plan_rejects_aliases_claims_and_controller_changes(self):
        original = successor._direct_bytes
        changes = (
            ("state", "selected"),
            ("selected", True),
            ("claim", True),
            ("controller", "0" * 64),
            ("lock", "bad"),
        )
        for kind, value in changes:
            plan = self.plan()
            if kind == "state":
                plan["state"] = value
            elif kind == "selected":
                plan["successor"]["selected"] = value
            elif kind == "claim":
                plan["claims"]["update_qualified"] = value
            elif kind == "controller":
                plan["predecessor"]["preflight"]["controller"][
                    "controller_sha256"] = value
            else:
                plan["predecessor"]["desktop_lock_sha256"] = value
            raw = (json.dumps(plan, indent=2) + "\n").encode()

            def read(path, maximum, description):
                if Path(path) == ROOT / successor.PLAN:
                    return raw
                return original(path, maximum, description)

            with self.subTest(kind=kind), mock.patch.object(
                    successor, "_direct_bytes", side_effect=read), \
                    self.assertRaises(ValueError):
                successor.validate_plan(
                    ROOT, "generic", require_current=False)

    def test_marker_binds_new_source_and_makes_payload_identity_distinct(self):
        commit = "f" * 40
        plan = self.plan()
        with self.assertRaisesRegex(
                ValueError, "selected predecessor changed"):
            successor.render_successor_marker(ROOT, commit, "generic")
        raw = successor._render_successor_marker(plan, commit, "generic")
        marker = unique_json(raw)
        self.assertEqual(marker["source_commit"], commit)
        self.assertEqual(marker["predecessor"]["image_id"],
                         plan["predecessor"]["image"]["manifest"]
                             ["archive"]["image_id"])
        self.assertEqual(marker["predecessor"]["controller_identity_sha256"],
                         plan["predecessor"]["controller_identity_sha256"])
        self.assertTrue(all(value is False for value in marker["claims"].values()))
        with self.assertRaisesRegex(ValueError, "distinct source commit"):
            successor._render_successor_marker(
                plan, plan["predecessor"]["image"]["tested_commit"],
                "generic")
        with self.assertRaisesRegex(ValueError, "unavailable"):
            successor.successor_marker(ROOT, commit, "nvidia")
        nvidia_plan = copy.deepcopy(plan)
        nvidia_plan["variant"] = "nvidia"
        nvidia = successor._successor_marker(
            nvidia_plan, commit, "nvidia")
        self.assertEqual(nvidia["variant"], "nvidia")
        with self.assertRaisesRegex(ValueError, "another variant"):
            successor._successor_marker(nvidia_plan, commit, "generic")

    def test_staged_marker_is_direct_bounded_and_recorded(self):
        plan = self.plan()
        raw = successor._render_successor_marker(
            plan, "f" * 40, "generic")
        with self.assertRaisesRegex(
                ValueError, "selected predecessor changed"):
            successor.stage_successor_marker(
                ROOT, ROOT, "f" * 40, "generic")
        with tempfile.TemporaryDirectory() as directory:
            payload = Path(directory).resolve()
            with mock.patch.object(
                    successor, "render_successor_marker", return_value=raw):
                record = successor.stage_successor_marker(
                    ROOT, payload, "f" * 40, "generic")
            target = payload / successor.MARKER
            self.assertTrue(target.is_file())
            self.assertFalse(target.is_symlink())
            self.assertEqual(target.stat().st_mode & 0o777, 0o644)
            self.assertEqual(record["bytes"], target.stat().st_size)
            self.assertEqual(record["sha256"],
                             hashlib.sha256(target.read_bytes()).hexdigest())
            self.assertFalse(record["selected"])
            with mock.patch.object(
                    successor, "render_successor_marker", return_value=raw), \
                    self.assertRaisesRegex(ValueError, "already exists"):
                successor.stage_successor_marker(
                    ROOT, payload, "f" * 40, "generic")
        self.assertIsNone(successor.stage_successor_marker(
            ROOT, ROOT, "f" * 40, "nvidia"))

    def synthetic_successor(self):
        plan = self.plan()
        candidate = successor._update_base_from_plan(plan)
        current = {
            "schema": 1,
            "os_qualified": False,
            "signature_qualified": False,
            "images": {"generic": copy.deepcopy(candidate["image"])},
        }
        selected = current["images"]["generic"]
        selected["tested_commit"] = "f" * 40
        selected["run_id"] += 100
        selected["producer"]["run_id"] = selected["run_id"]
        selected["producer"]["head_sha"] = selected["tested_commit"]
        selected["producer"]["head_tree"] = "e" * 40
        selected["producer"]["job"]["id"] += 100
        selected["manifest"]["source_commit"] = selected["tested_commit"]
        selected["manifest"]["archive"]["image_id"] = "sha256:" + "d" * 64
        selected["artifact"]["id"] += 100
        selected["artifact"]["sha256"] = "c" * 64
        selected["evidence"] = (
            "docs/security/reports/P0-03-desktop/"
            + str(selected["run_id"]) + "/summary.json")
        pins = unique_json((ROOT / "image/base-images.json").read_bytes())
        controller = candidate["preflight"]["controller"]
        marker = {"sha256": "a" * 64, "bytes": 1, "mode": 0o644}
        candidate["schema"] = 3
        candidate["git_ancestry"] = {
            "schema": git_ancestry.ANCESTRY_SCHEMA,
            "path": git_ancestry.receipt_path(selected["run_id"]).as_posix(),
            "bytes": 123,
            "sha256": "b" * 64,
            "repository": copy.deepcopy(git_ancestry.REPOSITORY),
            "variant": "generic",
            "predecessor": candidate["image"]["tested_commit"],
            "successor": selected["tested_commit"],
        }
        return candidate, current, pins, controller, marker

    def test_pair_contract_requires_distinct_images_marker_and_exact_controller(self):
        candidate, current, pins, controller, marker = self.synthetic_successor()
        observed = successor.require_pair_contract(
            candidate, current, pins, controller, controller,
            marker, copy.deepcopy(marker), "sha256:" + "b" * 64,
            "generic")
        self.assertEqual(observed, controller)
        mutations = (
            "same-image", "old-run", "marker", "controller", "digest",
            "ancestry-successor", "legacy-controller", "missing-producer",
        )
        for kind in mutations:
            args = list(self.synthetic_successor())
            candidate, current, pins, controller, marker = args
            other = copy.deepcopy(controller)
            expected_marker = copy.deepcopy(marker)
            manifest_digest = "sha256:" + "b" * 64
            if kind == "same-image":
                current["images"]["generic"]["manifest"]["archive"]["image_id"] = \
                    candidate["image"]["manifest"]["archive"]["image_id"]
            elif kind == "old-run":
                current["images"]["generic"]["run_id"] = \
                    candidate["image"]["run_id"]
                current["images"]["generic"]["producer"]["run_id"] = \
                    candidate["image"]["run_id"]
            elif kind == "marker":
                expected_marker["sha256"] = "0" * 64
            elif kind == "controller":
                other["controller_sha256"] = "0" * 64
            elif kind == "ancestry-successor":
                candidate["git_ancestry"]["successor"] = "0" * 40
            elif kind == "legacy-controller":
                candidate["preflight"]["controller"] = unique_json((
                    ROOT / "image/atomic/update-base.lock.json").read_bytes())[
                        "preflight"]["controller"]
            elif kind == "missing-producer":
                del candidate["image"]["producer"]
            else:
                manifest_digest = candidate["manifest_digest"]
            with self.subTest(kind=kind), self.assertRaises(ValueError):
                successor.require_pair_contract(
                    candidate, current, pins, controller, other,
                    marker, expected_marker, manifest_digest, "generic")

    def test_current_selection_requires_matching_ancestry_receipt(self):
        # The frozen predecessor still names its historical image run.  The
        # current successor now has an exact preflight, so presenting that
        # predecessor run as the successor receipt path must reach and fail
        # the ancestry-path gate.
        with self.assertRaisesRegex(
                ValueError,
                "Git ancestry receipt path differs from the selected successor"):
            successor.require_successor_pair(
                ROOT,
                ROOT / git_ancestry.receipt_path(
                    self.plan()["predecessor"]["image"]["run_id"]),
                "generic",
            )

    def test_schema_three_candidate_binds_the_validated_ancestry_identity(self):
        plan = self.plan()
        candidate = successor._update_base_from_plan(plan)
        binding = {
            "schema": git_ancestry.ANCESTRY_SCHEMA,
            "path": git_ancestry.receipt_path(999).as_posix(),
            "bytes": 123,
            "sha256": "a" * 64,
            "repository": copy.deepcopy(git_ancestry.REPOSITORY),
            "variant": "generic",
            "predecessor": candidate["image"]["tested_commit"],
            "successor": "f" * 40,
        }
        bound = successor._schema_three_update_base(candidate, binding)
        self.assertEqual(bound["schema"], 3)
        self.assertEqual(bound["git_ancestry"], binding)
        self.assertEqual(candidate["schema"], 2)

    def test_proposal_writer_is_fresh_bounded_and_private(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            output = root / "proposal"
            successor._write_proposal(
                output, {"schema": 2}, {"schema": 1}, "generic")
            self.assertEqual(
                {path.name for path in output.iterdir()},
                {"update-base.lock.json", "proposal-receipt.json"})
            self.assertTrue(all(path.stat().st_mode & 0o777 == 0o600
                                for path in output.iterdir()))
            with self.assertRaises(ValueError):
                successor._write_proposal(output, {}, {}, "generic")
            alias = root / "alias"
            alias.symlink_to(output, target_is_directory=True)
            with self.assertRaises(ValueError):
                successor._write_proposal(alias, {}, {}, "generic")

    def test_proposal_writer_refuses_same_user_directory_replacement(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            output = root / "proposal"
            moved = root / "moved"
            replaced = False
            real_write = os.write

            def swap_after_write(descriptor, raw):
                nonlocal replaced
                written = real_write(descriptor, raw)
                if not replaced:
                    output.rename(moved)
                    output.mkdir(mode=0o700)
                    (output / "attacker-owned").write_text("leave me\n")
                    replaced = True
                return written

            with mock.patch.object(
                    successor.os, "write", side_effect=swap_after_write), \
                    self.assertRaisesRegex(ValueError, "changed while writing"):
                successor._write_proposal(
                    output, {"schema": 2}, {"schema": 1}, "generic")
            self.assertTrue(replaced)
            self.assertEqual((output / "attacker-owned").read_text(),
                             "leave me\n")
            self.assertEqual(list(moved.iterdir()), [])

    def test_desktop_preparation_stages_only_the_exact_variant_marker(self):
        source = (ROOT / "image/desktop/prepare.py").read_text()
        self.assertIn("stage_successor_marker", source)
        self.assertIn("record['source_commit'], variant", source)
        self.assertIn("if successor is not None:", source)
        self.assertIn("record['update_successor']", source)

    def test_desktop_workflow_watches_the_plan_and_validator_without_hash_drift(self):
        import yaml
        workflow = ROOT / ".github/workflows/desktop-image.yml"
        document = yaml.safe_load(workflow.read_text())
        for event in ("push", "pull_request"):
            patterns = document[True][event]["paths"]
            for relative in (successor.PLAN.as_posix(),
                             "image/desktop/update_successor.py"):
                self.assertTrue(any(fnmatch.fnmatch(relative, pattern)
                                    for pattern in patterns),
                                (event, relative))
        selected = unique_json(
            (ROOT / "image/desktop-images.lock.json").read_bytes())[
                "images"]["generic"]
        self.assertEqual(selected["producer"]["workflow"]["sha256"],
                         hashlib.sha256(workflow.read_bytes()).hexdigest())


if __name__ == "__main__":
    unittest.main()
