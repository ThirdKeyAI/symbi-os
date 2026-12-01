"""Focused fail-closed checks for two-variant qualification ownership."""
import copy
import json
from pathlib import Path
import tempfile
import unittest

from image.desktop.update_successor import stage_successor_marker
from image.container import runtime_image_inputs
from image.qualification.report_relay import build_bindings
from image.variants import (
    atomic_preflight_artifact_name,
    preflight_lock_path,
    require_variant,
    runtime_archive_name,
    runtime_artifact_name,
    runtime_candidate_artifact_name,
    runtime_candidate_evidence_name,
    runtime_candidates_lock_path,
    runtime_image_lock_path,
    successor_plan_path,
    update_base_lock_path,
)


class VariantQualificationTests(unittest.TestCase):
    def test_closed_variant_set_rejects_missing_and_alias_values(self):
        for value in (None, "", "NVIDIA", "amd64", "generic "):
            with self.subTest(value=value), self.assertRaises(ValueError):
                require_variant(value)

    def test_lock_and_plan_paths_are_variant_owned(self):
        root = Path("/review")
        resolvers = (
            preflight_lock_path,
            update_base_lock_path,
            successor_plan_path,
            runtime_candidates_lock_path,
            runtime_image_lock_path,
        )
        for resolver in resolvers:
            with self.subTest(resolver=resolver.__name__):
                generic = resolver(root, "generic")
                nvidia = resolver(root, "nvidia")
                self.assertNotEqual(generic, nvidia)
                self.assertEqual(generic.parent, nvidia.parent)
                self.assertIn("nvidia", nvidia.name)

    def test_artifact_and_archive_names_do_not_alias_nvidia(self):
        helpers = (
            atomic_preflight_artifact_name,
            runtime_archive_name,
            runtime_artifact_name,
            runtime_candidate_artifact_name,
            runtime_candidate_evidence_name,
        )
        for helper in helpers:
            with self.subTest(helper=helper.__name__):
                generic = helper("generic")
                nvidia = helper("nvidia")
                self.assertNotEqual(generic, nvidia)
                self.assertIn("nvidia", nvidia)

    def test_nvidia_runtime_plan_uses_only_nvidia_source_evidence(self):
        root = Path(__file__).resolve().parents[2]
        lock = runtime_image_inputs.unique_json(
            root / "image/container/fedora-runtime-candidates.lock.json")
        lock["variant"] = "nvidia"
        lock["source_package_plan"] = copy.deepcopy(
            runtime_image_inputs.EXPECTED_SOURCE_PACKAGE_PLANS["nvidia"])
        lock["source_image_producer"] = copy.deepcopy(
            runtime_image_inputs.SOURCE_IMAGE_PRODUCERS["nvidia"])
        lock["candidate_artifact"]["name"] = (
            "container-runtime-rpm-candidates-nvidia")
        lock["evidence_artifact"]["name"] = (
            "container-runtime-fedora-package-evidence-nvidia")
        runtime_image_inputs.validate_selection(root, lock, "nvidia")

        for field, value in (
            ("source_package_plan",
             runtime_image_inputs.EXPECTED_SOURCE_PACKAGE_PLANS["generic"]),
            ("source_image_producer",
             runtime_image_inputs.SOURCE_IMAGE_PRODUCERS["generic"]),
        ):
            changed = copy.deepcopy(lock)
            changed[field] = copy.deepcopy(value)
            with self.subTest(field=field), self.assertRaises(ValueError):
                runtime_image_inputs.validate_selection(root, changed, "nvidia")

    def test_landlock_relay_rejects_cross_variant_repository(self):
        expected = {
            "variant": "nvidia", "nonce": "a" * 32,
            "source_revision": "b" * 40,
            "source_manifest_sha256": "c" * 64,
            "binary_sha256": "d" * 64,
            "image_ref": ("ghcr.io/thirdkeyai/symbiont-os-nvidia@sha256:"
                          + "e" * 64),
            "source_disk": {"filesystem": "ext4", "label": "SYMBIQUAL",
                            "uuid": "12345678-1234-1234-1234-123456789abc"},
        }
        hashes = ("f" * 64, "1" * 64, "2" * 64, "3" * 64)
        self.assertEqual(
            build_bindings(expected, *hashes)["base"]["variant"], "nvidia")
        expected["image_ref"] = (
            "ghcr.io/thirdkeyai/symbiont-os@sha256:" + "e" * 64)
        with self.assertRaises(ValueError):
            build_bindings(expected, *hashes)

    def test_missing_nvidia_plan_and_locks_never_use_generic_files(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            generic_plan = successor_plan_path(root, "generic")
            generic_plan.parent.mkdir(parents=True)
            generic_plan.write_text(json.dumps({"variant": "generic"}) + "\n")
            generic_preflight = preflight_lock_path(root, "generic")
            generic_preflight.parent.mkdir(parents=True, exist_ok=True)
            generic_preflight.write_text("{}\n")
            self.assertIsNone(stage_successor_marker(
                root, root, "f" * 40, "nvidia"))
            with self.assertRaises(FileNotFoundError):
                preflight_lock_path(root, "nvidia").read_bytes()
            with self.assertRaises(FileNotFoundError):
                update_base_lock_path(root, "nvidia").read_bytes()
            with self.assertRaises(FileNotFoundError):
                runtime_candidates_lock_path(root, "nvidia").read_bytes()
            with self.assertRaises(FileNotFoundError):
                runtime_image_lock_path(root, "nvidia").read_bytes()


if __name__ == "__main__":
    unittest.main()
