"""Acceptance tests for the manual hosted SELinux artifact observation."""
import copy
import hashlib
from pathlib import Path
import tempfile
import unittest
from unittest import mock

import yaml

from image.headless import selinux_artifact_build as build
from image.headless import selinux_artifact_hosted as hosted
from image.headless import verify_base
from image.tests import headless_selinux_historical as historical


ROOT = Path(__file__).resolve().parents[2]


class HeadlessSelinuxHostedTests(unittest.TestCase):
    def payload(self, workspace):
        values = {
            "symbi-atomic-update": (b"\x7fELF hosted update\n", 0o755),
            "symbi-atomic-python3": (
                b"\x7fELF hosted interpreter\n", 0o755),
            "symbi-bootc-transition": (
                b"\x7fELF hosted transition\n", 0o755),
            "symbi_atomic_update.pp": (b"hosted policy\n", 0o644),
        }
        expected = {}
        for pass_name in build.PASS_NAMES:
            payload = workspace / pass_name / "payload"
            payload.mkdir(parents=True)
            for name, (raw, mode) in values.items():
                path = payload / name
                path.write_bytes(raw)
                path.chmod(mode)
                expected[name] = {
                    "bytes": len(raw),
                    "sha256": hashlib.sha256(raw).hexdigest(),
                    "mode": format(mode, "04o"),
                }
            payload.chmod(0o555)
        return expected

    def manifest(self, expected):
        return {
            "profile": build.BUILD_PROFILE,
            "status": "verified-offline-build-candidate",
            "scope": build.BUILD_SCOPE,
            "host_execution": {"verified": True},
            "artifacts": expected,
            "byte_comparison": {
                "directories": 2, "byte_identical": True,
                "independent_builds_verified": True,
            },
            "selected": False, "consumable": False,
            "os_qualified": False, "release_qualified": False,
            "semantic_comparison": {
                "modules": 2, "identical": True,
                "contract_verified": True,
            },
        }

    def test_workflow_is_manual_read_only_and_retains_unselected_outputs(self):
        path = ROOT / ".github/workflows/headless-selinux-artifact.yml"
        document = yaml.safe_load(path.read_text())
        self.assertEqual(set(document[True]), {"workflow_dispatch"})
        self.assertEqual(document["permissions"], {
            "contents": "read", "actions": "read"})
        self.assertEqual(document["concurrency"], {
            "group": "headless-selinux-artifact-${{ github.ref }}",
            "cancel-in-progress": False,
        })
        job = document["jobs"]["build"]
        self.assertEqual(job["runs-on"], "ubuntu-24.04")
        self.assertEqual(job["timeout-minutes"], 55)
        self.assertNotIn("permissions", job)
        steps = job["steps"]
        self.assertIn(
            "actions/checkout@34e114876b0b11c390a56381ad16ebd13914f8d5",
            steps[0]["uses"])
        self.assertEqual(steps[0]["with"], {"persist-credentials": False})
        download = steps[1]["run"]
        self.assertLess(
            download.index("selinux_package_inputs.load_lock(Path.cwd())"),
            download.index("gh api"))
        for value in (
                "actions/runs/${selected[1]}/attempts/${selected[2]}",
                "actions/artifacts/${selected[3]}",
                "sha256sum --check --strict"):
            self.assertIn(value, download)
        self.assertEqual(
            steps[2]["run"],
            "bash scripts/check-headless-selinux-artifact.sh")
        uploads = [step for step in steps
                   if str(step.get("uses", "")).startswith(
                       "actions/upload-artifact@")]
        self.assertEqual(len(uploads), 2)
        self.assertEqual(uploads[0]["if"], "always()")
        self.assertEqual(uploads[1]["if"], "success()")
        self.assertIn("unselected", uploads[1]["name"].lower())
        self.assertEqual(
            uploads[1]["with"]["name"],
            "headless-selinux-artifact-candidates")

    def test_pending_discovery_precedes_storage_and_archive_consumption(self):
        identity = {
            "source_commit": "a" * 40,
            "run_id": "1", "run_attempt": "1",
            "limits": copy.deepcopy(hosted.OUTER_LIMITS),
            "cgroup": Path("/unreachable"),
        }
        with mock.patch.object(
                hosted, "_hosted_identity", return_value=identity), \
                mock.patch.object(
                    verify_base, "privatize_mount_namespace") as namespace, \
                mock.patch.object(
                    verify_base, "host_storage_tool_identities") as tools, \
                mock.patch.object(
                    verify_base, "create_storage") as storage, \
                mock.patch.object(
                    build, "consume_selected_archive") as consume:
            with self.assertRaises(ValueError) as caught:
                hosted.run_hosted(ROOT)
        self.assertEqual(
            str(caught.exception),
            "headless SELinux RPM selection is pending discovery and review")
        namespace.assert_not_called()
        tools.assert_not_called()
        storage.assert_not_called()
        consume.assert_not_called()

    def test_wrapper_has_one_cpu_zero_swap_private_mount_and_cleanup_audit(self):
        script = (
            ROOT / "scripts/check-headless-selinux-artifact.sh").read_text()
        for value in (
                "GITHUB_EVENT_NAME:-}", "workflow_dispatch",
                "MemoryMax=4G", "MemorySwapMax=0", "CPUQuota=100%",
                "TasksMax=256", "DelegateSubgroup=supervisor",
                "PrivateMounts=yes", "UMask=0077", "RuntimeMaxSec=45min",
                "MemoryMax=256M", "CPUQuota=50%", "RuntimeMaxSec=3min",
                "--post-unit-cleanup"):
            self.assertIn(value, script)
        self.assertNotIn("--privileged", script)
        self.assertNotIn("MemorySwapMax=4G", script)

    def test_storage_profiles_are_closed_and_do_not_alias(self):
        self.assertEqual(set(verify_base.STORAGE_PROFILES), {
            "headless-base", "headless-selinux-artifact"})
        base = verify_base.STORAGE_PROFILES["headless-base"]
        artifact = verify_base.STORAGE_PROFILES[
            "headless-selinux-artifact"]
        self.assertNotEqual(base["backing"], artifact["backing"])
        self.assertNotEqual(base["mount_prefix"], artifact["mount_prefix"])
        self.assertNotEqual(base["label"], artifact["label"])

    def test_offline_engine_uses_exact_verified_storage_mount(self):
        with tempfile.TemporaryDirectory() as directory:
            mountpoint = Path(directory).absolute()
            mountpoint.chmod(0o755)
            class Filesystem:
                f_frsize = 4096
                f_blocks = (8 * 1024**3) // f_frsize
                f_bavail = (7 * 1024**3) // f_frsize

            with mock.patch.object(
                    build.os.path, "ismount", return_value=True), \
                    mock.patch.object(
                        build.os, "fstatvfs", return_value=Filesystem()):
                selected, result = hosted._private_storage_root(
                    {"mountpoint": mountpoint},
                    build._private_storage_observation)
            self.assertEqual(selected, mountpoint)
            self.assertEqual(result["path"], str(mountpoint))
            self.assertEqual(result["capacity_bytes"], 8 * 1024**3)
            self.assertEqual(result["free_bytes"], 7 * 1024**3)
            self.assertEqual(mountpoint.stat().st_mode & 0o777, 0o700)

            with self.assertRaisesRegex(
                    ValueError, "storage observation changed"):
                hosted._private_storage_root(
                    {"mountpoint": mountpoint},
                    lambda _path: {
                        "path": str(mountpoint / "artifact-store")})

        for storage in ({}, {"mountpoint": Path("relative")},
                        {"mountpoint": str(Path("/run/store"))}):
            with self.subTest(storage=storage), self.assertRaisesRegex(
                    ValueError, "storage mountpoint is malformed"):
                hosted._private_storage_root(storage, self.fail)

    def test_candidate_publication_keeps_both_passes_and_false_claims(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            workspace = root / "workspace"
            workspace.mkdir()
            expected = self.payload(workspace)
            manifest = self.manifest(expected)
            record = hosted.publish_candidates(
                workspace, root / "candidates", manifest)
            self.assertEqual(record["passes"], ["pass-a", "pass-b"])
            self.assertIs(record["selected"], False)
            self.assertIs(record["consumable"], False)
            for pass_name in build.PASS_NAMES:
                descriptor = build._open_directory(
                    (root / "candidates" / pass_name).absolute())
                try:
                    self.assertEqual(
                        build._artifact_identities_at(descriptor), expected)
                finally:
                    import os
                    os.close(descriptor)
            self.assertTrue(
                (root / "candidates/candidate-manifest.json").is_file())

        for field in ("selected", "consumable", "os_qualified",
                      "release_qualified"):
            with self.subTest(field=field), \
                    tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                workspace = root / "workspace"
                workspace.mkdir()
                manifest = self.manifest(self.payload(workspace))
                manifest[field] = True
                with self.assertRaises(ValueError):
                    hosted.publish_candidates(
                        workspace, root / "candidates", manifest)

        for label, mutate in (
                ("unverified-host", lambda value:
                 value["host_execution"].__setitem__("verified", False)),
                ("changed-semantics", lambda value:
                 value["semantic_comparison"].__setitem__(
                     "contract_verified", False))):
            with self.subTest(label=label), \
                    tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                workspace = root / "workspace"
                workspace.mkdir()
                manifest = self.manifest(self.payload(workspace))
                mutate(manifest)
                with self.assertRaises(ValueError):
                    hosted.publish_candidates(
                        workspace, root / "candidates", manifest)

    def test_final_gate_rejects_each_missing_proof_and_claim_widening(self):
        result = {
            "limits": copy.deepcopy(hosted.OUTER_LIMITS),
            "limits_final": copy.deepcopy(hosted.OUTER_LIMITS),
            "base_signature_verified": True,
            "package_input_authenticated": True,
            "build_executed": True, "artifacts_produced": True,
            "candidates_retained": True,
            "private_engine_cleanup_confirmed": True,
            "storage_teardown_confirmed": True, "backing_absent": True,
            "selected": False, "consumable": False,
            "compatibility_verified": False, "os_qualified": False,
            "release_qualified": False,
        }
        resources = {
            "memory.current": "4096", "memory.peak": "8192",
            "memory.swap.current": "0",
            "cpu.stat": "usage_usec 1",
            "memory.events": (
                "low 0\nhigh 0\nmax 17\noom 0\noom_kill 0\n"
                "oom_group_kill 0\n"),
        }
        self.assertTrue(hosted.final_gate(result, resources))
        for field in (
                "base_signature_verified", "package_input_authenticated",
                "build_executed", "artifacts_produced",
                "candidates_retained", "private_engine_cleanup_confirmed",
                "storage_teardown_confirmed", "backing_absent"):
            changed = copy.deepcopy(result)
            changed[field] = False
            with self.subTest(field=field):
                self.assertFalse(hosted.final_gate(changed, resources))
        for field in ("selected", "consumable", "compatibility_verified",
                      "os_qualified", "release_qualified"):
            changed = copy.deepcopy(result)
            changed[field] = True
            with self.subTest(field=field):
                self.assertFalse(hosted.final_gate(changed, resources))
        swapped = copy.deepcopy(resources)
        swapped["memory.swap.current"] = "1"
        self.assertFalse(hosted.final_gate(result, swapped))
        oom = copy.deepcopy(resources)
        oom["memory.events"] = oom["memory.events"].replace(
            "oom_kill 0", "oom_kill 1")
        self.assertFalse(hosted.final_gate(result, oom))
        for field in ("failure", "cleanup_failure"):
            changed = copy.deepcopy(result)
            changed[field] = "fixture failure"
            with self.subTest(field=field):
                self.assertFalse(hosted.final_gate(changed, resources))
        changed = copy.deepcopy(result)
        changed["limits_final"]["memory.swap.max"] = "1"
        self.assertFalse(hosted.final_gate(changed, resources))


if __name__ == "__main__":
    unittest.main()
