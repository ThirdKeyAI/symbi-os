"""Acceptance tests for the manual hosted SELinux artifact observation."""
import copy
import hashlib
import json
import os
from pathlib import Path
import subprocess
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

    def test_selected_inputs_keep_every_build_and_release_claim_false(self):
        lock = build.package_inputs.load_lock(ROOT)
        execution = build.load_execution_contract(ROOT)
        self.assertEqual(lock["run"]["id"], 46593079477)
        self.assertTrue(lock["selected"])
        self.assertTrue(lock["rpm_signatures_verified"])
        self.assertTrue(all(lock[name] is False
                            for name in build.package_inputs.FALSE_CLAIMS))
        self.assertTrue(all(
            value is False for value in execution["claims"].values()))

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

    def test_authenticated_base_parses_bounded_command_bytes(self):
        repository = "ghcr.io/secureblue/securecore-main-hardened"
        index = repository + "@sha256:" + "a" * 64
        child_digest = "sha256:" + "b" * 64
        child = repository + "@" + child_digest
        image_id = "sha256:" + "c" * 64
        platform = {"os": "linux", "architecture": "amd64"}
        manifest = {
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.index.v1+json",
            "manifests": [{
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "digest": child_digest,
                "size": 1,
                "platform": platform,
            }],
        }
        inspect = [{"Id": image_id, "RepoDigests": [child]}]

        class BytesResult:
            def __init__(self, value):
                self.value = value
                self.byte_reads = 0

            @property
            def stdout(self):
                raise AssertionError("bounded output was decoded before parsing")

            def stdout_bytes(self):
                self.byte_reads += 1
                return self.value

        manifest_result = BytesResult(json.dumps(manifest).encode("utf-8"))
        inspect_result = BytesResult(json.dumps(inspect).encode("utf-8"))
        images_result = BytesResult((image_id + "\n").encode("ascii"))
        pull_result = mock.Mock()
        runs = [
            (manifest_result, {"name": "manifest"}),
            (pull_result, {"name": "pull"}),
            (inspect_result, {"name": "inspect"}),
            (images_result, {"name": "images"}),
        ]
        selection = {"base": {"index": index, "child": child}}
        with mock.patch.object(hosted, "_run", side_effect=runs), \
                mock.patch.object(hosted.package_inputs, "load_lock",
                                  return_value={}), \
                mock.patch.object(hosted.package_inputs, "build_selection",
                                  return_value=selection), \
                mock.patch.object(hosted.verify_base, "load_candidate",
                                  return_value=(
                                      {}, {"image": index}, Path("key"))), \
                mock.patch.object(hosted.verify_base, "require_candidate_state",
                                  return_value=hosted.verify_base.AUTHENTICATED), \
                mock.patch.object(hosted.verify_base, "load_contract",
                                  return_value=(
                                      {"platform": platform}, Path("contract"),
                                      "d" * 64)), \
                mock.patch(
                    "image.toolchain.bootstrap_cosign.bootstrap",
                    return_value=Path("cosign")), \
                mock.patch.object(hosted.verify_base, "verify_exact",
                                  side_effect=[{"before": True},
                                               {"after": True}]), \
                mock.patch.object(hosted.build,
                                  "_private_storage_observation",
                                  return_value={"verified": True}), \
                mock.patch.object(hosted.build,
                                  "_revalidate_private_engine"):
            result = hosted.prepare_authenticated_base(
                ROOT, Path("/private-store"), Path("/workspace"),
                Path("/evidence"), {}, ["podman"], {})

        self.assertEqual(result["selected_manifest"]["child_digest"],
                         child_digest)
        self.assertEqual(result["image_id"], image_id)
        self.assertEqual(manifest_result.byte_reads, 1)
        self.assertEqual(inspect_result.byte_reads, 1)
        self.assertEqual(images_result.byte_reads, 1)

    def test_hosted_json_parser_keeps_strict_bounded_byte_contract(self):
        self.assertEqual(
            hosted._unique_json(b'{"value": 1}', "fixture"), {"value": 1})
        cases = {
            "text": '{"value": 1}',
            "malformed": b'{"value":',
            "duplicate-key": b'{"value": 1, "value": 2}',
            "non-utf8": b'{"value": "\xff"}',
            "oversized": b" " * (1024 * 1024 + 1),
        }
        for label, raw in cases.items():
            with self.subTest(label=label), self.assertRaisesRegex(
                    ValueError, "malformed hosted fixture output"):
                hosted._unique_json(raw, "fixture")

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

    def test_hosted_failure_retains_only_redacted_command_record_and_cleans(self):
        command_secret = "hosted-argv-secret-798b4"
        stdin_secret = b"hosted-stdin-secret-0efc8"
        stdout_secret = b"hosted-stdout-secret-9e1f7"
        stderr_secret = b"hosted-stderr-secret-ddf29"
        environment_secret = "hosted-environment-secret-b47a1"
        command = ["/usr/bin/fixture", "--token=" + command_secret]
        observed = subprocess.CompletedProcess(
            command, 17, stdout_secret, stderr_secret)
        failure = build._host_command_failure(
            "builder-build", command, stdin_secret, observed,
            "nonzero-exit")
        resources = {
            "memory.current": "4096", "memory.peak": "8192",
            "memory.swap.current": "0", "cpu.stat": "usage_usec 1",
            "memory.events": (
                "low 0\nhigh 0\nmax 1\noom 0\noom_kill 0\n"
                "oom_group_kill 0\n"),
        }
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            evidence = root / hosted.EVIDENCE_RELATIVE
            inputs = root / hosted.INPUT_RELATIVE
            evidence.mkdir(parents=True)
            inputs.mkdir(parents=True)
            (inputs / "candidate.zip").write_bytes(b"fixture")
            (inputs / "run.json").write_text("{}")
            (inputs / "artifact.json").write_text("{}")
            private = root / "private"
            private.mkdir()
            backing = root / "backing.ext4"
            backing.write_bytes(b"fixture")
            storage = {
                "profile": hosted.STORAGE_PROFILE,
                "backing": backing,
                "backing_identity": {"bytes": 7},
                "filesystem_uuid": "fixture-uuid",
                "mountpoint": private,
                "loop": Path("/dev/loop-fixture"),
                "capacity_bytes": 8 * 1024**3,
                "records": {},
            }
            identity = {
                "run_id": "46621806040", "run_attempt": "1",
                "source_commit": "c" * 40, "unit": "fixture",
                "limits": copy.deepcopy(hosted.OUTER_LIMITS),
                "cgroup": root / "cgroup",
            }

            def teardown(selected, _evidence, cleanup_confirmed):
                self.assertIs(selected, storage)
                self.assertTrue(cleanup_confirmed)
                backing.unlink()
                return {"teardown_confirmed": True}

            previous = Path.cwd()
            os.chdir(root)
            try:
                with mock.patch.object(
                        hosted, "_hosted_identity", return_value=identity), \
                        mock.patch.object(
                            hosted.package_inputs, "load_lock",
                            return_value={}), \
                        mock.patch.object(
                            hosted.verify_base, "privatize_mount_namespace",
                            return_value={}), \
                        mock.patch.object(
                            hosted.verify_base, "host_storage_tool_identities",
                            return_value={}), \
                        mock.patch.object(
                            hosted.verify_base, "create_storage",
                            return_value=storage), \
                        mock.patch.object(
                            hosted, "_private_storage_root",
                            return_value=(private, {})), \
                        mock.patch.object(
                            hosted.build, "_prepare_private_engine",
                            return_value={}), \
                        mock.patch.object(
                            hosted.build, "_private_engine_args",
                            return_value=["/usr/bin/podman"]), \
                        mock.patch.object(
                            hosted.build, "_host_environment",
                            return_value={"TOKEN": environment_secret}), \
                        mock.patch.object(
                            hosted.build, "consume_selected_archive",
                            return_value={}), \
                        mock.patch.object(
                            hosted, "prepare_authenticated_base",
                            return_value={}), \
                        mock.patch.object(
                            hosted.build, "run_two_pass_build",
                            side_effect=build.HostCommandFailure(failure)), \
                        mock.patch.object(
                            hosted.verify_base, "cleanup_private_store",
                            return_value={"passed": True}), \
                        mock.patch.object(
                            hosted.verify_base, "teardown_storage",
                            side_effect=teardown), \
                        mock.patch.object(
                            hosted, "_limit_observation",
                            return_value=copy.deepcopy(hosted.OUTER_LIMITS)), \
                        mock.patch.object(
                            hosted, "_resource_observation",
                            return_value=resources):
                    with self.assertRaises(build.HostCommandFailure):
                        hosted.run_hosted(root)
            finally:
                os.chdir(previous)

            result = json.loads((evidence / "result.json").read_text())
            self.assertEqual(result["failure"], failure)
            self.assertTrue(result["private_engine_cleanup_confirmed"])
            self.assertTrue(result["storage_teardown_confirmed"])
            self.assertTrue(result["backing_absent"])
            self.assertTrue(all(result[name] is False
                                for name in hosted.FAILURE_CLAIMS))
            serialized = json.dumps(result, sort_keys=True)
            for secret in (command_secret, stdin_secret.decode(),
                           stdout_secret.decode(), stderr_secret.decode(),
                           environment_secret):
                self.assertNotIn(secret, serialized)


if __name__ == "__main__":
    unittest.main()
