"""Candidate requirements and non-consumable SELinux payload-byte contracts."""
import copy
import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest

from image.atomic.selinux import artifact
from image.atomic.selinux import build_artifact
from image.atomic.selinux.policy import INSTALL_TRANSITION_INVENTORY
from image.tests import headless_selinux_historical as historical


SOURCE_PATHS = (
    "image/atomic/selinux/artifact.py",
    "image/atomic/selinux/build_artifact.py",
    "image/atomic/selinux/policy.py",
    "image/atomic/selinux/symbi-atomic-update.c",
    "image/atomic/selinux/symbi-bootc-transition.c",
    "image/atomic/selinux/symbi_atomic_update.fc",
    "image/atomic/selinux/symbi_atomic_update.te",
)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def expected_policy_contract():
    return {
        "schema": 2,
        "policy": "symbi_atomic_update",
        "install_transition_inventory": copy.deepcopy(
            INSTALL_TRANSITION_INVENTORY),
        "required": {
            "controller_interpreter_execute": True,
            "controller_interpreter_execute_no_trans": True,
            "init_entrypoint": True,
            "init_transition": True,
            "bridge_entrypoint": True,
            "bridge_transition": True,
            "bridge_type_transition": True,
            "install_sigchld": True,
        },
        "forbidden": {
            "controller_generic_bin_execute": False,
            "shared_install_type_transition": False,
            "generic_install_transition": False,
            "controller_forbidden_process_permissions": False,
            "controller_policy_load": False,
            "controller_enforcing_change": False,
        },
    }


class HeadlessSelinuxArtifactTests(unittest.TestCase):
    def fixture(self, root):
        source_hashes = {}
        for index, name in enumerate(SOURCE_PATHS):
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(f"reviewed source {index}\n".encode())
            source_hashes[name] = sha(path.read_bytes())
        outputs = {
            "symbi-atomic-update": (b"\x7fELF update fixture\n", 0o755),
            "symbi-atomic-python3": (
                b"\x7fELF interpreter fixture\n", 0o755),
            "symbi-bootc-transition": (b"\x7fELF bridge fixture\n", 0o755),
            "symbi_atomic_update.pp": (b"compiled policy fixture\n", 0o644),
        }
        passes = []
        for name in ("pass-a", "pass-b"):
            directory = root / name
            directory.mkdir()
            for filename, (data, mode) in outputs.items():
                path = directory / filename
                path.write_bytes(data)
                path.chmod(mode)
            passes.append(directory)
        repository = "ghcr.io/secureblue/securecore-main-hardened@sha256:"
        selection = {
            "schema": 1,
            "profile": "headless-selinux-build-selection",
            "base": {
                "index": repository + "1" * 64,
                "child": repository + "2" * 64,
                "rpm_inventory": {"count": 692, "sha256": "3" * 64},
            },
            "rpm_lock_sha256": "4" * 64,
            "source_sha256": source_hashes,
            "build": {
                "uid": 10001,
                "gid": 10001,
                "passes": 2,
                "network": "none",
                "umask": "0077",
                "limits": {
                    "memory.max": "1073741824",
                    "memory.swap.max": "0",
                    "cpu.max": "100000 100000",
                    "pids.max": "64",
                },
                "environment": {
                    "HOME": "/nonexistent",
                    "LANG": "C.UTF-8",
                    "LC_ALL": "C.UTF-8",
                    "PATH": "/usr/sbin:/usr/bin:/sbin:/bin",
                    "SOURCE_DATE_EPOCH": "0",
                    "TZ": "UTC",
                },
                "input_mount": {
                    "path": "/inputs/selinux",
                    "read_only": True,
                },
                "working_directories": ["/work/pass-a", "/work/pass-b"],
                "commands": {
                    "stage_policy_sources": build_artifact.STAGE_COMMANDS,
                    "interpreter": build_artifact.INTERPRETER_COMMAND,
                    "entrypoint": build_artifact.compile_command(
                        "symbi-atomic-update", "symbi-atomic-update.c"),
                    "bridge": build_artifact.compile_command(
                        "symbi-bootc-transition", "symbi-bootc-transition.c"),
                    "policy": build_artifact.POLICY_COMMAND,
                    "normalize": build_artifact.NORMALIZE_COMMANDS,
                },
            },
            "tool_nevras": {
                "checkpolicy": "checkpolicy-3.11-2.fc45.x86_64",
                "gcc": "gcc-15.2.1-1.fc45.x86_64",
                "make": "make-1:4.4.1-13.fc45.x86_64",
                "policycoreutils-devel":
                    "policycoreutils-devel-3.11-2.fc45.x86_64",
                "selinux-policy-devel":
                    "selinux-policy-devel-45.24-1.fc45.noarch",
            },
            "os_qualified": False,
        }
        return selection, passes

    def test_two_candidate_directories_produce_one_nonconsumable_manifest(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            selection, passes = self.fixture(root)
            manifest = build_artifact.make_candidate_manifest(
                passes[0], passes[1], selection,
                expected_policy_contract(), root=root)
            self.assertEqual(manifest["selection"], selection)
            self.assertEqual(manifest["byte_comparison"], {
                "directories": 2, "byte_identical": True,
                "independent_builds_verified": False})
            self.assertEqual(manifest["status"], "candidate-bytes-only")
            self.assertIs(manifest["consumable"], False)
            self.assertIs(manifest["os_qualified"], False)
            self.assertEqual(set(manifest["artifacts"]), {
                "symbi-atomic-update", "symbi-atomic-python3",
                "symbi-bootc-transition",
                "symbi_atomic_update.pp"})
            self.assertEqual(
                manifest["artifacts"]["symbi-atomic-update"]["mode"], "0755")
            self.assertEqual(
                artifact.validate_manifest(manifest, root=root,
                                           selection=selection), manifest)
            with self.assertRaisesRegex(ValueError, "not distinct"):
                build_artifact.compare_candidate_payloads(passes[0], passes[0])

    def test_committed_requirements_bind_exact_base_and_sources(self):
        root = Path(__file__).resolve().parents[2]
        path = root / "image/headless/selinux-build-requirements.json"
        raw = path.read_bytes()
        requirements = artifact.unique_json(raw)
        self.assertEqual(raw, artifact.canonical_bytes(requirements))
        self.assertEqual(
            requirements["source_sha256"][str(historical.LAUNCHER_PATH)],
            historical.CURRENT_LAUNCHER_SHA256)
        self.assertEqual(
            historical.digest(root / historical.LAUNCHER_PATH),
            historical.CURRENT_LAUNCHER_SHA256)
        self.assertEqual(
            artifact.validate_requirements(requirements, root=root),
            requirements)
        repository = "ghcr.io/secureblue/securecore-main-hardened@sha256:"
        self.assertEqual(
            requirements["base"],
            {"index": repository +
                "38214cd70e29fcf865fb39adf97501ac1c7c29617843333152252815091f76b7",
             "child": repository +
                "d5cef9d4a169c069a2effb58d82153b9015f229cb263012bdb8c472783d2a4a3",
             "rpm_inventory": {
                 "count": 692,
                 "sha256":
                    "e0383c1c154202d6d0f2aa24dbe311a2909729423741c0d6ec751873051de8e9"}})
        self.assertEqual(requirements["packages"], ["gcc"])
        self.assertIs(requirements["os_qualified"], False)
        for field, replacement in (
                ("packages", ["gcc", "clang"]),
                ("inherited_removal_nevras", []),
                ("primary_forbidden_paths", []),
                ("os_qualified", True)):
            changed = copy.deepcopy(requirements)
            changed[field] = replacement
            with self.subTest(field=field), self.assertRaises(ValueError):
                artifact.validate_requirements(changed, root=root)

    def test_candidate_comparison_and_expected_boundary_fail_closed(self):
        mutations = (
            ("changed-byte", lambda root, selection, passes:
                (passes[1] / "symbi-atomic-update").write_bytes(b"changed")),
            ("changed-mode", lambda root, selection, passes:
                (passes[1] / "symbi-bootc-transition").chmod(0o775)),
            ("extra-output", lambda root, selection, passes:
                (passes[0] / "unexpected").write_bytes(b"extra")),
            ("linked-output", self.link_output),
            ("root-build", lambda root, selection, passes:
                selection["build"].__setitem__("uid", 0)),
            ("network", lambda root, selection, passes:
                selection["build"].__setitem__("network", "host")),
            ("swap", lambda root, selection, passes:
                selection["build"]["limits"].__setitem__(
                    "memory.swap.max", "1073741824")),
            ("source", lambda root, selection, passes:
                selection["source_sha256"].__setitem__(
                    SOURCE_PATHS[0], "0" * 64)),
            ("qualified", lambda root, selection, passes:
                selection.__setitem__("os_qualified", True)),
        )
        for name, mutate in mutations:
            with self.subTest(name=name), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                selection, passes = self.fixture(root)
                mutate(root, selection, passes)
                with self.assertRaises((OSError, ValueError)):
                    build_artifact.make_candidate_manifest(
                        passes[0], passes[1], selection,
                        expected_policy_contract(), root=root)

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            selection, passes = self.fixture(root)
            policy = expected_policy_contract()
            policy["forbidden"]["controller_policy_load"] = True
            with self.assertRaises(ValueError):
                build_artifact.make_candidate_manifest(
                    passes[0], passes[1], selection, policy, root=root)

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            selection, passes = self.fixture(root)
            manifest = build_artifact.make_candidate_manifest(
                passes[0], passes[1], selection,
                expected_policy_contract(), root=root)
            changed = copy.deepcopy(manifest)
            changed["selection"]["base"]["child"] = (
                "ghcr.io/secureblue/securecore-main-hardened@sha256:" +
                "9" * 64)
            with self.assertRaises(ValueError):
                artifact.validate_manifest(
                    changed, root=root, selection=selection)

    @staticmethod
    def link_output(root, selection, passes):
        path = passes[1] / "symbi-atomic-update"
        path.unlink()
        path.symlink_to(passes[0] / "symbi-atomic-update")

    def test_payload_validation_rejects_tampering_and_ambiguous_inventory(self):
        for name in ("tampered", "missing", "extra", "linked",
                     "linked-manifest", "manifest-extra"):
            with self.subTest(name=name), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                selection, passes = self.fixture(root)
                manifest = build_artifact.make_candidate_manifest(
                    passes[0], passes[1], selection,
                    expected_policy_contract(), root=root)
                payload = root / "payload"
                payload.mkdir()
                for source in passes[0].iterdir():
                    target = payload / source.name
                    target.write_bytes(source.read_bytes())
                    target.chmod(source.stat().st_mode & 0o777)
                manifest_path = payload / "manifest.json"
                manifest_path.write_bytes(artifact.canonical_bytes(manifest))
                manifest_path.chmod(0o644)
                self.assertEqual(
                    artifact.validate_candidate_payload(
                        payload, root=root, selection=selection),
                    manifest)
                if name == "tampered":
                    (payload / "symbi_atomic_update.pp").write_bytes(b"changed")
                elif name == "missing":
                    (payload / "symbi-bootc-transition").unlink()
                elif name == "extra":
                    (payload / "extra").write_bytes(b"extra")
                elif name == "linked":
                    target = payload / "symbi-atomic-update"
                    target.unlink()
                    target.symlink_to(passes[0] / target.name)
                elif name == "linked-manifest":
                    target = payload / "manifest.json"
                    source = root / "outside-manifest.json"
                    source.write_bytes(target.read_bytes())
                    target.unlink()
                    target.symlink_to(source)
                else:
                    manifest["unexpected"] = False
                    (payload / "manifest.json").write_text(json.dumps(manifest))
                with self.assertRaises((OSError, ValueError)):
                    artifact.validate_candidate_payload(
                        payload, root=root, selection=selection)


if __name__ == "__main__":
    unittest.main()
