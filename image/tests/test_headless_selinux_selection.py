"""Fail-closed tests for selected headless SELinux artifact consumption."""
import copy
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
import zipfile

from image.atomic.selinux import artifact
from image.atomic.selinux import prebuilt
from image.atomic.selinux.policy import (
    FORBIDDEN_EXPANSION, INSTALL_TRANSITION_INVENTORY, REQUIRED_EXPANSION)
from image.headless import selinux_artifact_build as build
from image.headless import selinux_artifact_selection as selection
from image.headless import selinux_package_inputs
from image.tests import headless_selinux_historical as historical


ROOT = Path(__file__).resolve().parents[2]


def semantics():
    return {
        "schema": 2,
        "policy": "symbi_atomic_update",
        "install_transition_inventory": copy.deepcopy(
            INSTALL_TRANSITION_INVENTORY),
        "required": copy.deepcopy(REQUIRED_EXPANSION),
        "forbidden": copy.deepcopy(FORBIDDEN_EXPANSION),
    }


class SelectedArtifactFixture:
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.repository, self.rpm_lock, self.build_selection = (
            historical.materialize_current_state(
                Path(self.temporary.name) / "repository", ROOT))
        self.artifact_values = {
            "symbi-atomic-update": b"\x7fELF selected update\n",
            "symbi-atomic-python3": b"\x7fELF selected interpreter\n",
            "symbi-bootc-transition": b"\x7fELF selected bridge\n",
            "symbi_atomic_update.pp": b"selected policy module\n",
        }
        self.artifacts = {
            name: {"bytes": len(raw),
                   "sha256": hashlib.sha256(raw).hexdigest(),
                   "mode": format(artifact.ARTIFACTS[name][0], "04o")}
            for name, raw in self.artifact_values.items()}
        self.selection_sha256 = hashlib.sha256(
            artifact.canonical_bytes(self.build_selection)).hexdigest()
        claims = {
            "build_executed": True, "artifacts_produced": True,
            "selected": False, "consumable": False,
            "os_qualified": False, "release_qualified": False,
        }
        self.manifest = {
            "schema": 1,
            "profile": "headless-selinux-offline-build-candidate",
            "selection_sha256": self.selection_sha256,
            "selection": self.build_selection,
            "package_input": {},
            "passes": [{
                "pass": pass_name,
                "selection_sha256": self.selection_sha256,
                "artifacts": copy.deepcopy(self.artifacts),
                "expanded_policy": semantics(),
                "claims": copy.deepcopy(claims),
            } for pass_name in ("pass-a", "pass-b")],
            "host_execution": {"verified": True},
            "artifacts": copy.deepcopy(self.artifacts),
            "byte_comparison": {
                "directories": 2, "byte_identical": True,
                "independent_builds_verified": True,
            },
            "semantic_comparison": {
                "modules": 2, "identical": True,
                "contract_verified": True,
            },
            "payload_boundary": {},
            "status": "verified-offline-build-candidate",
            "selected": False, "consumable": False,
            "os_qualified": False, "release_qualified": False,
            "scope": (
                "Two independent offline build observations with exact "
                "payload and expanded policy comparison; no selected output, "
                "image, OS or release qualification"),
        }
        self.manifest_raw = selection.canonical_bytes(self.manifest)
        def exact_fixture_manifest(value, *, root):
            if value != self.manifest:
                raise ValueError("fixture consumer manifest changed")
            return copy.deepcopy(value)

        validator = mock.patch.object(
            selection.artifact_build, "validate_consumer_manifest",
            side_effect=exact_fixture_manifest)
        self.exact_manifest_validator = validator.start()
        self.addCleanup(validator.stop)
        self.archive = Path(self.temporary.name) / "candidate.zip"
        self.write_archive(self.archive)
        self.lock = self.make_lock(self.archive)
        self.write_lock(self.lock)

    def write_archive(self, path, *, extra=None, duplicate=None):
        with zipfile.ZipFile(path, "w", zipfile.ZIP_STORED) as bundle:
            bundle.writestr("candidate-manifest.json", self.manifest_raw)
            for pass_name in ("pass-a", "pass-b"):
                for name, raw in self.artifact_values.items():
                    bundle.writestr(pass_name + "/" + name, raw)
            if extra is not None:
                bundle.writestr(extra, b"unexpected\n")
            if duplicate is not None:
                with self.assertWarns(UserWarning):
                    bundle.writestr(duplicate, b"duplicate\n")

    def replace_artifact(self, name, raw):
        self.artifact_values[name] = raw
        identity = {
            "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "mode": format(artifact.ARTIFACTS[name][0], "04o"),
        }
        self.artifacts[name] = identity
        self.manifest["artifacts"][name] = copy.deepcopy(identity)
        for row in self.manifest["passes"]:
            row["artifacts"][name] = copy.deepcopy(identity)
        self.manifest_raw = selection.canonical_bytes(self.manifest)
        self.write_archive(self.archive)
        self.lock = self.make_lock(self.archive)
        self.write_lock(self.lock)

    def input_binding(self, relative):
        return {"path": str(relative), "sha256": hashlib.sha256(
            (self.repository / relative).read_bytes()).hexdigest()}

    def make_lock(self, archive):
        return {
            "schema": 1,
            "profile": selection.PROFILE,
            "state": "selected",
            "scope": selection.SELECTED_SCOPE,
            "inputs": {
                "execution_contract": self.input_binding(
                    "image/headless/selinux-artifact-build.json"),
                "requirements": self.input_binding(
                    "image/headless/selinux-build-requirements.json"),
                "rpm_lock": self.input_binding(
                    "image/headless/selinux-build-rpms.lock.json"),
            },
            "selection": {
                "source": {
                    "repository": "ThirdKeyAI/symbi-os",
                    "workflow":
                    ".github/workflows/headless-selinux-artifact.yml",
                    "run": {"id": 123, "attempt": 1,
                            "head_sha": "a" * 40,
                            "event": "workflow_dispatch",
                            "conclusion": "success"},
                    "artifact": {
                        "id": 456,
                        "name": "headless-selinux-artifact-candidates",
                        "bytes": archive.stat().st_size,
                        "sha256": hashlib.sha256(
                            archive.read_bytes()).hexdigest(),
                        "expires_at": "2026-12-15T00:00:00Z",
                    },
                },
                "source_sha256": copy.deepcopy(
                    self.build_selection["source_sha256"]),
                "candidate_manifest_sha256": hashlib.sha256(
                    self.manifest_raw).hexdigest(),
                "candidate_selection_sha256": self.selection_sha256,
                "selected_pass": "pass-a",
                "artifacts": copy.deepcopy(self.artifacts),
                "expected_policy_contract": semantics(),
            },
            "claims": copy.deepcopy(selection.SELECTED_CLAIMS),
        }

    def write_lock(self, value):
        path = self.repository / selection.LOCK_PATH
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(value, sort_keys=True, indent=2) + "\n")


class HeadlessSelectionTests(SelectedArtifactFixture, unittest.TestCase):
    def test_committed_output_pending_state_precedes_archive_and_output_access(self):
        execution = build.load_execution_contract(ROOT)
        self.assertIsNotNone(execution["inputs"]["selection_sha256"])
        self.assertTrue(all(
            value is False for value in execution["claims"].values()))
        self.assertEqual(selection.load_lock(ROOT)["state"],
                         "pending-selection")
        output = Path(self.temporary.name) / "must-not-exist"
        with mock.patch.object(selection, "_read_archive") as read, \
                mock.patch.object(selection, "_stage_output") as stage:
            with self.assertRaisesRegex(
                    ValueError, "pending hosted evidence and review"):
                selection.stage_selected_archive(
                    ROOT, Path(self.temporary.name) / "absent.zip", output)
        read.assert_not_called()
        stage.assert_not_called()
        self.assertFalse(output.exists())

    def test_selected_archive_stages_only_bound_payload_and_contract(self):
        output = Path(self.temporary.name) / "staged"
        contract = selection.stage_selected_archive(
            self.repository, self.archive, output)
        self.assertEqual(set(path.name for path in output.iterdir()),
                         {*artifact.ARTIFACTS, "install-contract.json"})
        self.assertEqual(stat.S_IMODE(output.stat().st_mode), 0o555)
        lock_sha256 = hashlib.sha256(
            (self.repository / selection.LOCK_PATH).read_bytes()).hexdigest()
        self.assertEqual(contract["selection_lock_sha256"], lock_sha256)
        contract_sha256 = hashlib.sha256(
            selection.canonical_bytes(contract)).hexdigest()
        with prebuilt.open_bundle(
                output, release_profile="headless",
                selection_lock_sha256=lock_sha256,
                install_contract_sha256=contract_sha256,
                expected_uid=os.getuid(), expected_gid=os.getgid()) as bundle:
            self.assertEqual(bundle.contract, contract)
            self.assertEqual(set(bundle.files), set(artifact.ARTIFACTS))
        checked_lock, checked_contract_sha256 = (
            selection.validate_staged_output(self.repository, output))
        self.assertEqual(checked_lock, self.lock)
        self.assertEqual(checked_contract_sha256, contract_sha256)

    def test_interpreter_larger_than_manifest_limit_is_accepted(self):
        value = b"\x7fELF" + b"i" * (selection.MAX_MANIFEST_BYTES + 17)
        self.replace_artifact("symbi-atomic-python3", value)
        output = Path(self.temporary.name) / "large-interpreter"
        selection.stage_selected_archive(
            self.repository, self.archive, output)
        self.assertEqual(
            (output / "symbi-atomic-python3").read_bytes(), value)
        self.assertEqual(
            selection.MAX_PAYLOAD_BYTES,
            sum(limit for _mode, limit, _elf in artifact.ARTIFACTS.values()))

    def test_archive_symlink_hardlink_mutation_and_inventory_fail_closed(self):
        for name, prepare, expression in (
                ("symlink", lambda path: path.symlink_to(self.archive),
                 "controls changed"),
                ("hardlink", lambda path: os.link(self.archive, path),
                 "controls changed")):
            candidate = Path(self.temporary.name) / (name + ".zip")
            prepare(candidate)
            changed = self.make_lock(candidate)
            self.write_lock(changed)
            with self.subTest(name=name), self.assertRaises(
                    (OSError, ValueError)):
                selection.stage_selected_archive(
                    self.repository, candidate,
                    Path(self.temporary.name) / (name + "-output"))
            candidate.unlink()

        for name, kwargs in (
                ("extra", {"extra": "unexpected"}),
                ("duplicate", {"duplicate":
                               "pass-a/symbi_atomic_update.pp"})):
            candidate = Path(self.temporary.name) / (name + ".zip")
            self.write_archive(candidate, **kwargs)
            self.write_lock(self.make_lock(candidate))
            output = Path(self.temporary.name) / (name + "-output")
            with self.subTest(name=name), self.assertRaisesRegex(
                    ValueError, "inventory changed"):
                selection.stage_selected_archive(
                    self.repository, candidate, output)
            self.assertFalse(output.exists())

        changed = Path(self.temporary.name) / "changed.zip"
        shutil.copy2(self.archive, changed)
        changed.write_bytes(changed.read_bytes() + b"changed")
        self.write_lock(self.lock)
        with self.assertRaisesRegex(ValueError, "controls changed"):
            selection.stage_selected_archive(
                self.repository, changed,
                Path(self.temporary.name) / "changed-output")

    def test_staged_contract_cannot_self_assert_the_selected_lock(self):
        output = Path(self.temporary.name) / "forged-contract"
        selection.stage_selected_archive(
            self.repository, self.archive, output)
        contract_path = output / "install-contract.json"
        contract = json.loads(contract_path.read_text())
        source_path = next(iter(contract["source_sha256"]))
        contract["source_sha256"][source_path] = "f" * 64
        output.chmod(0o755)
        contract_path.chmod(0o644)
        contract_path.write_bytes(selection.canonical_bytes(contract))
        contract_path.chmod(0o444)
        output.chmod(0o555)
        with self.assertRaisesRegex(ValueError, "controls changed"):
            selection.validate_staged_output(self.repository, output)

    def test_candidate_claim_policy_payload_and_lock_mutations_fail(self):
        mutations = (
            ("consumable", lambda value: value.__setitem__("consumable", True)),
            ("host", lambda value:
             value["host_execution"].__setitem__("verified", False)),
            ("semantic", lambda value:
             value["passes"][0]["expanded_policy"]["required"].__setitem__(
                 "bridge_transition", False)),
        )
        for name, mutate in mutations:
            changed_manifest = copy.deepcopy(self.manifest)
            mutate(changed_manifest)
            self.manifest_raw = selection.canonical_bytes(changed_manifest)
            candidate = Path(self.temporary.name) / (name + ".zip")
            self.write_archive(candidate)
            changed_lock = self.make_lock(candidate)
            changed_lock["selection"]["candidate_manifest_sha256"] = (
                hashlib.sha256(self.manifest_raw).hexdigest())
            self.write_lock(changed_lock)
            with self.subTest(name=name), self.assertRaises(ValueError):
                selection.stage_selected_archive(
                    self.repository, candidate,
                    Path(self.temporary.name) / (name + "-output"))
            self.manifest = copy.deepcopy(self.manifest)

        changed_lock = copy.deepcopy(self.lock)
        changed_lock["unexpected"] = True
        self.write_lock(changed_lock)
        with self.assertRaisesRegex(ValueError, "fields changed"):
            selection.stage_selected_archive(
                self.repository, self.archive,
                Path(self.temporary.name) / "lock-output")

        for name in selection.INPUT_PATHS:
            changed_lock = copy.deepcopy(self.lock)
            changed_lock["inputs"][name]["path"] = "image/headless/wrong.json"
            self.write_lock(changed_lock)
            with self.subTest(input_name=name), self.assertRaisesRegex(
                    ValueError, "input path changed"):
                selection.stage_selected_archive(
                    self.repository, self.archive,
                    Path(self.temporary.name) / (name + "-path-output"))

    def test_existing_output_is_never_replaced(self):
        output = Path(self.temporary.name) / "existing"
        output.mkdir()
        marker = output / "marker"
        marker.write_text("preserve\n")
        with self.assertRaises((FileExistsError, ValueError)):
            selection.stage_selected_archive(
                self.repository, self.archive, output)
        self.assertEqual(marker.read_text(), "preserve\n")

    def test_parent_fsync_failure_removes_published_staging_directory(self):
        output = Path(self.temporary.name) / "fsync-failure"
        real_fsync = os.fsync
        calls = [0]

        def fail_parent(descriptor):
            calls[0] += 1
            # Four files, then the candidate directory, then the parent after
            # no-replace publication.
            if calls[0] == 6:
                raise OSError("fixture parent fsync failure")
            return real_fsync(descriptor)

        with mock.patch.object(selection.os, "fsync", side_effect=fail_parent):
            with self.assertRaisesRegex(OSError, "parent fsync failure"):
                selection.stage_selected_archive(
                    self.repository, self.archive, output)
        self.assertFalse(output.exists())

    def test_pending_refusal_is_unchanged_under_python_optimized_mode(self):
        command = [
            sys.executable, "-O", "-c",
            "from image.headless import selinux_artifact_selection as s; "
            "from pathlib import Path; "
            "s.stage_selected_archive(Path.cwd(), Path('/absent'), "
            "Path('/must-not-exist'))",
        ]
        result = subprocess.run(
            command, cwd=ROOT, stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30,
            check=False,
            env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"})
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"pending hosted evidence and review", result.stderr)


class PrebuiltInstallerTests(SelectedArtifactFixture, unittest.TestCase):
    def setUp(self):
        super().setUp()
        self.output = Path(self.temporary.name) / "staged"
        self.contract = selection.stage_selected_archive(
            self.repository, self.archive, self.output)
        self.lock_sha256 = hashlib.sha256(
            (self.repository / selection.LOCK_PATH).read_bytes()).hexdigest()
        self.contract_sha256 = hashlib.sha256(
            selection.canonical_bytes(self.contract)).hexdigest()

    def open(self):
        return prebuilt.open_bundle(
            self.output, release_profile="headless",
            selection_lock_sha256=self.lock_sha256,
            install_contract_sha256=self.contract_sha256,
            expected_uid=os.getuid(), expected_gid=os.getgid())

    def test_bundle_rejects_cross_profile_wrong_lock_symlink_hardlink_and_extra(self):
        with self.assertRaisesRegex(ValueError, "binding changed"):
            prebuilt.open_bundle(
                self.output, release_profile="headless",
                selection_lock_sha256="0" * 64,
                install_contract_sha256=self.contract_sha256,
                expected_uid=os.getuid(), expected_gid=os.getgid())
        with self.assertRaisesRegex(ValueError, "binding changed"):
            prebuilt.open_bundle(
                self.output, release_profile="desktop",
                selection_lock_sha256=self.lock_sha256,
                install_contract_sha256=self.contract_sha256,
                expected_uid=os.getuid(), expected_gid=os.getgid())

        with self.assertRaisesRegex(ValueError, "controls changed"):
            prebuilt.open_bundle(
                self.output, release_profile="headless",
                selection_lock_sha256=self.lock_sha256,
                install_contract_sha256="0" * 64,
                expected_uid=os.getuid(), expected_gid=os.getgid())

        for name, transform, expression in (
                ("symlink", lambda path: (
                    path.unlink(), path.symlink_to("symbi_atomic_update.pp")),
                 "controls changed"),
                ("hardlink", lambda path: (
                    path.unlink(), os.link(
                        self.output / "symbi_atomic_update.pp", path)),
                 "controls changed")):
            replacement = self.output / "symbi-atomic-update"
            original = replacement.read_bytes()
            self.output.chmod(0o755)
            transform(replacement)
            self.output.chmod(0o555)
            with self.subTest(name=name), self.assertRaises(
                    (OSError, ValueError)):
                self.open()
            self.output.chmod(0o755)
            replacement.unlink()
            replacement.write_bytes(original)
            replacement.chmod(0o755)
            self.output.chmod(0o555)

        self.output.chmod(0o755)
        (self.output / "unexpected").write_text("no\n")
        self.output.chmod(0o555)
        with self.assertRaisesRegex(ValueError, "inventory changed"):
            self.open()

    def test_installer_uses_held_policy_fd_and_copies_exact_launchers(self):
        installation = Path(self.temporary.name) / "installed"
        libexec = installation / "usr/libexec"
        policy_dir = installation / "etc/selinux/targeted/policy"
        manifest = installation / "usr/share/symbi-os/selinux/manifest.json"
        libexec.mkdir(parents=True)
        policy_dir.mkdir(parents=True)
        policy = policy_dir / "policy.45"
        policy.write_bytes(b"policy image\n")
        controller = libexec / "symbi-atomic-update-controller.py"
        controller.write_text("controller\n")
        controller.chmod(0o644)
        calls = []

        def runner(command, **kwargs):
            calls.append((copy.deepcopy(command), copy.deepcopy(kwargs)))
            return subprocess.CompletedProcess(command, 0, b"", b"")

        def fixed(path, *, mode, maximum):
            raw = Path(path).read_bytes()
            self.assertLessEqual(len(raw), maximum)
            self.assertEqual(stat.S_IMODE(Path(path).stat().st_mode), mode)
            return hashlib.sha256(raw).hexdigest()

        with self.open() as bundle, \
                mock.patch.object(prebuilt.source_install, "fixed_file",
                                  side_effect=fixed):
            result = prebuilt.install_bundle(
                bundle, runner=runner,
                semantic_collector=lambda _path: semantics(),
                context_checker=lambda _path, _expected: None,
                entrypoint_path=libexec / "symbi-atomic-update",
                interpreter_path=libexec / "symbi-atomic-python3",
                bridge_path=libexec / "symbi-bootc-transition",
                controller_path=controller, manifest_path=manifest,
                policy_glob=policy_dir / "policy.*",
                expected_uid=os.getuid(), expected_gid=os.getgid())
        self.assertEqual(
            (libexec / "symbi-atomic-update").read_bytes(),
            self.artifact_values["symbi-atomic-update"])
        self.assertEqual(
            (libexec / "symbi-atomic-python3").read_bytes(),
            self.artifact_values["symbi-atomic-python3"])
        self.assertEqual(
            (libexec / "symbi-bootc-transition").read_bytes(),
            self.artifact_values["symbi-bootc-transition"])
        self.assertEqual(len(calls), 1)
        policy_fd = calls[0][1]["pass_fds"][0]
        self.assertEqual(calls[0][0][-1], "/proc/self/fd/" + str(policy_fd))
        self.assertEqual(result["expanded_policy"], semantics())
        self.assertEqual(result["schema"], 2)
        self.assertEqual(set(json.loads(manifest.read_text())), {
            "schema", "policy", "entrypoint", "interpreter", "bridge",
            "controller",
            "controller_context", "install_context", "policy_sources",
            "expanded_policy"})
        self.assertEqual(stat.S_IMODE(manifest.parent.stat().st_mode), 0o755)

    def test_manifest_parent_creation_rejects_symlink_components(self):
        root = Path(self.temporary.name) / "manifest-parent"
        target = root / "target"
        target.mkdir(parents=True)
        link = root / "linked"
        link.symlink_to(target, target_is_directory=True)
        with self.assertRaises((OSError, ValueError)):
            prebuilt._write_manifest(
                link / "nested/manifest.json", {"schema": 1},
                expected_uid=os.getuid(), expected_gid=os.getgid())
        self.assertFalse((target / "nested/manifest.json").exists())

    def test_manifest_parent_creation_ignores_restrictive_process_umask(self):
        root = Path(self.temporary.name) / "restrictive-umask"
        root.mkdir()
        previous = os.umask(0o077)
        try:
            manifest = root / "new/parent/manifest.json"
            prebuilt._write_manifest(
                manifest, {"schema": 1}, expected_uid=os.getuid(),
                expected_gid=os.getgid())
        finally:
            os.umask(previous)
        self.assertEqual(stat.S_IMODE(manifest.parent.stat().st_mode), 0o755)
        self.assertEqual(
            stat.S_IMODE(manifest.parent.parent.stat().st_mode), 0o755)

    def test_installer_rechecks_held_source_identity_before_any_copy(self):
        installation = Path(self.temporary.name) / "mutated-install"
        (installation / "usr/libexec").mkdir(parents=True)
        with self.open() as bundle:
            os.fchmod(bundle.files["symbi-atomic-update"], 0o700)
            with self.assertRaisesRegex(ValueError, "changed before"):
                prebuilt.install_bundle(
                    bundle,
                    entrypoint_path=installation /
                    "usr/libexec/symbi-atomic-update",
                    bridge_path=installation /
                    "usr/libexec/symbi-bootc-transition",
                    controller_path=installation /
                    "usr/libexec/controller",
                    manifest_path=installation / "manifest",
                    policy_glob=installation / "policy.*",
                    expected_uid=os.getuid(), expected_gid=os.getgid())
        self.assertFalse(
            (installation / "usr/libexec/symbi-atomic-update").exists())


if __name__ == "__main__":
    unittest.main()
