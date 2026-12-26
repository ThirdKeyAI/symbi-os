"""Offline tests for staging exact hosted preflight evidence."""
import copy
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch
import warnings
import zipfile

from image.atomic import preflight_reconcile as reconcile
from image.atomic.preflight_reconcile import (
    ApiResponse,
    ARTIFACT_NAME,
    EXECUTED_VALIDATOR_MODULES,
    REPOSITORY,
    RECONCILIATION_INPUT_PATHS,
    RECONCILER_DATA_PATHS,
    REQUIRED_STEPS,
    VALIDATOR_PATHS,
    WORKFLOW,
    WORKFLOW_PATH,
    _git_object,
    _producer_identity,
    build_candidate,
    load_api,
    read_artifact,
    reconciler_identity,
    validate_artifact,
    write_candidate,
)
from image.atomic.hosted import _validate_retained_envelope
from image.boot.inputs import require_desktop_image
from image.boot.preflight import expected_inputs


ROOT = Path(__file__).resolve().parents[2]
NOW = datetime(2026, 11, 29, 12, 0, tzinfo=timezone.utc)


def sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def fixture_source_commit(root, tree):
    """Create one deterministic producer commit without requiring checkout history."""
    environment = {
        "PATH": "/usr/bin:/bin",
        "LANG": "C",
        "LC_ALL": "C",
        "HOME": "/nonexistent",
        "GIT_AUTHOR_NAME": "P0-03 fixture",
        "GIT_AUTHOR_EMAIL": "fixture@example.invalid",
        "GIT_AUTHOR_DATE": "@946684800 +0000",
        "GIT_COMMITTER_NAME": "P0-03 fixture",
        "GIT_COMMITTER_EMAIL": "fixture@example.invalid",
        "GIT_COMMITTER_DATE": "@946684800 +0000",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_NO_REPLACE_OBJECTS": "1",
        "GIT_OPTIONAL_LOCKS": "0",
    }
    return subprocess.run(
        ["/usr/bin/git", "-c", "commit.gpgsign=false", "-C", str(root),
         "commit-tree", tree],
        check=True, capture_output=True, text=True, timeout=5,
        input="P0-03 fixture producer\n", env=environment).stdout.strip()


class AtomicPreflightReconcileTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.stage = Path(self.temporary.name)
        self.reconciler = subprocess.run(
            ["/usr/bin/git", "-C", str(ROOT), "rev-parse", "HEAD"], check=True,
            capture_output=True, text=True, timeout=5).stdout.strip()
        reconciler_tree = subprocess.run(
            ["/usr/bin/git", "-C", str(ROOT), "rev-parse", "HEAD^{tree}"],
            check=True, capture_output=True, text=True, timeout=5).stdout.strip()
        self.source = fixture_source_commit(ROOT, reconciler_tree)
        self.source_ref = "p0-03-fixture-ref"
        self.run_id = 90000000001
        self.lock = json.loads((ROOT / "image/desktop-images.lock.json").read_text())
        self.pins = json.loads((ROOT / "image/base-images.json").read_text())
        self.selected = self.lock["images"]["generic"]
        self.manifest = require_desktop_image(
            self.lock, self.pins, "generic")
        self.expected = expected_inputs(ROOT, self.lock, self.pins, "generic")
        self.prepare, self.inspect = self.fixture_reports()
        self.archive = self.stage / "evidence.zip"
        self.write_archive(self.archive, {
            "prepare.json": self.prepare,
            "inspect.json": self.inspect,
            "hosted-prepare.log": b"preflight fixture\n",
            "empty-stderr.log": b"",
        })
        self.run = self.bind_api("run", self.run_metadata())
        self.jobs = self.bind_api("jobs", self.jobs_metadata())
        self.metadata = self.bind_api(
            "artifact", self.artifact_metadata(self.archive))

    def bind_api(self, name, value):
        path = self.stage / (name + ".json")
        path.write_text(json.dumps(value, indent=2) + "\n")
        return load_api(path)

    def fixture_reports(self):
        previous = (ROOT / "docs/security/reports/P0-03-atomic-preflight"
                    / "46267437261")
        prepare = json.loads((previous / "prepare.json").read_text())
        inspect = json.loads((previous / "inspect.json").read_text())
        lock_sha = sha256(ROOT / "image/desktop-images.lock.json")
        for report in (prepare, inspect):
            report["source_commit"] = self.source
            report["image_source_commit"] = self.selected["tested_commit"]
            report["base"] = self.manifest["base"]
            report["expected_inputs"] = self.expected
            report["lock_sha256"] = lock_sha
        artifact = copy.deepcopy(prepare["artifact"])
        artifact.update({
            "id": self.selected["artifact"]["id"],
            "name": self.selected["artifact"]["name"],
            "size_in_bytes": self.selected["artifact"]["bytes"],
            "digest": "sha256:" + self.selected["artifact"]["sha256"],
            "expired": False,
            "expires_at": "2026-12-02T18:50:36Z",
        })
        artifact["workflow_run"].update({
            "id": self.selected["run_id"],
            "repository_id": REPOSITORY["id"],
            "head_repository_id": REPOSITORY["id"],
            "head_sha": self.selected["tested_commit"],
        })
        prepare["artifact"] = artifact
        prepare["producer"] = copy.deepcopy(self.selected["producer"])
        prepare["verified_archive"] = self.manifest["archive"]

        image_id = self.manifest["archive"]["image_id"]
        inspect["loaded_image"]["Id"] = image_id.removeprefix("sha256:")
        inspect["loaded_image"]["Digest"] = "sha256:" + "a" * 64
        inspect["probe_hashes"] = {
            "probe.py": sha256(ROOT / "image/boot/probe.py"),
            "verify.py": sha256(ROOT / "image/desktop/verify.py"),
            "controller_inputs.py": sha256(
                ROOT / "image/desktop/controller_inputs.py"),
            "controller-inputs.json": self.selected["controller_inputs"]["sha256"],
            "font_verify.py": sha256(ROOT / "image/fonts/verify.py"),
            "expected.json": hashlib.sha256(
                (json.dumps(self.expected) + "\n").encode()).hexdigest(),
        }
        summary = json.loads((ROOT / self.selected["evidence"]).read_text())
        inspect["installed_files"]["installed_files_checked"] = \
            summary["checks"]["installed_files_checked"]
        controller = json.loads((ROOT / "docs/security/reports/P0-03-desktop"
            / str(self.selected["run_id"]) / "controller-inputs.json").read_text())
        inspect["installed_files"]["installed_package_count"] = \
            controller["package_inventory"]["entries"]
        inspect["installed_files"]["fonts"]["scanned_fonts"] = controller["fonts"]["font_count"]
        return ((json.dumps(prepare, indent=2) + "\n").encode(),
                (json.dumps(inspect, indent=2) + "\n").encode())

    @staticmethod
    def write_archive(path, members, mutation=None):
        with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as bundle:
            for index, (name, raw) in enumerate(members.items()):
                info = zipfile.ZipInfo(name)
                info.create_system = 3
                info.external_attr = (stat.S_IFREG | 0o600) << 16
                if mutation is not None:
                    mutation(index, info)
                bundle.writestr(info, raw)

    def run_metadata(self):
        repository = {**REPOSITORY}
        return {
            "id": self.run_id,
            "name": WORKFLOW,
            "path": WORKFLOW_PATH,
            "event": "workflow_dispatch",
            "head_sha": self.source,
            "head_branch": self.source_ref,
            "run_attempt": 1,
            "status": "completed",
            "conclusion": "success",
            "workflow_id": 700,
            "repository": repository,
            "head_repository": repository,
            "html_url": "https://github.com/ThirdKeyAI/symbi-os/actions/runs/"
                        + str(self.run_id),
        }

    def jobs_metadata(self):
        names = ("Set up job",) + REQUIRED_STEPS + ("Complete job",)
        return {"total_count": 1, "jobs": [{
            "id": 800,
            "run_id": self.run_id,
            "run_attempt": 1,
            "workflow_name": WORKFLOW,
            "head_sha": self.source,
            "name": "preflight",
            "status": "completed",
            "conclusion": "success",
            "labels": ["ubuntu-24.04"],
            "steps": [
                {"name": name, "number": number, "status": "completed",
                 "conclusion": "success"}
                for number, name in enumerate(names, 1)
            ],
        }]}

    def artifact_metadata(self, archive):
        return {
            "id": 91000000001,
            "name": ARTIFACT_NAME,
            "size_in_bytes": archive.stat().st_size,
            "expired": False,
            "digest": "sha256:" + sha256(archive),
            "expires_at": "2099-01-01T00:00:00Z",
            "workflow_run": {
                "id": self.run_id,
                "head_sha": self.source,
                "head_branch": self.source_ref,
                "repository_id": REPOSITORY["id"],
                "head_repository_id": REPOSITORY["id"],
            },
        }

    def candidate(self):
        return build_candidate(
            ROOT, self.run, self.jobs, self.metadata, self.archive,
            self.run_id, self.source, self.source_ref, "generic", now=NOW)

    def test_stages_exact_candidate_without_selecting_repository_state(self):
        before = (ROOT / "image/atomic/preflight.lock.json").read_bytes()
        candidate = self.candidate()
        self.assertEqual(candidate["readiness"]["preflight_run"], self.run_id)
        self.assertEqual(candidate["readiness"]["source_commit"], self.source)
        self.assertFalse(candidate["reconciliation"]["repository_selected"])
        self.assertFalse(candidate["reconciliation"]["claims"]["os_qualified"])
        identity = candidate["reconciliation"]["reconciler"]
        self.assertEqual(set(identity["validator_sha256"]), set(VALIDATOR_PATHS))
        self.assertTrue(
            {relative for _name, relative in EXECUTED_VALIDATOR_MODULES}
            .issubset(identity["validator_sha256"]))
        release = json.loads((ROOT / RECONCILER_DATA_PATHS[0]).read_text())
        data_inputs = {
            *RECONCILIATION_INPUT_PATHS,
            *RECONCILER_DATA_PATHS,
            release["public_key"],
            *(row["public_key"] for row in self.pins["variants"].values()),
            ("docs/security/reports/P0-03-desktop/"
             + str(self.selected["run_id"]) + "/controller-inputs.json"),
        }
        self.assertEqual(
            set(identity["input_sha256"]), data_inputs)
        self.assertEqual(identity["head_commit"], self.reconciler)
        producer = candidate["reconciliation"]["producer"]
        self.assertEqual(producer["head_commit"], self.source)
        self.assertNotEqual(producer["head_commit"], identity["head_commit"])
        self.assertEqual(producer["head_tree"], identity["head_tree"])
        self.assertEqual(
            producer["input_sha256"],
            {relative: identity["input_sha256"][relative]
             for relative in RECONCILIATION_INPUT_PATHS})
        self.assertEqual(
            candidate["reconciliation"]["api_responses"]["run"]["sha256"],
            self.run.sha256)
        self.assertEqual(
            candidate["reconciliation"]["api_responses"]["jobs"]["bytes"],
            self.jobs.bytes)

        output = self.stage / "candidate"
        write_candidate(output, candidate)
        evidence = (output / "docs/security/reports/P0-03-atomic-preflight"
                    / str(self.run_id))
        self.assertEqual((evidence / "prepare.json").read_bytes(), self.prepare)
        self.assertEqual((evidence / "inspect.json").read_bytes(), self.inspect)
        staged = json.loads((output / "image/atomic/preflight.lock.json").read_text())
        self.assertEqual(staged, candidate["readiness"])
        self.assertEqual((ROOT / "image/atomic/preflight.lock.json").read_bytes(), before)

    def test_prepare_requires_exact_selected_producer_identity(self):
        prepare = json.loads(self.prepare)
        readiness = {"source_commit": self.source, "variant": "generic"}
        lock_sha = sha256(ROOT / "image/desktop-images.lock.json")
        _validate_retained_envelope(
            prepare, "prepare", readiness, self.selected, self.manifest,
            self.expected, lock_sha)

        cases = {}
        changed = copy.deepcopy(prepare)
        del changed["producer"]
        cases["missing"] = changed
        changed = copy.deepcopy(prepare)
        changed["producer"]["unreviewed"] = True
        cases["extra"] = changed
        changed = copy.deepcopy(prepare)
        changed["producer"]["run_id"] += 1
        cases["mutated"] = changed
        changed = copy.deepcopy(prepare)
        changed["producer"]["job"]["id"] += 1
        cases["nested-mutated"] = changed
        changed = copy.deepcopy(prepare)
        changed["producer"]["run_attempt"] = True
        cases["bool-alias"] = changed

        for name, candidate in cases.items():
            with self.subTest(name=name), self.assertRaisesRegex(
                    ValueError, "Exact saved-image preflight has not passed"):
                _validate_retained_envelope(
                    candidate, "prepare", readiness, self.selected,
                    self.manifest, self.expected, lock_sha)

        inspect = json.loads(self.inspect)
        self.assertNotIn("producer", inspect)
        _validate_retained_envelope(
            inspect, "inspect", readiness, self.selected, self.manifest,
            self.expected, lock_sha)
        changed = copy.deepcopy(inspect)
        changed["producer"] = copy.deepcopy(self.selected["producer"])
        with self.assertRaisesRegex(
                ValueError, "Exact saved-image preflight has not passed"):
            _validate_retained_envelope(
                changed, "inspect", readiness, self.selected, self.manifest,
                self.expected, lock_sha)

    def test_rejects_run_job_artifact_and_source_mismatches(self):
        cases = []
        changed = copy.deepcopy(self.run.value)
        changed["head_sha"] = "0" * 40
        cases.append(("run", self.bind_api("bad-run", changed), self.jobs,
                      self.metadata, self.source))
        changed_jobs = copy.deepcopy(self.jobs.value)
        changed_jobs["jobs"][0]["steps"][2]["conclusion"] = "failure"
        cases.append(("job", self.run, self.bind_api("bad-jobs", changed_jobs),
                      self.metadata, self.source))
        changed_metadata = copy.deepcopy(self.metadata.value)
        changed_metadata["workflow_run"]["repository_id"] = 1
        cases.append(("artifact", self.run, self.jobs,
                      self.bind_api("bad-artifact", changed_metadata),
                      self.source))
        for name, run, jobs, metadata, source in cases:
            with self.subTest(name=name), self.assertRaises(ValueError):
                build_candidate(
                    ROOT, run, jobs, metadata, self.archive, self.run_id,
                    source, self.source_ref, "generic", now=NOW)

        caller_misparsed = ApiResponse(
            {"caller": "must not validate"}, self.run.raw, "0" * 64)
        candidate = build_candidate(
            ROOT, caller_misparsed, self.jobs, self.metadata, self.archive,
            self.run_id, self.source, self.source_ref, "generic", now=NOW)
        self.assertEqual(
            candidate["reconciliation"]["api_responses"]["run"]["sha256"],
            hashlib.sha256(self.run.raw).hexdigest())

        with self.archive.open("ab") as stream:
            stream.write(b"tamper")
        with self.assertRaisesRegex(ValueError, "downloaded ZIP differ"):
            self.candidate()

    def test_rejects_unsafe_duplicate_reserved_and_excessive_zip_members(self):
        base = {"prepare.json": self.prepare, "inspect.json": self.inspect}
        for name, build in (
            ("traversal", lambda path: self.write_archive(
                path, {**base, "../escape": b"x"})),
            ("symlink", lambda path: self.write_archive(
                path, base, lambda index, info: setattr(
                    info, "external_attr", (stat.S_IFLNK | 0o777) << 16)
                if index == 0 else None)),
            ("reserved", lambda path: self.write_archive(
                path, {**base, "independent-check.json": b"{}\n"})),
            ("oversized", lambda path: self.write_archive(
                path, {**base, "large.log": b"x" * (1024**2 + 1)})),
        ):
            with self.subTest(name=name):
                changed = self.stage / (name + ".zip")
                build(changed)
                with self.assertRaises(ValueError):
                    read_artifact(changed)

        duplicate = self.stage / "duplicate.zip"
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", UserWarning)
            with zipfile.ZipFile(duplicate, "w") as bundle:
                for name in ("prepare.json", "inspect.json", "prepare.json"):
                    bundle.writestr(name, self.prepare if name == "prepare.json"
                                    else self.inspect)
        with self.assertRaisesRegex(ValueError, "duplicate or colliding"):
            read_artifact(duplicate)

    def test_archive_bound_accepts_retained_workflow_logs(self):
        archive = (ROOT / "docs/security/reports/P0-03-atomic-preflight"
                   / "45869526766/artifact.zip")
        reports, audit = read_artifact(archive)
        self.assertEqual(set(reports), {"prepare", "inspect"})
        self.assertEqual(audit["regular_members"], 35)
        self.assertEqual(audit["uncompressed_bytes"], 172780)
        self.assertLess(audit["uncompressed_bytes"], 4 * 1024**2)
        with zipfile.ZipFile(archive) as bundle:
            names = {row.filename for row in bundle.infolist()}
        self.assertIn("hosted-inspect.log", names)
        self.assertIn("inspect-systemd-result.txt", names)

    def test_authenticated_input_descriptors_defeat_path_swaps(self):
        original_prepare = self.prepare
        binding = validate_artifact(
            self.metadata.value, self.archive, self.run.value, "generic",
            now=NOW)
        replacement = self.stage / "replacement.zip"
        self.write_archive(replacement, {
            "prepare.json": b"{\"replacement\":true}\n",
            "inspect.json": b"{\"replacement\":true}\n",
        })
        self.archive.unlink()
        replacement.rename(self.archive)
        reports, _audit = read_artifact(binding)
        self.assertEqual(reports["prepare"], original_prepare)

        api = self.stage / "api.json"
        api.write_text('{"state":"original"}\n')
        real_read = os.read
        swapped = False

        def swap_after_read(descriptor, count):
            nonlocal swapped
            raw = real_read(descriptor, count)
            if not swapped:
                swapped = True
                api.unlink()
                api.write_text('{"state":"replacement"}\n')
            return raw

        with patch("image.atomic.preflight_reconcile.os.read",
                   side_effect=swap_after_read), self.assertRaisesRegex(
                       ValueError, "changed while reading"):
            load_api(api)

    def test_absolute_git_and_clean_validator_identity_are_enforced(self):
        fake_bin = self.stage / "bin"
        fake_bin.mkdir()
        marker = self.stage / "fake-git-ran"
        fake_git = fake_bin / "git"
        fake_git.write_text("#!/bin/sh\ntouch '" + str(marker) + "'\nexit 99\n")
        fake_git.chmod(0o755)
        with patch.dict(os.environ, {"PATH": str(fake_bin)}):
            tree = _git_object(ROOT, self.source)
        self.assertRegex(tree, r"^[0-9a-f]{40}$")
        self.assertFalse(marker.exists())

        repository = self.stage / "identity-repo"
        repository.mkdir()
        lock = json.loads((ROOT / RECONCILIATION_INPUT_PATHS[0]).read_text())
        pins = json.loads((ROOT / RECONCILIATION_INPUT_PATHS[1]).read_text())
        release = json.loads((ROOT / RECONCILER_DATA_PATHS[0]).read_text())
        dynamic_inputs = {
            release["public_key"],
            *(row["public_key"] for row in pins["variants"].values()),
            ("docs/security/reports/P0-03-desktop/"
             + str(lock["images"]["generic"]["run_id"])
             + "/controller-inputs.json"),
        }
        copied = set(VALIDATOR_PATHS + RECONCILIATION_INPUT_PATHS
                     + RECONCILER_DATA_PATHS) | dynamic_inputs
        for relative in sorted(copied):
            target = repository / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / relative, target)
        git = "/usr/bin/git"
        subprocess.run([git, "-C", str(repository), "init", "-q"], check=True)
        subprocess.run([git, "-C", str(repository), "add", "--", "."], check=True)
        subprocess.run([
            git, "-C", str(repository), "-c", "user.name=Fixture",
            "-c", "user.email=fixture@example.invalid", "commit", "-qm",
            "fixture",
        ], check=True)
        fsmonitor_marker = self.stage / "fsmonitor-ran"
        fsmonitor = self.stage / "fsmonitor"
        fsmonitor.write_text(
            "#!/bin/sh\ntouch '" + str(fsmonitor_marker) + "'\nexit 1\n")
        fsmonitor.chmod(0o755)
        subprocess.run([
            git, "-C", str(repository), "config", "core.fsmonitor",
            str(fsmonitor),
        ], check=True)
        identity = reconciler_identity(repository, "generic")
        self.assertFalse(fsmonitor_marker.exists())
        self.assertEqual(set(identity["validator_sha256"]), set(VALIDATOR_PATHS))
        self.assertEqual(
            set(identity["input_sha256"]),
            set(RECONCILIATION_INPUT_PATHS + RECONCILER_DATA_PATHS)
            | dynamic_inputs)
        source = identity["head_commit"]
        source_tree = subprocess.run(
            [git, "-C", str(repository), "rev-parse", source + "^{tree}"],
            check=True, capture_output=True, text=True).stdout.strip()
        self.assertEqual(identity["head_tree"], source_tree)

        unrelated = repository / "unrelated.txt"
        unrelated.write_text("second commit\n")
        subprocess.run(
            [git, "-C", str(repository), "add", "--", "unrelated.txt"],
            check=True)
        subprocess.run([
            git, "-C", str(repository), "-c", "user.name=Fixture",
            "-c", "user.email=fixture@example.invalid", "commit", "-qm",
            "unrelated second commit",
        ], check=True)
        alternate = subprocess.run(
            [git, "-C", str(repository), "rev-parse", "HEAD"], check=True,
            capture_output=True, text=True).stdout.strip()
        subprocess.run(
            [git, "-C", str(repository), "checkout", "-q", "--detach", source],
            check=True)
        real_git = reconcile._git
        switched = False

        def switch_after_head(root, *arguments, **kwargs):
            nonlocal switched
            result = real_git(root, *arguments, **kwargs)
            if (not switched
                    and arguments
                    == ("rev-parse", "--verify", "HEAD^{commit}")):
                switched = True
                subprocess.run(
                    [git, "-C", str(repository), "checkout", "-q", "--detach",
                     alternate], check=True)
            return result

        with patch.object(reconcile, "_git", side_effect=switch_after_head), \
                self.assertRaisesRegex(
                    ValueError, "HEAD or worktree changed while validating"):
            reconciler_identity(repository, "generic")
        subprocess.run(
            [git, "-C", str(repository), "checkout", "-q", "--detach", source],
            check=True)

        mutable = repository / RECONCILIATION_INPUT_PATHS[1]
        original = mutable.read_bytes()
        real_blob = reconcile._git_blob
        mutated = False

        def mutate_after_input(root, commit, relative):
            nonlocal mutated
            raw = real_blob(root, commit, relative)
            if not mutated and relative == RECONCILIATION_INPUT_PATHS[1]:
                mutated = True
                mutable.write_bytes(original + b"\n")
            return raw

        with patch.object(reconcile, "_git_blob", side_effect=mutate_after_input), \
                self.assertRaisesRegex(
                    ValueError, "HEAD or worktree changed while validating"):
            reconciler_identity(repository, "generic")
        mutable.write_bytes(original)

        real_blob = reconcile._git_blob
        mixed = False

        def mix_one_blob(root, commit, relative):
            nonlocal mixed
            raw = real_blob(root, commit, relative)
            if not mixed and relative == WORKFLOW_PATH:
                mixed = True
                return raw + b"\n"
            return raw

        with patch.object(reconcile, "_git_blob", side_effect=mix_one_blob), \
                self.assertRaisesRegex(
                    ValueError, "committed input changed while validating"):
            reconciler_identity(repository, "generic")

        with (repository / RECONCILIATION_INPUT_PATHS[1]).open("a") as stream:
            stream.write("\n")
        subprocess.run(
            [git, "-C", str(repository), "add", "--",
             RECONCILIATION_INPUT_PATHS[1]], check=True)
        subprocess.run([
            git, "-C", str(repository), "-c", "user.name=Fixture",
            "-c", "user.email=fixture@example.invalid", "commit", "-qm",
            "change input",
        ], check=True)
        current_inputs = {
            relative: (repository / relative).read_bytes()
            for relative in RECONCILIATION_INPUT_PATHS
        }
        with self.assertRaisesRegex(ValueError, "producer and reconciler inputs"):
            _producer_identity(repository, source, current_inputs)
        with (repository / VALIDATOR_PATHS[0]).open("a") as stream:
            stream.write("# dirty\n")
        with self.assertRaisesRegex(ValueError, "worktree is not clean"):
            reconciler_identity(repository, "generic")
        subprocess.run(
            [git, "-C", str(repository), "checkout", "--",
             VALIDATOR_PATHS[0]], check=True)
        validator = repository / VALIDATOR_PATHS[0]
        validator.unlink()
        validator.symlink_to("hosted.py")
        subprocess.run(
            [git, "-C", str(repository), "add", "--", VALIDATOR_PATHS[0]],
            check=True)
        subprocess.run([
            git, "-C", str(repository), "-c", "user.name=Fixture",
            "-c", "user.email=fixture@example.invalid", "commit", "-qm",
            "symlink validator",
        ], check=True)
        with self.assertRaisesRegex(
                ValueError, "committed input is not a direct regular file"):
            reconciler_identity(repository, "generic")

    def test_fresh_destination_and_expiry_are_mandatory(self):
        candidate = self.candidate()
        existing = self.stage / "existing"
        existing.mkdir()
        with self.assertRaisesRegex(ValueError, "fresh absolute"):
            write_candidate(existing, candidate)
        shared = self.stage / "shared-output-parent"
        shared.mkdir(mode=0o700)
        shared.chmod(0o770)
        with self.assertRaisesRegex(ValueError, "owner-controlled directory"):
            write_candidate(shared / "candidate", candidate)
        expired = copy.deepcopy(self.metadata.value)
        expired["expires_at"] = "2020-01-01T00:00:00Z"
        with self.assertRaisesRegex(ValueError, "already expired"):
            build_candidate(
                ROOT, self.run, self.jobs,
                self.bind_api("expired-artifact", expired), self.archive,
                self.run_id, self.source, self.source_ref, "generic", now=NOW)

    def test_cross_checkout_executes_only_captured_validator_sources(self):
        repository = self.stage / "captured-validator-repo"
        repository.mkdir()
        release = json.loads((ROOT / RECONCILER_DATA_PATHS[0]).read_text())
        dynamic_inputs = {
            release["public_key"],
            *(row["public_key"] for row in self.pins["variants"].values()),
            ("docs/security/reports/P0-03-desktop/"
             + str(self.selected["run_id"]) + "/controller-inputs.json"),
        }
        copied = set(VALIDATOR_PATHS + RECONCILIATION_INPUT_PATHS
                     + RECONCILER_DATA_PATHS) | dynamic_inputs
        for relative in sorted(copied):
            target = repository / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / relative, target)
        git = "/usr/bin/git"
        subprocess.run([git, "-C", str(repository), "init", "-q"], check=True)
        subprocess.run([git, "-C", str(repository), "add", "--", "."], check=True)
        subprocess.run([
            git, "-C", str(repository), "-c", "user.name=Fixture",
            "-c", "user.email=fixture@example.invalid", "commit", "-qm",
            "producer",
        ], check=True)
        source = subprocess.run(
            [git, "-C", str(repository), "rev-parse", "HEAD"], check=True,
            capture_output=True, text=True).stdout.strip()

        reports = []
        for original in (self.prepare, self.inspect):
            report = json.loads(original)
            report["source_commit"] = source
            reports.append((json.dumps(report, indent=2) + "\n").encode())
        archive = self.stage / "cross-checkout-evidence.zip"
        self.write_archive(archive, {
            "prepare.json": reports[0],
            "inspect.json": reports[1],
        })
        run = self.run_metadata()
        run["head_sha"] = source
        jobs = self.jobs_metadata()
        jobs["jobs"][0]["head_sha"] = source
        metadata = self.artifact_metadata(archive)
        metadata["workflow_run"]["head_sha"] = source

        def commit(paths, message):
            subprocess.run(
                [git, "-C", str(repository), "add", "--", *paths],
                check=True)
            subprocess.run([
                git, "-C", str(repository), "-c", "user.name=Fixture",
                "-c", "user.email=fixture@example.invalid", "commit", "-qm",
                message,
            ], check=True)

        def candidate():
            return build_candidate(
                repository,
                self.bind_api("cross-run", run),
                self.bind_api("cross-jobs", jobs),
                self.bind_api("cross-artifact", metadata),
                archive, self.run_id, source, self.source_ref, "generic",
                now=NOW)

        intake = repository / "image/atomic/preflight_reconcile.py"
        intake_raw = intake.read_text()
        intake_needle = (
            "def validate_run(run, run_id, source_commit, source_ref):\n")
        self.assertIn(intake_needle, intake_raw)
        intake.write_text(intake_raw.replace(
            intake_needle,
            intake_needle + "    raise ValueError("
            "'captured cross-checkout intake validator executed')\n",
            1))
        commit(["image/atomic/preflight_reconcile.py"],
               "change intake validator")
        with self.assertRaisesRegex(
                ValueError,
                "captured cross-checkout intake validator executed"):
            candidate()

        retained = repository / "image/boot/preflight.py"
        retained_raw = retained.read_text()
        retained_needle = (
            "def expected_inputs(root, lock, pins, variant, "
            "allow_legacy_producer=False):\n")
        self.assertIn(retained_needle, retained_raw)
        intake.write_text(intake_raw)
        retained.write_text(retained_raw.replace(
            retained_needle,
            retained_needle + "    raise ValueError("
            "'captured cross-checkout retained validator executed')\n",
            1))
        commit(["image/atomic/preflight_reconcile.py",
                "image/boot/preflight.py"], "change retained validator")
        with self.assertRaisesRegex(
                ValueError,
                "captured cross-checkout retained validator executed"):
            candidate()

        retained.write_text(retained_raw)
        intake.write_text(intake_raw.replace(
            "import argparse\n",
            "import argparse\nimport image.unrecorded_validator\n", 1))
        unexpected = repository / "image/unrecorded_validator.py"
        unexpected.write_text("UNRECORDED = True\n")
        commit(["image/atomic/preflight_reconcile.py",
                "image/boot/preflight.py", "image/unrecorded_validator.py"],
               "add unexpected repository import")
        with self.assertRaisesRegex(
                ValueError, "captured snapshot validator process failed"):
            candidate()

    def test_documented_isolated_invocation_writes_no_bytecode(self):
        root = self.stage / "isolated-invocation"
        for _name, relative in EXECUTED_VALIDATOR_MODULES:
            target = root / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / relative, target)
        environment = {
            "HOME": str(self.stage / "empty-home"),
            "LANG": "C.UTF-8",
            "LC_ALL": "C.UTF-8",
            "PATH": "/usr/bin:/bin",
        }
        result = subprocess.run(
            ["/usr/bin/python3", "-B", "-m",
             "image.atomic.preflight_reconcile", "--help"],
            cwd=root, env=environment, check=True, capture_output=True,
            text=True, timeout=10)
        self.assertIn("Validate one exact hosted preflight", result.stdout)
        self.assertEqual(list(root.rglob("__pycache__")), [])
        self.assertIn(
            "python3 -B -m image.atomic.preflight_reconcile",
            (ROOT / "image/atomic/README.md").read_text())

    def test_snapshot_worker_timeout_is_killed_and_reaped(self):
        class TimedOutProcess:
            def __init__(self):
                self.pid = 4242
                self.returncode = None
                self.killed = False
                self.waited = False

            def communicate(self, input=None, timeout=None):
                self.input = input
                self.timeout = timeout
                raise subprocess.TimeoutExpired(["python"], timeout)

            def kill(self):
                self.killed = True

            def poll(self):
                return self.returncode

            def wait(self):
                self.waited = True
                self.returncode = -9

        process = TimedOutProcess()
        with patch.object(
                reconcile.subprocess, "Popen", return_value=process) as popen, \
                patch.object(reconcile.os, "killpg") as killpg, \
                self.assertRaisesRegex(ValueError, "process timed out"):
            reconcile._run_snapshot_process(
                ["/trusted/python"], b"request", {"PATH": "/usr/bin"})
        self.assertEqual(process.input, b"request")
        self.assertEqual(process.timeout, 20)
        popen.assert_called_once_with(
            ["/trusted/python"], stdin=subprocess.PIPE,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            env={"PATH": "/usr/bin"}, start_new_session=True)
        killpg.assert_called_once_with(process.pid, signal.SIGKILL)
        self.assertTrue(process.killed)
        self.assertTrue(process.waited)

    def test_snapshot_worker_timeout_stops_real_descendant(self):
        with tempfile.TemporaryDirectory() as temporary:
            pid_path = Path(temporary) / "descendant.pid"
            worker = (
                "import pathlib,subprocess,sys,time;"
                "child=subprocess.Popen([sys.executable,'-c',"
                "'import time;time.sleep(30)']);"
                f"pathlib.Path({str(pid_path)!r}).write_text(str(child.pid));"
                "sys.stdin.buffer.read();time.sleep(30)"
            )
            descendant = None
            try:
                with patch.object(
                        reconcile, "SNAPSHOT_PROCESS_TIMEOUT_SECONDS", 1.5), \
                        self.assertRaisesRegex(ValueError, "process timed out"):
                    reconcile._run_snapshot_process(
                        [sys.executable, "-c", worker], b"request",
                        {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"})
                descendant = int(pid_path.read_text())
                for _ in range(100):
                    stat_path = Path(f"/proc/{descendant}/stat")
                    try:
                        raw_stat = stat_path.read_text()
                    except (FileNotFoundError, ProcessLookupError):
                        break
                    state = raw_stat.partition(") ")[2].split()[0]
                    if state == "Z":
                        break
                    time.sleep(0.02)
                else:
                    self.fail("snapshot worker descendant survived group termination")
            finally:
                if descendant is not None:
                    try:
                        os.kill(descendant, signal.SIGKILL)
                    except ProcessLookupError:
                        pass

    def test_snapshot_worker_failure_stops_real_descendant(self):
        with tempfile.TemporaryDirectory() as temporary:
            pid_path = Path(temporary) / "descendant.pid"
            worker = (
                "import pathlib,subprocess,sys;"
                "child=subprocess.Popen([sys.executable,'-c',"
                "'import time;time.sleep(30)']);"
                f"pathlib.Path({str(pid_path)!r}).write_text(str(child.pid));"
                "sys.exit(7)"
            )
            descendant = None
            try:
                with self.assertRaisesRegex(ValueError, "process failed"):
                    reconcile._run_snapshot_process(
                        [sys.executable, "-c", worker], b"request",
                        {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"})
                descendant = int(pid_path.read_text())
                for _ in range(100):
                    stat_path = Path(f"/proc/{descendant}/stat")
                    try:
                        raw_stat = stat_path.read_text()
                    except (FileNotFoundError, ProcessLookupError):
                        break
                    state = raw_stat.partition(") ")[2].split()[0]
                    if state == "Z":
                        break
                    time.sleep(0.02)
                else:
                    self.fail("failed snapshot worker descendant survived cleanup")
            finally:
                if descendant is not None:
                    try:
                        os.kill(descendant, signal.SIGKILL)
                    except ProcessLookupError:
                        pass

    def test_snapshot_worker_rejects_malformed_response_and_module_hashes(self):
        snapshots = {
            relative: (ROOT / relative).read_bytes()
            for _name, relative in EXECUTED_VALIDATOR_MODULES
        }
        cases = (
            ("malformed", [], "malformed response"),
            ("module-hashes", {
                "ok": True, "candidate": {}, "module_sha256": [],
            }, "source identity differs"),
        )
        for name, response, message in cases:
            with self.subTest(name=name):
                root = self.stage / ("worker-response-" + name)
                root.mkdir()
                reconcile._materialize_snapshot(root, snapshots)

                def respond(command, _payload, _environment):
                    Path(command[-1]).write_text(
                        json.dumps(response, separators=(",", ":")) + "\n")

                with patch.object(
                        reconcile, "_run_snapshot_process",
                        side_effect=respond), self.assertRaisesRegex(
                            ValueError, message):
                    reconcile._run_snapshot_validator(root, snapshots, {})

    def test_parent_swap_after_publication_leaves_bound_candidate_for_review(self):
        candidate = self.candidate()
        parent = self.stage / "publish-parent"
        moved = self.stage / "publish-parent-moved"
        parent.mkdir(mode=0o700)
        output = parent / "candidate"
        real_publish = reconcile._rename_noreplace_at
        raced = False

        def race_parent(source_parent, source_name,
                        destination_parent, destination_name):
            nonlocal raced
            if not raced:
                raced = True
                os.rename(parent, moved)
                parent.mkdir(mode=0o700)
            return real_publish(
                source_parent, source_name,
                destination_parent, destination_name)

        with patch.object(reconcile, "_rename_noreplace_at",
                          side_effect=race_parent), self.assertRaisesRegex(
                       ValueError, "parent changed during publication"):
            write_candidate(output, candidate)
        self.assertFalse((parent / "candidate").exists())
        self.assertTrue(
            (moved / "candidate/image/atomic/preflight.lock.json").is_file())

    def test_candidate_publication_never_replaces_a_racing_destination(self):
        candidate = self.candidate()
        parent = self.stage / "destination-race"
        parent.mkdir(mode=0o700)
        output = parent / "candidate"
        marker = output / "marker"
        real_publish = reconcile._rename_noreplace_at

        def race_destination(source_parent, source_name,
                             destination_parent, destination_name):
            if destination_name == output.name:
                os.mkdir(destination_name, mode=0o700,
                         dir_fd=destination_parent)
                marker.write_text("racing destination\n")
            return real_publish(
                source_parent, source_name,
                destination_parent, destination_name)

        with patch.object(reconcile, "_rename_noreplace_at",
                          side_effect=race_destination), \
                self.assertRaises(FileExistsError):
            write_candidate(output, candidate)
        self.assertEqual(marker.read_text(), "racing destination\n")
        self.assertEqual(
            list(parent.glob(".candidate.staging-*")), [])

    def test_cleanup_claim_refuses_a_swapped_unpublished_stage(self):
        candidate = self.candidate()
        parent = self.stage / "cleanup-claim-race"
        parent.mkdir(mode=0o700)
        output = parent / "candidate"
        displaced = parent / "displaced-staged-candidate"
        competitor = output / "marker"
        real_publish = reconcile._rename_noreplace_at
        cleanup_raced = False

        def race_cleanup_claim(source_parent, source_name,
                               destination_parent, destination_name):
            nonlocal cleanup_raced
            if destination_name == output.name:
                os.mkdir(destination_name, mode=0o700,
                         dir_fd=destination_parent)
                competitor.write_text("competing destination\n")
            elif (destination_name.startswith(".candidate.cleanup-")
                  and not cleanup_raced):
                cleanup_raced = True
                os.rename(
                    source_name, displaced.name,
                    src_dir_fd=source_parent, dst_dir_fd=source_parent)
                os.mkdir(source_name, mode=0o700, dir_fd=source_parent)
                replacement = parent / source_name / "marker"
                replacement.write_text("unrelated staging replacement\n")
            return real_publish(
                source_parent, source_name,
                destination_parent, destination_name)

        with patch.object(reconcile, "_rename_noreplace_at",
                          side_effect=race_cleanup_claim), \
                self.assertRaises(FileExistsError):
            write_candidate(output, candidate)
        self.assertTrue(cleanup_raced)
        self.assertEqual(competitor.read_text(), "competing destination\n")
        self.assertTrue(
            (displaced / "image/atomic/preflight.lock.json").is_file())
        replacements = list(parent.glob(".candidate.staging-*/marker"))
        self.assertEqual(len(replacements), 1)
        self.assertEqual(
            replacements[0].read_text(), "unrelated staging replacement\n")

    def test_cleanup_rechecks_private_claim_immediately_before_deletion(self):
        parent_path = self.stage / "post-claim-cleanup-race"
        parent_path.mkdir(mode=0o700)
        victim = parent_path / "victim"
        victim.mkdir(mode=0o700)
        identity = reconcile._directory_identity(victim.lstat())
        displaced = parent_path / "displaced-exact-victim"
        parent = os.open(
            parent_path, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        real_rmdir = reconcile._rmdir_claimed_at
        swapped = False

        def swap_claim(parent_fd, claimed, expected, descriptor=None):
            nonlocal swapped
            if not swapped:
                swapped = True
                os.rename(
                    claimed, displaced.name,
                    src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
                os.mkdir(claimed, mode=0o700, dir_fd=parent_fd)
                (parent_path / claimed / "marker").write_text(
                    "unrelated replacement\n")
            return real_rmdir(parent_fd, claimed, expected, descriptor)

        try:
            with patch.object(
                    reconcile, "_rmdir_claimed_at", side_effect=swap_claim), \
                    self.assertRaisesRegex(
                        ValueError, "cleanup alias changed before deletion"):
                reconcile._remove_empty_directory_at(
                    parent, victim.name, identity)
        finally:
            os.close(parent)
        self.assertTrue(swapped)
        self.assertTrue(displaced.is_dir())
        replacements = list(parent_path.glob(".candidate.cleanup-*/marker"))
        self.assertEqual(len(replacements), 1)
        self.assertEqual(
            replacements[0].read_text(), "unrelated replacement\n")

    def test_persistent_stage_open_failure_cleans_created_directory(self):
        candidate = self.candidate()
        parent = self.stage / "stage-open-failure"
        parent.mkdir(mode=0o700)
        output = parent / "candidate"
        real_open = os.open
        failures = 0

        def fail_every_stage_open(path, flags, *args, **kwargs):
            nonlocal failures
            if (isinstance(path, str)
                    and path.startswith(".candidate.staging-")):
                failures += 1
                raise OSError("forced stage open failure")
            return real_open(path, flags, *args, **kwargs)

        with patch.object(reconcile.os, "open", side_effect=fail_every_stage_open), \
                self.assertRaisesRegex(OSError, "forced stage open failure"):
            write_candidate(output, candidate)
        self.assertEqual(failures, 1)
        self.assertEqual(list(parent.iterdir()), [])

    def test_post_publication_name_swap_is_rejected_without_deleting_it(self):
        candidate = self.candidate()
        parent = self.stage / "post-publication-race"
        parent.mkdir(mode=0o700)
        output = parent / "candidate"
        displaced = parent / "published-candidate"
        marker = output / "marker"
        real_publish = reconcile._rename_noreplace_at

        def swap_after_publish(source_parent, source_name,
                               destination_parent, destination_name):
            result = real_publish(
                source_parent, source_name,
                destination_parent, destination_name)
            os.rename(
                destination_name, displaced.name,
                src_dir_fd=destination_parent, dst_dir_fd=destination_parent)
            os.mkdir(destination_name, mode=0o700, dir_fd=destination_parent)
            marker.write_text("unrelated replacement\n")
            return result

        with patch.object(reconcile, "_rename_noreplace_at",
                          side_effect=swap_after_publish), \
                patch.object(reconcile, "_remove_tree_at",
                             side_effect=AssertionError(
                                 "published destination cleanup attempted")), \
                self.assertRaisesRegex(
                    ValueError, "destination changed during publication"):
            write_candidate(output, candidate)
        self.assertEqual(marker.read_text(), "unrelated replacement\n")
        self.assertTrue(
            (displaced / "image/atomic/preflight.lock.json").is_file())


if __name__ == "__main__":
    unittest.main()
