"""Retained application inputs must be authenticated before extraction."""
import base64
import copy
import json
import hashlib
import os
import shutil
from contextlib import chdir
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch
import zipfile

from image.default_apps.provenance import (
    inspect_zip, predicate, require_statement, verification_command, verify,
)
from image.default_apps.attest import main as attest_main, require_selection
from image.default_apps.install import fetch_inputs, load


class ApplicationProvenance(unittest.TestCase):
    def test_image_fetch_reaches_authentication_with_a_clean_verifier_workspace(self):
        repository = Path(__file__).resolve().parents[2]
        pins = json.loads((repository / "image/toolchain/cosign.json").read_text())
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / ".cache").mkdir()
            for relative in ("image/toolchain/cosign.json", pins["public_key_path"]):
                target = root / relative
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(repository / relative, target)
            with patch.dict(os.environ, {"GITHUB_ACTIONS": "true", "RUNNER_ENVIRONMENT": "github-hosted"}), \
                 patch("image.default_apps.install.load", return_value=(
                     {"applications": {"terminal": {"artifact": {"id": 1}}}}, {"artifact": {"id": 2}})), \
                 patch("image.default_apps.install.fetch"), \
                 patch("image.toolchain.bootstrap_cosign.subprocess.run", side_effect=RuntimeError("fixture transport failure")):
                with self.assertRaisesRegex(RuntimeError, "fixture transport failure"):
                    fetch_inputs(root)
            self.assertTrue((root / ".cache/application-verifier-evidence/cosign-bootstrap/pins.json").is_file())

    def test_clean_intake_workspace_retains_a_bootstrap_failure(self):
        with tempfile.TemporaryDirectory() as directory, chdir(directory), \
             patch.dict(os.environ, {"GITHUB_ACTIONS": "true", "RUNNER_ENVIRONMENT": "github-hosted",
                 "GITHUB_REPOSITORY": "ThirdKeyAI/symbi-os", "GITHUB_EVENT_NAME": "workflow_dispatch",
                 "GITHUB_SHA": "1" * 40, "GITHUB_RUN_ID": "123", "GITHUB_REF": "refs/heads/test"}), \
             patch("image.default_apps.attest.read_json", return_value={}), \
             patch("image.default_apps.attest.require_selection"), \
             patch("image.default_apps.attest.bootstrap", side_effect=RuntimeError("fixture failure")):
            with self.assertRaisesRegex(RuntimeError, "fixture failure"):
                attest_main()
            result = json.loads(Path(".cache/application-provenance/output/result.json").read_text())
            self.assertIs(result["passed"], False)
            self.assertEqual(result["applications"], {})

    def selection(self):
        return {
            "run_id": 123, "source_commit": "1" * 40,
            "workflow": ".github/workflows/desktop-source-intake.yml",
            "artifact": {"id": 456, "name": "default-app-source-build-candidates",
                         "bytes": 100, "sha256": "2" * 64},
            "manifest_sha256": "3" * 64,
            "input_hashes": {"image/default_apps/source-inputs.json": "4" * 64},
        }

    def bundle(self, selected):
        statement = {"_type": "https://in-toto.io/Statement/v0.1",
                     "subject": [{"name": "applications.zip", "digest": {"sha256": "2" * 64}}],
                     "predicateType": "https://slsa.dev/provenance/v1",
                     "predicate": predicate(selected, "5" * 40, 789)}
        return {"dsseEnvelope": {"payloadType": "application/vnd.in-toto+json",
                "payload": base64.b64encode(json.dumps(statement).encode()).decode()}}, statement

    def test_terminal_selection_can_exclude_tolaria_without_admitting_unknown_apps(self):
        root = Path(__file__).resolve().parents[2]
        terminal = self.selection()
        relative = "image/default_apps/source-inputs.json"
        terminal["input_hashes"] = {relative: hashlib.sha256((root / relative).read_bytes()).hexdigest()}
        selected = {"schema": 1, "selected_for_release": False, "security_qualified": False,
                    "applications": {"terminal": terminal}}
        require_selection(selected, root)
        for names in ((), ("tolaria",), ("terminal", "unknown")):
            bad = copy.deepcopy(selected)
            bad["applications"] = {name: terminal for name in names}
            with self.subTest(names=names), self.assertRaises(ValueError):
                require_selection(bad, root)
        tolaria = copy.deepcopy(terminal)
        tolaria["workflow"] = ".github/workflows/tolaria-packages.yml"
        tolaria["artifact"]["name"] = "tolaria-managed-build-candidate"
        selected["applications"]["tolaria"] = tolaria
        require_selection(selected, root)

    def test_payload_requires_bundles_for_exactly_the_selected_apps(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            appdir = root / "image/default_apps"
            appdir.mkdir(parents=True)
            source = appdir / "source-inputs.json"
            source.write_bytes(b"fixture")
            terminal = self.selection()
            terminal["input_hashes"] = {"image/default_apps/source-inputs.json": hashlib.sha256(source.read_bytes()).hexdigest()}
            selected = {"schema": 1, "selected_for_release": False, "security_qualified": False,
                        "applications": {"terminal": terminal}}
            selection_path = appdir / "build-selection.json"
            selection_path.write_text(json.dumps(selected))
            lock = {"schema": 1, "development_included": True, "selected_for_release": False,
                    "security_qualified": False, "os_qualified": False,
                    "selection_sha256": hashlib.sha256(selection_path.read_bytes()).hexdigest(),
                    "signer": {"source_commit": "5" * 40, "run_id": 789, "ref": "refs/heads/test"},
                    "artifact": {}, "trusted_root": {}, "bundles": {"terminal": {}}}
            lock_path = appdir / "development-payload.lock.json"
            lock_path.write_text(json.dumps(lock))
            self.assertEqual(load(root)[0], selected)
            for bundles in ({}, {"terminal": {}, "tolaria": {}}):
                lock["bundles"] = bundles
                lock_path.write_text(json.dumps(lock))
                with self.subTest(bundles=bundles), self.assertRaises(ValueError):
                    load(root)

    def test_provenance_binds_producer_inputs_manifest_and_signer(self):
        selected = self.selection()
        bundle, statement = self.bundle(selected)
        require_statement(bundle, selected, "5" * 40, 789)
        for change in ("statement_type", "subject", "producer", "manifest", "input", "signer"):
            bad = copy.deepcopy(statement)
            if change == "statement_type":
                bad["_type"] = "https://example.invalid/statement"
            elif change == "subject":
                bad["subject"][0]["digest"]["sha256"] = "0" * 64
            else:
                p = bad["predicate"]
                if change == "producer": p["buildDefinition"]["externalParameters"]["source_commit"] = "0" * 40
                if change == "manifest": p["buildDefinition"]["externalParameters"]["manifest_sha256"] = "0" * 64
                if change == "input": p["buildDefinition"]["externalParameters"]["input_hashes"] = {}
                if change == "signer": p["runDetails"]["builder"]["id"] += "wrong"
            modified = copy.deepcopy(bundle)
            modified["dsseEnvelope"]["payload"] = base64.b64encode(json.dumps(bad).encode()).decode()
            with self.subTest(change=change), self.assertRaises(ValueError):
                require_statement(modified, selected, "5" * 40, 789)

    def test_verifier_requires_exact_identity_sha_and_transparency(self):
        command = verification_command(Path("/cosign"), Path("/bundle.json"),
            Path("/trusted-root.json"), "2" * 64, "refs/heads/card/P0-03-desktop-refresh", "5" * 40)
        self.assertIn("verify-blob-attestation", command)
        self.assertIn("--certificate-github-workflow-sha", command)
        self.assertIn("--trusted-root", command)
        self.assertIn("--check-claims=true", command)
        self.assertNotIn("--certificate-identity-regexp", command)
        self.assertFalse(any("insecure" in item or "ignore" in item for item in command))

    def test_archive_rejects_paths_links_duplicates_and_unbounded_members(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "candidate.zip"
            for bad in ("../escape", "/absolute", "a/../escape", "a\\escape"):
                with zipfile.ZipFile(path, "w") as z: z.writestr(bad, b"x")
                with self.subTest(path=bad), self.assertRaises(ValueError): inspect_zip(path)
            link = zipfile.ZipInfo("link")
            link.create_system = 3
            link.external_attr = 0o120777 << 16
            with zipfile.ZipFile(path, "w") as z: z.writestr(link, "target")
            with self.assertRaises(ValueError): inspect_zip(path)
            with zipfile.ZipFile(path, "w") as z:
                z.writestr("manifest.json", b"{}")
                z.writestr("app/bin", b"ELF")
            self.assertEqual(inspect_zip(path), {"manifest.json", "app/bin"})

    def test_signature_failure_stops_before_archive_inspection(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            def fixture(name):
                raw = (name + " fixture").encode(); path = root / name; path.write_bytes(raw)
                return path, {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}
            archive, archive_pin = fixture("archive")
            bundle, bundle_pin = fixture("bundle")
            trusted, trusted_pin = fixture("trusted")
            tool, tool_pin = fixture("tool")
            selected = self.selection(); selected["artifact"] = archive_pin
            signer = {"bundle": bundle_pin, "trusted_root": trusted_pin,
                      "ref": "refs/heads/card/P0-03-desktop-refresh", "source_commit": "5" * 40, "run_id": 789}
            with patch("image.default_apps.provenance.subprocess.run", side_effect=subprocess.CalledProcessError(1, "cosign")), \
                 patch("image.default_apps.provenance.inspect_zip") as inspect:
                with self.assertRaises(subprocess.CalledProcessError):
                    verify(archive, bundle, trusted, selected, signer, tool, tool_pin, root / "verify.log")
                inspect.assert_not_called()


if __name__ == "__main__":
    unittest.main()
