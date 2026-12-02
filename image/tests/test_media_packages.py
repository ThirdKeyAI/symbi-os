"""Closed media-package selection, offline install and playback boundaries."""
import ast
import configparser
import copy
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
import warnings
import zipfile

from image.desktop_packages.media_contract import (
    FEDORA,
    FUSION,
    MEDIA_PROMOTED_ARTIFACT_NAME,
    MEDIA_RECOVERY_SOURCE,
    MAX_MEDIA_ARCHIVE_OVERHEAD_BYTES,
    MAX_MEDIA_ARTIFACT_BYTES,
    MAX_MEDIA_EXPANDED_BYTES,
    MAX_MEDIA_MANIFEST_BYTES,
    MAX_MEDIA_RPM_PAYLOAD_BYTES,
    media_selection_digest,
    normalize_source_rpm_identity,
    offline_install_command,
    require_media_desktop_overlap,
    require_media_artifact_metadata,
    require_media_image_binding,
    require_media_lock,
    require_source_release_match,
)
from image.desktop_packages.media_closure_recovery import (
    EXPECTED_STEPS,
    recover,
    require_recovery_producer_metadata,
)
from image.desktop_packages.media_closure import (
    PinnedPublicHTTPSHandler,
    PublicAddressResolver,
    require_media_producer_platform,
    require_public_https,
)
from image.desktop_packages.media_inputs import unpack_media_bundle
from image.desktop_packages.media_install import (
    require_additive_inventory,
    require_media_install_platform,
    require_source_identity,
    trust_snapshot,
)
from image.desktop_packages.media_closure_contract import (
    require_candidate_manifest,
    require_candidate_request,
    require_media_repositories,
)
from image.desktop_packages.media_closure_hosted import (
    HOSTED_BOUNDED_SECONDS,
    HOSTED_NON_COMMAND_RESERVE_SECONDS,
    HOSTED_SERVICE_TIMEOUT_SECONDS,
)
from image.desktop_packages.media_playback import (
    PLAYBACK_FIXTURE_SHA256,
    PLAYBACK_LIMITS,
    PLAYBACK_SCOPE,
    require_playback_report,
    write_fixtures,
)
from image.desktop.recipe import render_desktop


ROOT = Path(__file__).resolve().parents[2]


def recovery_api_fixtures(selected):
    def artifact(evidence=False):
        prefix = "evidence_" if evidence else "artifact_"
        return {
            "id": (selected[prefix + "artifact_id"] if evidence
                   else selected["artifact_id"]),
            "name": ("media-closure-evidence" if evidence
                     else selected["artifact_name"]),
            "size_in_bytes": (selected[prefix + "artifact_bytes"] if evidence
                              else selected["artifact_bytes"]),
            "digest": "sha256:" + (selected[prefix + "artifact_sha256"] if evidence
                                    else selected["artifact_sha256"]),
            "expired": False,
            "created_at": (selected[prefix + "artifact_created_at"] if evidence
                           else selected["artifact_created_at"]),
            "expires_at": (selected[prefix + "artifact_expires_at"] if evidence
                           else selected["artifact_expires_at"]),
            "workflow_run": {
                "id": selected["run_id"],
                "head_sha": selected["head_sha"],
                "repository_id": 1472078858,
                "head_repository_id": 1472078858,
                "head_branch": "card/P0-integration-next",
            },
        }

    run = {
        "id": selected["run_id"],
        "run_attempt": 1,
        "event": "workflow_dispatch",
        "status": "completed",
        "conclusion": "failure",
        "head_sha": selected["head_sha"],
        "head_branch": "card/P0-integration-next",
        "path": ".github/workflows/media-closure.yml",
        "workflow_id": 433486442,
        "repository": {"id": 1472078858, "full_name": "ThirdKeyAI/symbi-os"},
    }
    jobs = {
        "total_count": 1,
        "jobs": [{
            "id": selected["job_id"],
            "run_id": selected["run_id"],
            "run_attempt": 1,
            "head_sha": selected["head_sha"],
            "name": "produce",
            "status": "completed",
            "conclusion": "failure",
            "steps": [{"number": number, "name": name, "status": "completed",
                       "conclusion": conclusion}
                      for number, name, conclusion in EXPECTED_STEPS],
        }],
    }
    return artifact(), artifact(True), run, jobs


class MediaPackageLock(unittest.TestCase):
    def setUp(self):
        self.lock = json.loads((ROOT / "image/desktop_packages/media-rpms.lock.json").read_text())
        self.pins = json.loads((ROOT / "image/base-images.json").read_text())
        self.trust = json.loads((ROOT / "image/desktop_packages/trust.json").read_text())

    def ready_fixture(self):
        lock = copy.deepcopy(self.lock)
        roots = lock["root_packages"]
        lock["status"] = "ready-for-offline-image-install"
        lock["install_ready"] = True
        lock["image_source_commit"] = None
        lock["closure"] = {
            "complete": True,
            "packages": copy.deepcopy(roots),
            "artifact": {
                "id": 1,
                "name": "media-rpms-fedora-45-x86_64",
                "producer": {
                    "repository": "ThirdKeyAI/symbi-os",
                    "workflow": ".github/workflows/media-closure.yml",
                    "run_id": 2,
                    "head_sha": "c" * 40,
                },
                "resolution_base": lock["resolution_base"],
                "bytes": 100,
                "sha256": "3" * 64,
                "manifest_sha256": "4" * 64,
                "expires_at": "2099-01-01T00:00:00Z",
            },
            "reason": None,
        }
        lock["source_inputs"] = [
            {"source_rpm": roots[0]["source_rpm"], "expected_key_fingerprint": FUSION,
             "status": "authenticated", "name": "mplayer", "epoch": "0",
             "version": roots[0]["version"], "release": roots[0]["release"], "arch": "src",
             "nevra": "mplayer-" + roots[0]["version"] + "-" + roots[0]["release"] + ".src",
             "filename": roots[0]["source_rpm"], "bytes": 100, "sha256": "1" * 64,
             "signature_verified": True, "key_fingerprint": FUSION},
            {"source_rpm": roots[2]["source_rpm"], "expected_key_fingerprint": FEDORA,
             "status": "authenticated", "name": "mpv", "epoch": "0",
             "version": roots[2]["version"], "release": roots[2]["release"], "arch": "src",
             "nevra": "mpv-" + roots[2]["version"] + "-" + roots[2]["release"] + ".src",
             "filename": roots[2]["source_rpm"], "bytes": 100, "sha256": "2" * 64,
             "signature_verified": True, "key_fingerprint": FEDORA},
        ]
        return lock

    def pending_fixture(self):
        lock = copy.deepcopy(self.lock)
        lock["status"] = "blocked-missing-media-closure-and-authenticated-sources"
        lock["install_ready"] = False
        lock["image_source_commit"] = None
        lock["closure"] = {
            "complete": False,
            "packages": [],
            "artifact": None,
            "reason": (
                "The retained aggregate candidate artifact does not prove the exact additive "
                "MPlayer and mpv dependency closure"),
        }
        lock["source_inputs"] = [
            {
                "source_rpm": slot["source_rpm"],
                "expected_key_fingerprint": slot["expected_key_fingerprint"],
                "status": "missing-authenticated-source-rpm",
                "filename": None,
                "bytes": None,
                "sha256": None,
                "signature_verified": False,
            }
            for slot in lock["source_inputs"]
        ]
        return lock

    def artifact_api_fixture(self, lock):
        artifact = lock["closure"]["artifact"]
        return ({
            "id": artifact["id"],
            "name": artifact["name"],
            "size_in_bytes": artifact["bytes"],
            "digest": "sha256:" + artifact["sha256"],
            "expired": False,
            "expires_at": artifact["expires_at"],
            "workflow_run": {
                "id": artifact["producer"]["run_id"],
                "head_sha": artifact["producer"]["head_sha"],
            },
        }, {
            "id": artifact["producer"]["run_id"],
            "head_sha": artifact["producer"]["head_sha"],
            "path": artifact["producer"]["workflow"],
            "repository": {"full_name": artifact["producer"]["repository"]},
            "status": "completed",
            "conclusion": "success",
        })

    def producer_request_fixture(self):
        return {
            "schema": 1,
            "release": self.lock["release"],
            "architecture": self.lock["architecture"],
            "resolution_base": self.lock["resolution_base"],
            "requirements": ["mplayer", "mpv"],
            "root_packages": copy.deepcopy(self.lock["root_packages"]),
            "trusted_keys": copy.deepcopy(self.lock["trusted_keys"]),
            "source_lock_sha256": hashlib.sha256(
                (ROOT / "image/desktop_packages/media-rpms.lock.json").read_bytes()).hexdigest(),
        }

    def producer_manifest_fixture(self, request):
        ready = self.ready_fixture()
        sources = [
            {name: row[name] for name in (
                "name", "epoch", "version", "release", "arch", "nevra", "filename",
                "bytes", "sha256", "signature_verified", "key_fingerprint")}
            for row in ready["source_inputs"]
        ]
        return {
            "schema": 1,
            "passed": True,
            "dedicated_media_closure": True,
            "package_transaction_attempted": False,
            "installed_packages_unchanged": True,
            "requirements": request["requirements"],
            "packages": copy.deepcopy(request["root_packages"]),
            "source_packages": sources,
            "negative_controls": {
                key: {"missing_key_rejected": True, "wrong_key_rejected": True,
                      "tampered_package_rejected": True}
                for key in (FEDORA, FUSION)
            },
            "packages_selected": False,
            "security_qualified": False,
            "os_qualified": False,
            "scope": (
                "Authenticated media-only candidates and source RPMs; no package transaction, "
                "program execution, security clearance or OS selection"),
        }

    def bind_archive(self, lock, archive, manifest_raw):
        artifact = lock["closure"]["artifact"]
        artifact["bytes"] = archive.stat().st_size
        artifact["sha256"] = hashlib.sha256(archive.read_bytes()).hexdigest()
        artifact["manifest_sha256"] = hashlib.sha256(manifest_raw).hexdigest()

    def write_archive(self, archive, lock, manifest_raw, *, duplicate=False,
                      traverse=False, symlink=False):
        sources = [
            {name: slot[name] for name in
             ("name", "epoch", "version", "release", "arch", "nevra", "filename", "bytes",
              "sha256", "signature_verified", "key_fingerprint")}
            for slot in lock["source_inputs"]
        ]
        regular = ["rpms/" + row["filename"] for row in lock["closure"]["packages"]]
        regular += ["srpms/" + row["filename"] for row in sources]
        with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED) as bundle:
            bundle.writestr("manifest.json", manifest_raw)
            if duplicate:
                with warnings.catch_warnings():
                    warnings.simplefilter("ignore", UserWarning)
                    bundle.writestr("manifest.json", manifest_raw)
            for index, name in enumerate(regular):
                if traverse and index == 0:
                    name = "../escape.rpm"
                if symlink and index == 0:
                    row = zipfile.ZipInfo(name)
                    row.external_attr = (stat.S_IFLNK | 0o777) << 16
                    bundle.writestr(row, "target")
                else:
                    bundle.writestr(name, b"x")
        self.bind_archive(lock, archive, manifest_raw)

    def test_exact_two_signer_roots_and_authenticated_closure_are_selected(self):
        self.assertTrue(require_media_lock(
            self.lock, ROOT, self.pins, self.trust, require_ready=True))
        roots = {row["name"]: row for row in self.lock["root_packages"]}
        self.assertEqual(set(roots), {"mplayer", "mplayer-common", "mpv"})
        self.assertEqual(roots["mplayer"]["key_fingerprint"], FUSION)
        self.assertEqual(roots["mplayer-common"]["key_fingerprint"], FUSION)
        self.assertEqual(roots["mpv"]["key_fingerprint"], FEDORA)
        self.assertEqual({row["key_fingerprint"] for row in roots.values()}, {FEDORA, FUSION})
        self.assertTrue(self.lock["install_ready"])
        self.assertTrue(self.lock["closure"]["complete"])
        self.assertFalse(self.lock["security_evidence"]["cleared"])
        self.assertEqual(self.lock["playback_qualified"], {"generic": False, "nvidia": False})
        self.assertIsNone(self.lock["image_source_commit"])

    def test_only_exact_authenticated_compat_lua_bytes_may_overlap_desktop_packages(self):
        desktop = json.loads(
            (ROOT / "image/desktop_packages/desktop-tools.lock.json").read_text())
        packages = desktop["selected_packages"]
        shared = require_media_desktop_overlap(self.lock["closure"]["packages"], packages)
        self.assertEqual([row["name"] for row in shared], ["compat-lua-libs"])
        self.assertEqual(shared[0], next(
            row for row in packages if row["name"] == "compat-lua-libs"))

        mutations = []
        changed = copy.deepcopy(packages)
        next(row for row in changed if row["name"] == "compat-lua-libs")["sha256"] = "0" * 64
        mutations.append((self.lock["closure"]["packages"], changed))
        changed = copy.deepcopy(packages)
        changed[:] = [row for row in changed if row["name"] != "compat-lua-libs"]
        mutations.append((self.lock["closure"]["packages"], changed))
        changed = copy.deepcopy(self.lock["closure"]["packages"])
        changed.append(copy.deepcopy(changed[1]))
        mutations.append((changed, packages))
        for media, tools in mutations:
            with self.subTest(media=len(media), tools=len(tools)), self.assertRaises(ValueError):
                require_media_desktop_overlap(media, tools)

    def test_current_discovery_summary_binds_all_rows_and_keeps_qualification_false(self):
        discovery = self.lock["discovery"]
        summary = json.loads((ROOT / discovery["result_path"]).read_text())
        self.assertEqual(discovery["source_commit"], summary["producer"]["head_sha"])
        self.assertEqual(discovery["source_tree"], summary["producer"]["head_tree"])
        self.assertEqual(discovery["run_id"], summary["producer"]["run_id"])
        self.assertEqual(discovery["candidate_artifact"], summary["artifact"])
        self.assertEqual(discovery["manifest_sha256"], summary["manifest_sha256"])
        self.assertEqual(len(summary["packages"]), 39)
        self.assertEqual(len({row["filename"] for row in summary["packages"]}), 39)
        roots = {row["name"]: row for row in self.lock["root_packages"]}
        retained = {row["name"]: row for row in summary["packages"]}
        self.assertEqual(roots, {name: retained[name] for name in roots})
        self.assertEqual(roots["mplayer"]["release"], "0.27.r38544.20261101.7bee813.fc45")
        for field in ("packages_selected", "security_qualified", "os_qualified", "release_qualified"):
            self.assertFalse(summary[field])

    def test_package_source_release_signer_base_and_cve_bindings_fail_closed(self):
        mutations = []
        changed = copy.deepcopy(self.lock); changed["root_packages"][0]["sha256"] = "0" * 64; mutations.append(changed)
        changed = copy.deepcopy(self.lock); changed["root_packages"][0]["source_rpm"] = "mplayer-9-9.src.rpm"; mutations.append(changed)
        changed = copy.deepcopy(self.lock); changed["root_packages"][2]["key_fingerprint"] = FUSION; mutations.append(changed)
        changed = copy.deepcopy(self.lock); changed["target_bases"]["generic"] = self.pins["variants"]["nvidia"]["image"]; mutations.append(changed)
        changed = copy.deepcopy(self.lock); changed["security_evidence"]["packages"][0]["release"] = "0.unreviewed"; mutations.append(changed)
        changed = copy.deepcopy(self.lock); changed["security_evidence"]["packages"][0]["sha256"] = "f" * 64; mutations.append(changed)
        changed = copy.deepcopy(self.lock); changed["security_evidence"]["cleared"] = True; mutations.append(changed)
        changed = copy.deepcopy(self.lock); changed["source_inputs"][0]["sha256"] = "x" * 64; mutations.append(changed)
        changed = copy.deepcopy(self.lock); changed["install_ready"] = False; mutations.append(changed)
        changed = copy.deepcopy(self.lock); changed["closure"]["complete"] = False; mutations.append(changed)
        for lock in mutations:
            with self.subTest(lock=lock), self.assertRaises(ValueError):
                require_media_lock(lock, ROOT, self.pins, self.trust)

    def test_retained_cve_search_is_exactly_bound_and_never_claims_clearance(self):
        roots = {row["name"]: row for row in self.lock["root_packages"]}
        evidence = {row["name"]: row for row in self.lock["security_evidence"]["packages"]}
        self.assertEqual(set(evidence), {"mplayer", "mpv"})
        for name, row in evidence.items():
            package = roots[name]
            self.assertEqual((row["version"], row["release"], row["source_rpm"]),
                             (package["version"], package["release"], package["source_rpm"]))
            self.assertFalse(row["package_version_assessed"])
            self.assertTrue((ROOT / row["path"]).is_file())

    def test_rehashed_request_manifest_cannot_redirect_the_retained_cve_evidence(self):
        lock = copy.deepcopy(self.lock)
        paths = [lock["discovery"]["result_path"],
                 lock["security_evidence"]["request_manifest"]["path"],
                 *[row["path"] for row in lock["security_evidence"]["packages"]]]
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for relative in paths:
                target = root / relative; target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes((ROOT / relative).read_bytes())
            binding = lock["security_evidence"]["request_manifest"]
            manifest_path = root / binding["path"]
            manifest = json.loads(manifest_path.read_text())
            next(row for row in manifest["requests"] if row["query"] == "MPlayer")["url"] = \
                "https://example.invalid/not-cve-bz"
            raw = (json.dumps(manifest, indent=2) + "\n").encode()
            manifest_path.write_bytes(raw)
            binding["bytes"] = len(raw); binding["sha256"] = hashlib.sha256(raw).hexdigest()
            with self.assertRaises(ValueError):
                require_media_lock(lock, root, self.pins, self.trust)

    def test_rehashed_discovery_summary_cannot_replace_the_successful_run(self):
        lock = copy.deepcopy(self.lock)
        paths = [lock["discovery"]["result_path"],
                 lock["security_evidence"]["request_manifest"]["path"],
                 *[row["path"] for row in lock["security_evidence"]["packages"]]]
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for relative in paths:
                target = root / relative; target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes((ROOT / relative).read_bytes())
            binding = lock["discovery"]
            summary_path = root / binding["result_path"]
            summary = json.loads(summary_path.read_text())
            summary["producer"]["run_id"] += 1
            raw = (json.dumps(summary, indent=2) + "\n").encode()
            summary_path.write_bytes(raw)
            binding["result_bytes"] = len(raw)
            binding["result_sha256"] = hashlib.sha256(raw).hexdigest()
            binding["run_id"] = summary["producer"]["run_id"]
            with self.assertRaises(ValueError):
                require_media_lock(lock, root, self.pins, self.trust)

    def test_each_package_is_bound_to_its_exact_cve_bz_product_response(self):
        lock = copy.deepcopy(self.lock)
        mplayer, mpv = lock["security_evidence"]["packages"]
        for name in ("query", "path", "bytes", "sha256"):
            mplayer[name], mpv[name] = mpv[name], mplayer[name]
        with self.assertRaises(ValueError):
            require_media_lock(lock, ROOT, self.pins, self.trust)

    def test_only_a_complete_closure_and_authenticated_sources_open_the_gate(self):
        lock = self.ready_fixture()
        self.assertTrue(require_media_lock(lock, ROOT, self.pins, self.trust, require_ready=True))
        for change in ("source-hash", "source-signer", "missing-root", "artifact", "commit", "path"):
            bad = copy.deepcopy(lock)
            if change == "source-hash": bad["source_inputs"][0]["sha256"] = "x" * 64
            elif change == "source-signer": bad["source_inputs"][0]["key_fingerprint"] = FEDORA
            elif change == "missing-root": bad["closure"]["packages"].pop()
            elif change == "artifact": bad["closure"]["artifact"]["bytes"] = 0
            elif change == "commit": bad["image_source_commit"] = "not-a-commit"
            else: bad["closure"]["packages"][0]["version"] = "../escape"
            with self.subTest(change=change), self.assertRaises(ValueError):
                require_media_lock(bad, ROOT, self.pins, self.trust, require_ready=True)

    def test_ready_lock_can_be_built_then_relinked_to_the_resulting_image_commit(self):
        lock = self.ready_fixture()
        self.assertTrue(require_media_lock(lock, ROOT, self.pins, self.trust, require_ready=True))
        selected = media_selection_digest(lock)
        relinked = copy.deepcopy(lock); relinked["image_source_commit"] = "b" * 40
        self.assertTrue(require_media_lock(relinked, ROOT, self.pins, self.trust, require_ready=True))
        self.assertEqual(media_selection_digest(relinked), selected)
        manifest = {"media_selection_sha256": selected}
        require_media_image_binding(relinked, manifest, "b" * 40)
        for changed_lock, changed_manifest, commit in (
                (lock, manifest, "b" * 40),
                (relinked, manifest, "d" * 40),
                (relinked, {"media_selection_sha256": "0" * 64}, "b" * 40)):
            with self.assertRaises(ValueError):
                require_media_image_binding(changed_lock, changed_manifest, commit)
        changed = copy.deepcopy(lock); changed["root_packages"][0]["sha256"] = "0" * 64
        self.assertNotEqual(media_selection_digest(changed), selected)

    def test_ready_artifact_is_bound_to_exact_successful_producer_metadata(self):
        lock = self.ready_fixture()
        artifact, run = self.artifact_api_fixture(lock)
        require_media_artifact_metadata(lock, artifact, run)
        mutations = []
        for target, field, value in (
                ("artifact", "name", "other"),
                ("artifact", "size_in_bytes", 99),
                ("artifact", "digest", "sha256:" + "0" * 64),
                ("artifact", "expired", True),
                ("artifact", "expires_at", "2020-01-01T00:00:00Z"),
                ("run", "path", ".github/workflows/other.yml"),
                ("run", "head_sha", "d" * 40),
                ("run", "conclusion", "failure")):
            changed_artifact, changed_run = copy.deepcopy(artifact), copy.deepcopy(run)
            (changed_artifact if target == "artifact" else changed_run)[field] = value
            mutations.append((changed_artifact, changed_run))
        for changed_artifact, changed_run in mutations:
            with self.subTest(artifact=changed_artifact, run=changed_run), self.assertRaises(ValueError):
                require_media_artifact_metadata(lock, changed_artifact, changed_run)
        changed_artifact = copy.deepcopy(artifact)
        changed_artifact["workflow_run"]["id"] = 3
        with self.assertRaises(ValueError):
            require_media_artifact_metadata(lock, changed_artifact, run)
        changed_run = copy.deepcopy(run)
        changed_run["repository"]["full_name"] = "ThirdKeyAI/other"
        with self.assertRaises(ValueError):
            require_media_artifact_metadata(lock, artifact, changed_run)

    def test_ready_artifact_contract_binds_workflow_run_head_name_and_base(self):
        lock = self.ready_fixture()
        for change in ("workflow", "run", "head", "name", "base", "expiry"):
            bad = copy.deepcopy(lock)
            artifact = bad["closure"]["artifact"]
            if change == "workflow": artifact["producer"]["workflow"] = ".github/workflows/other.yml"
            elif change == "run": artifact["producer"]["run_id"] = 0
            elif change == "head": artifact["producer"]["head_sha"] = "not-a-commit"
            elif change == "name": artifact["name"] = "other"
            elif change == "base": artifact["resolution_base"] = bad["target_bases"]["nvidia"]
            else: artifact["expires_at"] = "not-a-timestamp"
            with self.subTest(change=change), self.assertRaises(ValueError):
                require_media_lock(bad, ROOT, self.pins, self.trust, require_ready=True)

    def test_promoted_artifact_contract_binds_the_exact_recovery_lineage(self):
        lock = self.ready_fixture()
        artifact = lock["closure"]["artifact"]
        artifact["name"] = MEDIA_PROMOTED_ARTIFACT_NAME
        artifact["producer"]["recovered_from"] = {
            "run_id": MEDIA_RECOVERY_SOURCE["run_id"],
            "head_sha": MEDIA_RECOVERY_SOURCE["head_sha"],
            "artifact_id": MEDIA_RECOVERY_SOURCE["artifact_id"],
            "artifact_sha256": MEDIA_RECOVERY_SOURCE["artifact_sha256"],
        }
        require_media_lock(lock, ROOT, self.pins, self.trust, require_ready=True)
        for field, value in (
                ("run_id", MEDIA_RECOVERY_SOURCE["run_id"] + 1),
                ("head_sha", "0" * 40),
                ("artifact_id", MEDIA_RECOVERY_SOURCE["artifact_id"] + 1),
                ("artifact_sha256", "0" * 64)):
            changed = copy.deepcopy(lock)
            changed["closure"]["artifact"]["producer"]["recovered_from"][field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                require_media_lock(changed, ROOT, self.pins, self.trust, require_ready=True)

    def test_media_only_producer_request_and_manifest_preserve_closed_claims(self):
        request = self.producer_request_fixture()
        manifest = self.producer_manifest_fixture(request)
        self.assertTrue(require_candidate_request(request))
        self.assertTrue(require_candidate_manifest(manifest, request))
        for change in ("selection", "security", "transaction", "root", "source", "control"):
            bad = copy.deepcopy(manifest)
            if change == "selection": bad["packages_selected"] = True
            elif change == "security": bad["security_qualified"] = True
            elif change == "transaction": bad["package_transaction_attempted"] = True
            elif change == "root": bad["packages"].remove(request["root_packages"][2])
            elif change == "source": bad["source_packages"].pop()
            else: bad["negative_controls"][FEDORA]["wrong_key_rejected"] = False
            with self.subTest(change=change), self.assertRaises(ValueError):
                require_candidate_manifest(bad, request)

    def test_media_closure_accepts_mixed_case_rpm_names(self):
        request = self.producer_request_fixture()
        manifest = self.producer_manifest_fixture(request)
        package = {
            "name": "libXpresent", "epoch": "0", "version": "1.0.0",
            "release": "29.fc45", "arch": "x86_64",
            "nevra": "libXpresent-1.0.0-29.fc45.x86_64",
            "vendor": "Fedora Project", "license": "MIT",
            "source_rpm": "libXpresent-1.0.0-29.fc45.src.rpm",
            "filename": "libXpresent-1.0.0-29.fc45.x86_64.rpm", "bytes": 100,
            "sha256": "3" * 64, "signature_verified": True,
            "key_fingerprint": FEDORA,
        }
        manifest["packages"].append(package)
        self.assertTrue(require_candidate_manifest(manifest, request))

    def test_sourcepackage_header_is_required_before_source_identity_normalization(self):
        cases = (
            ("mplayer", "1.5.1", "0.27.r38544.20261101.7bee813.fc45", "x86_64", 0),
            ("mpv", "0.41.0", "10.fc45", "i686", 1),
        )
        locked_sources = self.ready_fixture()["source_inputs"]
        for name, version, release, arch, locked_index in cases:
            identity = [name, "0", version, release, arch,
                        f"{name}-{version}-{release}.{arch}", "1"]
            with self.subTest(name=name, arch=arch):
                canonical = {
                    "name": name, "epoch": "0", "version": version,
                    "release": release, "arch": "src",
                    "nevra": f"{name}-{version}-{release}.src",
                }
                self.assertEqual(normalize_source_rpm_identity(identity), canonical)
                self.assertTrue(require_source_identity(
                    "\t".join(identity), locked_sources[locked_index]))
        for false_value in ("0", "(none)", ""):
            identity = ["mpv", "0", "0.41.0", "10.fc45", "i686",
                        "mpv-0.41.0-10.fc45.i686", false_value]
            with self.subTest(source_package=false_value), self.assertRaises(ValueError):
                require_source_identity("\t".join(identity), locked_sources[1])

    def test_media_producer_accepts_only_the_selected_fedora_platform(self):
        require_media_producer_platform(
            {"ID": "secureblue", "ID_LIKE": "fedora", "VERSION_ID": "45"},
            "x86_64",
        )
        require_media_producer_platform({"ID": "fedora", "VERSION_ID": "45"}, "x86_64")
        rejected = (
            ({"ID": "unrelated", "ID_LIKE": "fedora", "VERSION_ID": "45"}, "x86_64"),
            ({"ID": "secureblue", "ID_LIKE": "not-fedora", "VERSION_ID": "45"}, "x86_64"),
            ({"ID": "secureblue", "ID_LIKE": "fedora", "VERSION_ID": "44"}, "x86_64"),
            ({"ID": "secureblue", "ID_LIKE": "fedora", "VERSION_ID": "45"}, "aarch64"),
        )
        for release, machine in rejected:
            with self.subTest(release=release, machine=machine), self.assertRaises(ValueError):
                require_media_producer_platform(release, machine)

    def test_staged_media_producer_uses_the_standalone_fedora_family_contract(self):
        hosted_path = ROOT / "image/desktop_packages/media_closure_hosted.py"
        assignments = [
            node for node in ast.walk(ast.parse(hosted_path.read_text()))
            if isinstance(node, ast.Assign)
            and any(isinstance(target, ast.Name) and target.id == "paths"
                    for target in node.targets)
        ]
        self.assertEqual(len(assignments), 1)
        declared = ast.literal_eval(assignments[0].value)
        python_inputs = {
            name: relative for name, relative in declared.items()
            if name.endswith(".py")
        }
        self.assertEqual(python_inputs, {
            "media_closure.py": "image/desktop_packages/media_closure.py",
            "media_closure_contract.py":
                "image/desktop_packages/media_closure_contract.py",
            "media_contract.py": "image/desktop_packages/media_contract.py",
            "contract.py": "image/desktop_packages/contract.py",
            "guest_inventory.py": "image/hyprland/guest_inventory.py",
            "bounded_process.py": "image/launcher/probes/bounded_process.py",
        })

        with tempfile.TemporaryDirectory() as directory:
            stage = Path(directory)
            for name, relative in python_inputs.items():
                shutil.copyfile(ROOT / relative, stage / name)
            probe = """
import importlib
from pathlib import Path
import sys

stage = Path(sys.argv[1]).resolve()
sys.path.insert(0, str(stage))
producer = importlib.import_module("media_closure")
if Path(producer.__file__).resolve().parent != stage:
    raise RuntimeError("Media producer was not imported from isolated staging")
if producer.require_fedora_family.__module__ != "guest_inventory":
    raise RuntimeError("Media producer did not use its standalone fallback import")
producer.require_media_producer_platform(
    {"ID": "secureblue", "ID_LIKE": "fedora", "VERSION_ID": "45"},
    "x86_64",
)
try:
    producer.require_media_producer_platform(
        {"ID": "unrelated", "ID_LIKE": "fedora", "VERSION_ID": "45"},
        "x86_64",
    )
except ValueError:
    pass
else:
    raise RuntimeError("Unrelated Fedora derivative was accepted")
"""
            subprocess.run(
                [sys.executable, "-I", "-c", probe, str(stage)],
                cwd=stage,
                stdin=subprocess.DEVNULL,
                check=True,
                timeout=10,
            )

    def test_media_payload_limits_are_one_safe_producer_to_consumer_contract(self):
        self.assertEqual(MAX_MEDIA_ARTIFACT_BYTES, 2 * 1024**3)
        self.assertEqual(MAX_MEDIA_EXPANDED_BYTES + MAX_MEDIA_ARCHIVE_OVERHEAD_BYTES,
                         MAX_MEDIA_ARTIFACT_BYTES)
        self.assertEqual(MAX_MEDIA_RPM_PAYLOAD_BYTES + MAX_MEDIA_MANIFEST_BYTES,
                         MAX_MEDIA_EXPANDED_BYTES)
        request = self.producer_request_fixture()
        manifest = self.producer_manifest_fixture(request)
        for row in manifest["source_packages"]:
            row["bytes"] = 1024**3
        with self.assertRaisesRegex(ValueError, "payload exceeds"):
            require_candidate_manifest(manifest, request)

        lock = self.ready_fixture()
        for row in lock["source_inputs"]:
            row["bytes"] = 1024**3
        with self.assertRaisesRegex(ValueError, "payload exceeds"):
            require_media_lock(lock, ROOT, self.pins, self.trust, require_ready=True)
        lock = self.ready_fixture()
        lock["closure"]["artifact"]["bytes"] = MAX_MEDIA_ARTIFACT_BYTES + 1
        with self.assertRaisesRegex(ValueError, "artifact binding"):
            require_media_lock(lock, ROOT, self.pins, self.trust, require_ready=True)
        workflow = (ROOT / ".github/workflows/media-closure.yml").read_text()
        self.assertIn("compression-level: 0", workflow)

    def test_media_only_repositories_include_exact_binary_and_source_channels(self):
        path = ROOT / "image/desktop_packages/media.repo"
        declared = path.read_text()
        self.assertTrue(require_media_repositories(declared) is None)
        parser = configparser.ConfigParser(interpolation=None)
        parser.read_string(declared)
        for section in parser.sections():
            for option in tuple(parser[section]):
                changed = configparser.ConfigParser(interpolation=None)
                changed.read_string(declared)
                changed.set(section, option, "adversarial-change")
                rendered = io.StringIO(); changed.write(rendered, space_around_delimiters=False)
                with self.subTest(section=section, option=option), self.assertRaises(ValueError):
                    require_media_repositories(rendered.getvalue())
        for shape in ("missing-field", "extra-field", "default-field", "duplicate-field"):
            changed = configparser.ConfigParser(interpolation=None)
            changed.read_string(declared)
            if shape == "missing-field":
                changed.remove_option("fedora", "type")
            elif shape == "extra-field":
                changed.set("fedora", "proxy", "https://public.example")
            rendered = io.StringIO(); changed.write(rendered, space_around_delimiters=False)
            text = rendered.getvalue()
            if shape == "default-field":
                text = "[DEFAULT]\nsslverify=1\n" + text
            elif shape == "duplicate-field":
                text = text.replace("type=rpm\n", "type=rpm\ntype=rpm\n", 1)
            with self.subTest(shape=shape), self.assertRaises(ValueError):
                require_media_repositories(text)

    def test_source_urls_resolve_once_to_only_global_addresses(self):
        calls = []

        def rebinding_resolver(hostname, port, family, kind, protocol):
            calls.append((hostname, port, family, kind, protocol))
            address = "8.8.8.8" if len(calls) == 1 else "127.0.0.1"
            return [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "",
                     (address, port))]

        connected = []

        class FakeSocket:
            def settimeout(self, timeout):
                self.timeout = timeout

            def bind(self, address):
                self.source = address

            def connect(self, address):
                connected.append(address)

            def close(self):
                pass

        resolver = PublicAddressResolver(
            rebinding_resolver, lambda family, kind, protocol: FakeSocket())
        require_public_https("https://packages.example/source.rpm", resolver)
        handler = PinnedPublicHTTPSHandler(resolver)
        with mock.patch.object(handler, "do_open", return_value=mock.sentinel.response) as opened:
            self.assertIs(handler.https_open(mock.sentinel.request), mock.sentinel.response)
        connection = opened.call_args.args[0]
        client = connection("packages.example", timeout=5)
        self.assertIs(client._create_connection.__self__, resolver)
        stream = resolver.create_connection(("packages.example", 443), timeout=5)
        self.assertIsInstance(stream, FakeSocket)
        self.assertEqual(len(calls), 1)
        self.assertEqual(connected, [("8.8.8.8", 443)])

    def test_source_urls_reject_every_non_public_dns_class_and_mixed_answers(self):
        rejected = (
            "0.0.0.0", "10.0.0.1", "100.64.0.1", "127.0.0.1", "169.254.169.254",
            "192.0.2.1", "224.0.0.1", "240.0.0.1", "::", "::1", "fc00::1",
            "fe80::1", "ff02::1", "2001:db8::1",
        )
        for address in rejected:
            family = socket.AF_INET6 if ":" in address else socket.AF_INET
            sockaddr = (address, 443, 0, 0) if family == socket.AF_INET6 else (address, 443)

            def resolve(_hostname, _port, _family, _kind, _protocol,
                        row=(family, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", sockaddr)):
                return [row]

            with self.subTest(address=address), self.assertRaises(ValueError):
                require_public_https(
                    "https://packages.example/source.rpm", PublicAddressResolver(resolve))

        def mixed(_hostname, port, _family, _kind, _protocol):
            return [
                (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("8.8.8.8", port)),
                (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("127.0.0.1", port)),
            ]

        with self.assertRaises(ValueError):
            require_public_https(
                "https://packages.example/source.rpm", PublicAddressResolver(mixed))
        malformed = (
            [],
            [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "",
              ("8.8.8.8", 444))],
            [(socket.AF_INET6, socket.SOCK_STREAM, socket.IPPROTO_TCP, "",
              ("2606:4700:4700::1111", 443, 0, 2))],
            [(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP, "",
              ("8.8.8.8", 443))],
            [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "",
              ("8.8.8.8", 443))] * 33,
        )
        for answers in malformed:
            with self.subTest(answers=answers), self.assertRaises(ValueError):
                require_public_https(
                    "https://packages.example/source.rpm",
                    PublicAddressResolver(
                        lambda _host, _port, _family, _kind, _protocol, rows=answers: rows))
        for url in ("https://127.0.0.1/source.rpm", "https://localhost/source.rpm",
                    "https://224.0.0.1/source.rpm", "https://packages.local/source.rpm",
                    "http://packages.example/source.rpm"):
            with self.subTest(url=url), self.assertRaises(ValueError):
                require_public_https(url)

    def test_media_workflow_deadlines_reserve_cleanup_and_both_uploads(self):
        self.assertLessEqual(HOSTED_BOUNDED_SECONDS + HOSTED_NON_COMMAND_RESERVE_SECONDS,
                             HOSTED_SERVICE_TIMEOUT_SECONDS)
        self.assertEqual(HOSTED_SERVICE_TIMEOUT_SECONDS, 95 * 60)
        workflow = (ROOT / ".github/workflows/media-closure.yml").read_text()
        producer = workflow.split("\n  recover:\n", 1)[0]
        deadlines = [int(value) for value in re.findall(r"timeout-minutes: (\d+)", producer)]
        self.assertEqual(deadlines, [130, 3, 98, 12, 2, 5])
        self.assertEqual(sum(deadlines[1:]), 120)
        self.assertEqual(deadlines[0] - sum(deadlines[1:]), 10)
        script = (ROOT / "scripts/check-media-closure.sh").read_text()
        self.assertIn("RuntimeMaxSec=95min", script)
        self.assertEqual(deadlines[2] * 60 - HOSTED_SERVICE_TIMEOUT_SECONDS, 3 * 60)

    def test_declared_media_producer_is_registered_manual_and_fail_closed(self):
        workflow = (ROOT / ".github/workflows/media-closure.yml").read_text()
        script = (ROOT / "scripts/check-media-closure.sh").read_text()
        guest = (ROOT / "image/desktop_packages/media_closure.py").read_text()
        hosted = (ROOT / "image/desktop_packages/media_closure_hosted.py").read_text()
        self.assertIn("workflow_dispatch:", workflow)
        self.assertNotIn("\n  push:", workflow)
        self.assertIn("name: media-rpms-fedora-45-x86_64", workflow)
        self.assertIn("MemoryMax=3G", script)
        self.assertIn('"repoquery", "--arch=src"', guest)
        self.assertIn("def download_source", guest)
        self.assertIn('package_transaction_attempted": False', guest)
        self.assertIn('"guest_inventory.py": "image/hyprland/guest_inventory.py"', hosted)
        self.assertIn("require_media_lock(lock, root, pins, trust)", hosted)

    def test_recovery_pins_the_only_post_upload_failure_and_keeps_claims_closed(self):
        selected = MEDIA_RECOVERY_SOURCE
        source, evidence, run, jobs = recovery_api_fixtures(selected)
        require_recovery_producer_metadata(source, evidence, run, jobs)
        mutations = []
        changed = copy.deepcopy(source); changed["digest"] = "sha256:" + "0" * 64
        mutations.append((changed, evidence, run, jobs))
        changed = copy.deepcopy(evidence); changed["expired"] = True
        mutations.append((source, changed, run, jobs))
        changed = copy.deepcopy(run); changed["conclusion"] = "success"
        mutations.append((source, evidence, changed, jobs))
        for step in (3, 4, 5):
            changed = copy.deepcopy(jobs)
            changed["jobs"][0]["steps"][step - 1]["conclusion"] = "success" if step == 5 else "failure"
            mutations.append((source, evidence, run, changed))
        for source_row, evidence_row, run_row, jobs_row in mutations:
            with self.assertRaises(ValueError):
                require_recovery_producer_metadata(
                    source_row, evidence_row, run_row, jobs_row)
        workflow = (ROOT / ".github/workflows/media-closure.yml").read_text()
        recovery = (ROOT / "image/desktop_packages/media_closure_recovery.py").read_text()
        self.assertIn("recover-pinned-artifact", workflow)
        self.assertIn("python3 -m image.desktop_packages.media_closure_recovery", workflow)
        self.assertIn(str(selected["artifact_id"]), workflow)
        self.assertIn("media-rpms-fedora-45-x86_64-recovered-46776877070", workflow)
        self.assertGreaterEqual(workflow.count('digest = "sha256:" + digest'), 2)
        self.assertIn("unpack_media_bundle", recovery)
        self.assertIn('"packages_selected": False', recovery)
        self.assertIn('"security_qualified": False', recovery)
        self.assertIn('"os_qualified": False', recovery)
        self.assertIn('"release_qualified": False', recovery)

    def test_synthetic_recovery_checks_hashes_evidence_ready_lock_and_symlink_paths(self):
        request = self.producer_request_fixture()
        manifest = self.producer_manifest_fixture(request)
        manifest_raw = (json.dumps(manifest, indent=2) + "\n").encode()
        selected = copy.deepcopy(MEDIA_RECOVERY_SOURCE)
        selected.update({
            "run_id": 101,
            "job_id": 102,
            "head_sha": "a" * 40,
            "artifact_id": 103,
            "artifact_created_at": "2026-01-01T00:00:00Z",
            "artifact_expires_at": "2026-01-15T00:00:00Z",
            "evidence_artifact_id": 104,
            "evidence_artifact_created_at": "2026-01-01T00:00:01Z",
            "evidence_artifact_expires_at": "2026-01-15T00:00:01Z",
            "source_lock_sha256": "0" * 64,
            "manifest_sha256": hashlib.sha256(manifest_raw).hexdigest(),
            "expanded_payload_bytes": len(manifest_raw),
        })

        def evidence_rows(passed=True):
            host = {
                "schema": 1,
                "passed": passed,
                "packages_selected": False,
                "security_qualified": False,
                "os_qualified": False,
                "source_commit": selected["head_sha"],
                "packages": len(manifest["packages"]),
                "source_packages": len(manifest["source_packages"]),
                "manifest_sha256": selected["manifest_sha256"],
                "expanded_payload_bytes": selected["expanded_payload_bytes"],
                "container_absent": True,
                "image_removed": True,
                "private_storage_removed": True,
                "staged_inputs_removed": True,
                "cgroup_final": {"memory.events": "oom 0\noom_kill 0\n"},
            }
            guest = {
                "schema": 1,
                "passed": True,
                "package_transaction_attempted": False,
                "installed_packages_unchanged": True,
                "packages_selected": False,
                "security_qualified": False,
                "os_qualified": False,
                "packages": len(manifest["packages"]),
                "source_packages": len(manifest["source_packages"]),
                "manifest_sha256": selected["manifest_sha256"],
            }
            return host, guest

        def write_evidence(path, passed=True):
            host, guest = evidence_rows(passed)
            with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_STORED) as bundle:
                bundle.writestr("result.json", json.dumps(host))
                bundle.writestr("guest/result.json", json.dumps(guest))
                bundle.writestr("manifest.json", manifest_raw)

        with tempfile.TemporaryDirectory() as directory:
            temporary = Path(directory)
            fixture_root = temporary / "repository"
            pending = self.pending_fixture()
            retained = [
                "image/base-images.json",
                "image/desktop_packages/trust.json",
                pending["discovery"]["result_path"],
                pending["security_evidence"]["request_manifest"]["path"],
                *[row["path"] for row in pending["security_evidence"]["packages"]],
            ]
            for relative in retained:
                target = fixture_root / relative
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(ROOT / relative, target)
            lock_path = fixture_root / "image/desktop_packages/media-rpms.lock.json"
            lock_path.parent.mkdir(parents=True, exist_ok=True)
            lock_path.write_text(json.dumps(pending, indent=2) + "\n")
            selected["source_lock_sha256"] = hashlib.sha256(lock_path.read_bytes()).hexdigest()
            archive = temporary / "media.zip"
            with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_STORED) as bundle:
                bundle.writestr("manifest.json", manifest_raw)
            evidence_archive = temporary / "evidence.zip"
            write_evidence(evidence_archive)
            selected.update({
                "artifact_bytes": archive.stat().st_size,
                "artifact_sha256": hashlib.sha256(archive.read_bytes()).hexdigest(),
                "evidence_artifact_bytes": evidence_archive.stat().st_size,
                "evidence_artifact_sha256": hashlib.sha256(
                    evidence_archive.read_bytes()).hexdigest(),
            })
            archive_raw = archive.read_bytes()
            artifact, evidence, run, jobs = recovery_api_fixtures(selected)

            def unpack(_archive, ready, root, pins, trust, destination):
                self.assertTrue(require_media_lock(
                    ready, root, pins, trust, require_ready=True))
                destination.mkdir()
                (destination / "manifest.json").write_bytes(manifest_raw)
                return manifest

            with mock.patch.dict(MEDIA_RECOVERY_SOURCE, selected, clear=True), \
                    mock.patch("image.desktop_packages.media_closure_recovery.unpack_media_bundle",
                               side_effect=unpack) as unpacked:
                ready = recover(
                    fixture_root, archive, evidence_archive, artifact, evidence, run, jobs,
                    temporary / "output", temporary / "recovery-evidence")
                self.assertTrue(ready["install_ready"])
                self.assertEqual(ready["closure"]["packages"], manifest["packages"])
                unpacked.assert_called_once()

                link = temporary / "linked-media.zip"
                link.symlink_to(archive)
                with self.assertRaises(ValueError):
                    recover(fixture_root, link, evidence_archive, artifact, evidence, run, jobs,
                            temporary / "linked-output", temporary / "linked-evidence")

                with archive.open("ab") as stream:
                    stream.write(b"tamper")
                with self.assertRaises(ValueError):
                    recover(fixture_root, archive, evidence_archive, artifact, evidence, run, jobs,
                            temporary / "tampered-output", temporary / "tampered-evidence")
                archive.write_bytes(archive_raw)

            bad_evidence = temporary / "bad-evidence.zip"
            write_evidence(bad_evidence, passed=False)
            changed = copy.deepcopy(selected)
            changed["evidence_artifact_bytes"] = bad_evidence.stat().st_size
            changed["evidence_artifact_sha256"] = hashlib.sha256(
                bad_evidence.read_bytes()).hexdigest()
            bad_artifact, bad_metadata, bad_run, bad_jobs = recovery_api_fixtures(changed)
            with mock.patch.dict(MEDIA_RECOVERY_SOURCE, changed, clear=True), \
                    mock.patch("image.desktop_packages.media_closure_recovery.unpack_media_bundle",
                               side_effect=AssertionError("invalid evidence reached unpack")):
                with self.assertRaises(ValueError):
                    recover(fixture_root, temporary / "media.zip", bad_evidence,
                            bad_artifact, bad_metadata, bad_run, bad_jobs,
                            temporary / "bad-output", temporary / "bad-recovery-evidence")

    def test_exact_source_rpms_must_match_binary_headers_and_signers(self):
        roots = self.lock["root_packages"]
        sources = [
            {"name": "mplayer", "epoch": "0", "version": roots[0]["version"],
             "release": roots[0]["release"], "arch": "src",
             "nevra": "mplayer-" + roots[0]["version"] + "-" + roots[0]["release"] + ".src",
             "filename": roots[0]["source_rpm"], "bytes": 100, "sha256": "1" * 64,
             "signature_verified": True, "key_fingerprint": FUSION},
            {"name": "mpv", "epoch": "0", "version": roots[2]["version"],
             "release": roots[2]["release"], "arch": "src",
             "nevra": "mpv-" + roots[2]["version"] + "-" + roots[2]["release"] + ".src",
             "filename": roots[2]["source_rpm"], "bytes": 100, "sha256": "2" * 64,
             "signature_verified": True, "key_fingerprint": FEDORA},
        ]
        require_source_release_match(roots, sources)
        for field, value in (("release", "0.changed"), ("key_fingerprint", FEDORA),
                             ("filename", "mplayer-unrelated.src.rpm")):
            changed = copy.deepcopy(sources)
            changed[0][field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                require_source_release_match(roots, changed)

    def test_pending_lock_cannot_stage_even_if_an_archive_path_is_supplied(self):
        lock = self.pending_fixture()
        with tempfile.TemporaryDirectory() as directory:
            destination = Path(directory) / "prepared"
            with self.assertRaises(ValueError):
                unpack_media_bundle(Path(directory) / "untrusted.zip", lock, ROOT,
                                    self.pins, self.trust, destination)
            self.assertFalse(destination.exists())

    def test_bundle_rejects_oversized_manifest_before_reading_it(self):
        lock = self.ready_fixture()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            archive = root / "bundle.zip"
            raw = b'{"padding":"' + b"x" * (1024 * 1024) + b'"}'
            self.write_archive(archive, lock, raw)
            with mock.patch.object(zipfile.ZipFile, "read",
                                   side_effect=AssertionError("oversized manifest was read")):
                with self.assertRaises(ValueError):
                    unpack_media_bundle(archive, lock, ROOT, self.pins, self.trust,
                                        root / "destination")

    def test_bundle_rejects_duplicate_traversal_and_symlink_members(self):
        for shape in ("duplicate", "traverse", "symlink"):
            lock = self.ready_fixture()
            with self.subTest(shape=shape), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                archive = root / "bundle.zip"
                raw = b'{"schema":1}'
                self.write_archive(archive, lock, raw,
                                   duplicate=shape == "duplicate",
                                   traverse=shape == "traverse",
                                   symlink=shape == "symlink")
                with self.assertRaises(ValueError):
                    unpack_media_bundle(archive, lock, ROOT, self.pins, self.trust,
                                        root / "destination")


class MediaOfflineInstall(unittest.TestCase):
    def test_installer_accepts_only_fedora_45_or_the_selected_secureblue_family(self):
        accepted = (
            {"ID": "fedora", "VERSION_ID": "45"},
            {"ID": "secureblue", "ID_LIKE": "fedora", "VERSION_ID": "45"},
        )
        for release in accepted:
            with self.subTest(release=release):
                self.assertTrue(require_media_install_platform(release))
        rejected = (
            {"ID": "unrelated", "ID_LIKE": "fedora", "VERSION_ID": "45"},
            {"ID": "secureblue", "ID_LIKE": "not-fedora", "VERSION_ID": "45"},
            {"ID": "secureblue", "ID_LIKE": "fedora", "VERSION_ID": "44"},
        )
        for release in rejected:
            with self.subTest(release=release), self.assertRaises(ValueError):
                require_media_install_platform(release)

    def test_installer_stages_its_fedora_family_contract(self):
        assignments = []
        prepare = ast.parse((ROOT / "image/desktop/prepare.py").read_text())
        for node in ast.walk(prepare):
            if not isinstance(node, ast.For):
                continue
            try:
                rows = ast.literal_eval(node.iter)
            except (ValueError, TypeError):
                continue
            if ("image/desktop_packages/media_install.py", "media_install.py") in rows:
                assignments.append(rows)
        self.assertEqual(len(assignments), 1)
        python_inputs = {
            name: relative for relative, name in assignments[0]
            if name.endswith(".py")
        }
        self.assertEqual(python_inputs, {
            "media_contract.py": "image/desktop_packages/media_contract.py",
            "media_install.py": "image/desktop_packages/media_install.py",
            "contract.py": "image/desktop_packages/contract.py",
            "guest_inventory.py": "image/hyprland/guest_inventory.py",
            "bounded_process.py": "image/launcher/probes/bounded_process.py",
        })

        with tempfile.TemporaryDirectory() as directory:
            stage = Path(directory)
            for name, relative in python_inputs.items():
                shutil.copyfile(ROOT / relative, stage / name)
            probe = """
import importlib
from pathlib import Path
import sys

stage = Path(sys.argv[1]).resolve()
sys.path.insert(0, str(stage))
installer = importlib.import_module("media_install")
if Path(installer.__file__).resolve().parent != stage:
    raise RuntimeError("Media installer was not imported from isolated staging")
if installer.require_fedora_family.__module__ != "guest_inventory":
    raise RuntimeError("Media installer did not use its staged Fedora-family contract")
installer.require_media_install_platform(
    {"ID": "secureblue", "ID_LIKE": "fedora", "VERSION_ID": "45"},
)
try:
    installer.require_media_install_platform(
        {"ID": "unrelated", "ID_LIKE": "fedora", "VERSION_ID": "45"},
    )
except ValueError:
    pass
else:
    raise RuntimeError("Unrelated Fedora derivative was accepted")
"""
            subprocess.run(
                [sys.executable, "-I", "-c", probe, str(stage)],
                cwd=stage,
                stdin=subprocess.DEVNULL,
                check=True,
                timeout=10,
            )

    def test_equal_nevra_already_in_the_base_cannot_bypass_locked_rpm_provenance(self):
        lock = json.loads((ROOT / "image/desktop_packages/media-rpms.lock.json").read_text())
        package = lock["root_packages"][2]
        installed = ["\t".join(package[name] for name in
                                ("name", "epoch", "version", "release", "arch"))]
        with self.assertRaises(ValueError):
            require_additive_inventory(installed, [package])

    def test_offline_transaction_uses_only_locked_local_paths_and_no_persistent_key(self):
        paths = [Path("/symbi-build-inputs/media/rpms/mplayer.rpm"),
                 Path("/symbi-build-inputs/media/rpms/mpv.rpm")]
        command = offline_install_command(paths, Path("/symbi-build-evidence/media"))
        rendered = " ".join(str(value) for value in command)
        self.assertIn("--disable-plugin=*", command)
        self.assertIn("--setopt=reposdir=/symbi-build-evidence/media/empty-repos", command)
        self.assertNotIn("--disablerepo=*", command)
        self.assertIn("--setopt=localpkg_gpgcheck=False", command)
        self.assertIn("--setopt=install_weak_deps=False", command)
        self.assertNotIn("--nogpgcheck", command)
        self.assertNotIn("http://", rendered)
        self.assertNotIn("https://", rendered)
        self.assertEqual(command[-2:], [str(path) for path in paths])

    def test_installer_uses_an_ephemeral_two_key_keyring(self):
        source = (ROOT / "image/desktop_packages/media_install.py").read_text()
        self.assertIn("TemporaryDirectory", source)
        self.assertIn("_keyringpath", source)
        self.assertIn("require_keyring", source)
        self.assertIn('"usr/share/pki/rpm-gpg"', source)
        self.assertIn('"usr/share/dnf5/repos.d"', source)
        self.assertNotIn("/etc/pki/rpm-gpg/RPM-GPG-KEY-rpmfusion", source)
        self.assertNotIn("rpm --import", source)

    def test_persistent_trust_snapshot_hashes_effective_symlink_target_bytes(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            keys = root / "usr/share/pki/rpm-gpg"; keys.mkdir(parents=True)
            target = root / "effective-key"; target.write_bytes(b"first")
            link = keys / "linked-key"; link.symlink_to(target)
            before = trust_snapshot(root)
            target.write_bytes(b"second")
            self.assertNotEqual(before, trust_snapshot(root))
            before = trust_snapshot(root)
            target.chmod(0o600)
            self.assertNotEqual(before, trust_snapshot(root))
            alternate = root / "alternate-key"
            alternate.write_bytes(target.read_bytes()); alternate.chmod(0o600)
            before = trust_snapshot(root)
            link.unlink(); link.symlink_to(alternate)
            self.assertNotEqual(before, trust_snapshot(root))
            alternative_groups = [group for group in os.getgroups() if group != os.getgid()]
            if alternative_groups:
                before = trust_snapshot(root)
                os.lchown(link, -1, alternative_groups[0])
                self.assertNotEqual(before, trust_snapshot(root))

    def test_persistent_trust_snapshot_covers_all_fedora_and_secureblue_input_roots(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            expected = set()
            for base in ("etc", "usr/etc", "usr/share/factory/etc", "usr/share/secureblue/etc"):
                for relative in ("dnf/dnf.conf", "yum.repos.d/test.repo", "pki/rpm-gpg/test.key"):
                    path = root / base / relative
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_text(base + relative)
                    expected.add(path.relative_to(root).as_posix())
            for relative in ("usr/share/dnf5/repos.d/owned.repo",
                             "usr/share/pki/rpm-gpg/current.key",
                             "usr/share/distribution-gpg-keys/fedora/fedora-45.key"):
                path = root / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(relative)
                expected.add(relative)
            self.assertTrue(expected.issubset(trust_snapshot(root)))

    def test_persistent_trust_snapshot_binds_owner_mode_directories_and_files(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            trust = root / "etc/yum.repos.d"; trust.mkdir(parents=True, mode=0o755)
            package = trust / "test.repo"; package.write_text("data"); package.chmod(0o644)
            before = trust_snapshot(root)
            package.chmod(0o600)
            self.assertNotEqual(before, trust_snapshot(root))
            package.chmod(0o644); before = trust_snapshot(root)
            trust.chmod(0o700)
            self.assertNotEqual(before, trust_snapshot(root))
            trust.chmod(0o755); before = trust_snapshot(root)
            alternative_groups = [group for group in os.getgroups() if group != os.getgid()]
            if not alternative_groups:
                self.skipTest("No supplementary group is available for owner metadata mutation")
            os.chown(package, -1, alternative_groups[0])
            self.assertNotEqual(before, trust_snapshot(root))
            empty = root / "usr/share/factory/etc/yum.repos.d"
            before = trust_snapshot(root); empty.mkdir(parents=True)
            self.assertNotEqual(before, trust_snapshot(root))
            factory = root / "usr/share/factory/etc"
            before = trust_snapshot(root); factory.chmod(0o700)
            self.assertNotEqual(before, trust_snapshot(root))

    def test_persistent_trust_snapshot_rejects_oversized_and_special_entries(self):
        for shape in ("oversized", "fifo"):
            with self.subTest(shape=shape), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                trust = root / "usr/share/secureblue/etc/pki/rpm-gpg"
                trust.mkdir(parents=True)
                path = trust / "input"
                if shape == "oversized": path.write_bytes(b"x" * (262144 + 1))
                else: os.mkfifo(path)
                with self.assertRaises(ValueError):
                    trust_snapshot(root)

    def test_persistent_trust_snapshot_rejects_symlinked_configuration_parents(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "target/etc/yum.repos.d"; target.mkdir(parents=True)
            (target / "test.repo").write_text("data")
            factory = root / "usr/share/factory"; factory.parent.mkdir(parents=True)
            factory.symlink_to(root / "target")
            with self.assertRaises(ValueError):
                trust_snapshot(root)

    def test_desktop_pipeline_stages_and_runs_media_only_after_the_gate_opens(self):
        prepare = (ROOT / "image/desktop/prepare.py").read_text()
        overlap_calls = [
            node for node in ast.walk(ast.parse(prepare))
            if (isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
                and node.func.id == "require_media_desktop_overlap")
        ]
        self.assertEqual(len(overlap_calls), 1)
        self.assertEqual(len(overlap_calls[0].args), 2)
        self.assertIsInstance(overlap_calls[0].args[1], ast.Name)
        self.assertEqual(overlap_calls[0].args[1].id, "tool_packages")
        recipe = (ROOT / "image/desktop/recipe.py").read_text()
        build = (ROOT / "image/desktop/build.py").read_text()
        workflow = (ROOT / ".github/workflows/desktop-image.yml").read_text()
        self.assertIn("media_ready = require_media_lock", prepare)
        self.assertIn("unpack_media_bundle", prepare)
        self.assertIn("if media_ready:", recipe)
        self.assertIn("/media/media_install.py", recipe)
        pins = json.loads((ROOT / "image/base-images.json").read_text())
        snippets = render_desktop(pins, "generic", ROOT, media_ready=True)["modules"][0]["snippets"]
        media_index = next(index for index, snippet in enumerate(snippets)
                           if "/media/media_install.py" in snippet)
        desktop_index = next(index for index, snippet in enumerate(snippets)
                             if snippet.endswith(" /symbi-build-inputs/install.py"))
        self.assertLess(media_index, desktop_index)
        self.assertIn("shared_desktop_packages", prepare)
        self.assertIn("Desktop installation did not preserve the authenticated media closure", build)
        self.assertNotIn("package_inventory = install_output/'media/installed-after-stdout.log'", build)
        self.assertIn("media_selection_sha256", build)
        self.assertLess(workflow.index("require_media_lock"), workflow.index("gh api \"repos/ThirdKeyAI/symbi-os/actions/artifacts/$artifact/zip\""))


class MediaPlayback(unittest.TestCase):
    def test_fixtures_and_report_are_bounded_and_cover_both_players_and_media_types(self):
        with tempfile.TemporaryDirectory() as directory:
            fixtures = write_fixtures(Path(directory))
            self.assertEqual(set(fixtures), {"audio", "video"})
            self.assertLess(sum(path.stat().st_size for path in fixtures.values()), 128 * 1024)
            self.assertEqual({name: hashlib.sha256(path.read_bytes()).hexdigest()
                              for name, path in fixtures.items()}, PLAYBACK_FIXTURE_SHA256)
        lock = json.loads((ROOT / "image/desktop_packages/media-rpms.lock.json").read_text())
        report = {
            "schema": 1, "passed": True, "variant": "generic", "lock_sha256": "a" * 64,
            "checks": [
                {"player": player, "media": media, "exit_code": 0, "bounded": True,
                 "fixture_sha256": PLAYBACK_FIXTURE_SHA256[media]}
                for player in ("mplayer", "mpv") for media in ("audio", "video")
            ],
            "limits": copy.deepcopy(PLAYBACK_LIMITS),
            "network": "none", "audio_device_qualified": False,
            "hardware_decode_qualified": False, "interactive_output_qualified": False,
            "scope": PLAYBACK_SCOPE,
            "cgroup_final": {
                **PLAYBACK_LIMITS,
                "memory.peak": "4096",
                "memory.events": "low 0\nhigh 0\nmax 0\noom 0\noom_kill 0\noom_group_kill 0\n",
                "cpu.stat": "usage_usec 1\nuser_usec 1\nsystem_usec 0\n",
            },
            "installed_packages": [
                {name: row[name] for name in
                 ("name", "epoch", "version", "release", "arch", "nevra", "vendor", "license", "source_rpm")}
                for row in lock["root_packages"]
            ],
        }
        require_playback_report(report, "generic", "a" * 64, lock["root_packages"])
        for change in ("missing", "network", "claim", "package", "scope", "limit",
                       "oom", "fixture", "extra"):
            bad = copy.deepcopy(report)
            if change == "missing": bad["checks"].pop()
            elif change == "network": bad["network"] = "bridge"
            elif change == "claim": bad["hardware_decode_qualified"] = True
            elif change == "package": bad["installed_packages"][2]["release"] = "stale"
            elif change == "scope": bad["scope"] = "broader"
            elif change == "limit": bad["limits"]["memory.max"] = "unlimited"
            elif change == "oom": bad["cgroup_final"]["memory.events"] = \
                "low 0\nhigh 0\nmax 1\noom 1\noom_kill 0\noom_group_kill 0\n"
            elif change == "fixture": bad["checks"][0]["fixture_sha256"] = "0" * 64
            else: bad["unexpected"] = True
            with self.subTest(change=change), self.assertRaises(ValueError):
                require_playback_report(bad, "generic", "a" * 64, lock["root_packages"])

    def test_manual_hosted_matrix_is_serial_and_covers_generic_and_nvidia(self):
        workflow = (ROOT / ".github/workflows/media-playback.yml").read_text()
        self.assertIn("workflow_dispatch:", workflow)
        self.assertNotIn("\n  push:", workflow)
        self.assertIn("variant: [generic, nvidia]", workflow)
        self.assertIn("max-parallel: 1", workflow)
        self.assertIn("MemoryMax=3G", (ROOT / "scripts/check-media-playback.sh").read_text())


if __name__ == "__main__":
    unittest.main()
