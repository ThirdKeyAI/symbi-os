"""Offline mutation tests for exact container-runtime image inputs and contracts."""
import copy
import hashlib
import json
from pathlib import Path
import stat
import tempfile
import unittest
import zipfile

from image.container import install
from image.container import package_inventory
from image.container import runtime_image_build
from image.container import runtime_image_inputs as inputs
from image.qualification import container_hosted
from image.tests.retained_image_fixture import retained_container_source_root


ROOT = Path(__file__).resolve().parents[2]


class ContainerRuntimeImage(unittest.TestCase):
    def setUp(self):
        self.lock = inputs.unique_json(ROOT / "image/container/fedora-runtime-candidates.lock.json")
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.fixture_root, self.fixture_images = retained_container_source_root(
            ROOT, self.temporary.name)

    def artifact(self, path, identity):
        identity.update(bytes=path.stat().st_size, sha256=inputs.digest(path))

    def package_rows(self):
        trust = inputs.unique_json(ROOT / "image/hyprland/fedora-package-trust.json")
        roots = ["moby-engine", "docker-cli", "container-selinux"]
        names = roots + [f"dependency-{index:03}" for index in range(105)]
        sizes = [1] * len(names)
        sizes[-1] += self.lock["package_bytes"] - sum(sizes)
        packages = []
        root_nevras = self.lock["source_package_plan"]["requested_root_nevras"]
        for index, (name, size) in enumerate(zip(names, sizes, strict=True)):
            packages.append({
                "filename": f"{name}-1-1.x86_64.rpm", "bytes": size,
                "sha256": hashlib.sha256(name.encode()).hexdigest(),
                "nevra": root_nevras.get(name, f"{name}-1-1.x86_64"),
                "vendor": "Fedora Project",
                "license": "MIT", "signature_verified": True,
                "key_fingerprint": trust["key"]["fingerprint"],
            })
        return packages

    def discovery_records(self):
        requirements_path = "image/container/runtime-requirements.json"
        requirements = inputs.unique_json(ROOT / requirements_path)
        bindings_files, trust = inputs._expected_bindings(
            ROOT, requirements_path, "generic")
        bindings = {"source_commit": self.lock["source_commit"], "profile": self.lock["profile"],
                    "requirements_source": requirements_path, "files": bindings_files}
        bindings_raw = (json.dumps(bindings, sort_keys=True) + "\n").encode()
        packages = self.package_rows()
        reviewed_roots = self.lock["source_package_plan"]["requested_root_nevras"]
        roots = {name: reviewed_roots[name] for name in requirements["packages"]}
        guest = {
            "schema": 1, "scope": inputs.GUEST_SCOPE, "base": trust["source"]["image"],
            "key": trust["key"], "requirements": requirements, "limits": inputs.EXPECTED_LIMITS,
            "commands": [
                {"name": name, "command": [name], "exit_code": 1 if "control" in name else 0}
                for name in ("installed-before", "resolve-download", "offline-closure-test",
                             "missing-key-control", "tampered-package-control", "installed-after")],
            "packages": packages, "passed": True, "os_qualified": False,
            "installed_root_nevras": roots, "downloaded_root_nevras": sorted(roots.values()),
            "offline_closure_verified": True, "closure_package_count": len(packages),
            "installed_packages_unchanged": True,
            "negative_controls": {"missing_key_rejected": True, "tampered_package_rejected": True},
        }
        guest_raw = (json.dumps(guest, sort_keys=True) + "\n").encode()
        summary = {
            "passed": True, "base": trust["source"]["image"],
            "source_commit": self.lock["source_commit"], "profile": self.lock["profile"],
            "requirements_sha256": inputs.digest(ROOT / requirements_path),
            "repository_configuration_sha256": bindings_files["repos/fedora-build.repo"],
            "input_bindings_sha256": hashlib.sha256(bindings_raw).hexdigest(),
            "packages": len(packages), "rpm_manifest_sha256": hashlib.sha256(guest_raw).hexdigest(),
            "os_qualified": False, "scope": inputs.SUMMARY_SCOPE,
            "installed_root_nevras": roots, "downloaded_root_nevras": sorted(roots.values()),
            "offline_closure_verified": True,
        }
        return summary, bindings, guest, guest_raw, bindings_raw

    def test_selected_artifacts_and_workflow_metadata_are_exact(self):
        requirements = inputs.validate_selection(ROOT, self.lock, "generic")
        self.assertEqual(
            requirements["packages"],
            ["moby-engine", "docker-cli", "container-selinux"],
        )
        requirements = inputs.validate_selection(
            self.fixture_root, self.lock, "generic")
        self.assertEqual(requirements["packages"], ["moby-engine", "docker-cli", "container-selinux"])
        run = {"id": self.lock["run_id"], "run_attempt": self.lock["run_attempt"],
               "status": "completed", "conclusion": "success",
               "event": "workflow_dispatch",
               "path": self.lock["workflow"], "head_sha": self.lock["source_commit"],
               "repository": self.lock["repository"], "head_repository": self.lock["repository"]}
        inputs.validate_workflow_metadata(run, self.lock)
        selected = self.lock["candidate_artifact"]
        metadata = {"id": selected["id"], "name": selected["name"],
                    "size_in_bytes": selected["bytes"], "digest": "sha256:" + selected["sha256"],
                    "expired": False, "workflow_run": {"id": self.lock["run_id"],
                    "head_sha": self.lock["source_commit"],
                    "repository_id": self.lock["repository"]["id"],
                    "head_repository_id": self.lock["repository"]["id"]}}
        inputs.validate_artifact_metadata(metadata, selected, self.lock)
        run_mutations = (
            ("id", self.lock["run_id"] + 1),
            ("run_attempt", self.lock["run_attempt"] + 1),
            ("status", "in_progress"),
            ("conclusion", "failure"),
            ("event", "push"),
            ("path", ".github/workflows/other.yml"),
            ("head_sha", "0" * 40),
            ("repository", {"id": 1, "full_name": "other/repository"}),
            ("head_repository", {"id": 1, "full_name": "other/repository"}),
        )
        artifact_mutations = (
            ("id", selected["id"] + 1),
            ("name", "other-artifact"),
            ("size_in_bytes", selected["bytes"] + 1),
            ("digest", "sha256:" + "0" * 64),
            ("expired", True),
            ("workflow_run.id", self.lock["run_id"] + 1),
            ("workflow_run.head_sha", "0" * 40),
            ("workflow_run.repository_id", 1),
            ("workflow_run.head_repository_id", 1),
        )
        for field, value in run_mutations:
            candidate = copy.deepcopy(run)
            candidate[field] = value
            with self.subTest(record="run", field=field), self.assertRaises(ValueError):
                inputs.validate_workflow_metadata(candidate, self.lock)
        for field, value in artifact_mutations:
            candidate = copy.deepcopy(metadata)
            if field.startswith("workflow_run."):
                candidate["workflow_run"][field.removeprefix("workflow_run.")] = value
            else:
                candidate[field] = value
            with self.subTest(record="artifact", field=field), self.assertRaises(ValueError):
                inputs.validate_artifact_metadata(candidate, selected, self.lock)

    def test_source_image_producer_and_artifact_metadata_are_exact(self):
        images = self.fixture_images
        current = images["images"]["generic"]
        producer = current["producer"]
        run = {
            "id": producer["run_id"], "run_attempt": producer["run_attempt"],
            "event": producer["event"], "path": producer["workflow"]["path"],
            "workflow_id": producer["workflow"]["id"], "head_sha": producer["head_sha"],
            "head_branch": producer["head_branch"], "status": producer["status"],
            "conclusion": producer["conclusion"], "repository": producer["repository"],
            "head_repository": producer["head_repository"],
        }
        selected = current
        inputs.validate_source_workflow_metadata(run, selected, self.lock)
        artifact = selected["artifact"]
        metadata = {
            "id": artifact["id"], "name": artifact["name"],
            "size_in_bytes": artifact["bytes"], "digest": "sha256:" + artifact["sha256"],
            "expired": False, "workflow_run": {
                "id": producer["run_id"], "head_sha": producer["head_sha"],
                "repository_id": producer["repository"]["id"],
                "head_repository_id": producer["head_repository"]["id"],
            },
        }
        inputs.validate_source_workflow_metadata(run, selected, self.lock)
        inputs.validate_source_artifact_metadata(metadata, selected, self.lock)
        source_plan = self.lock["source_package_plan"]
        retained_producer = self.lock["source_image_producer"]
        self.assertEqual(source_plan["inventory"]["run_id"],
                         producer["run_id"])
        self.assertEqual(source_plan["inventory"]["retained_from_run_id"], 46107995231)
        self.assertEqual(producer["run_id"], retained_producer["run_id"])
        self.assertIs(
            inputs.require_current_source_image(
                self.fixture_root, self.lock, images, variant="generic"),
            current,
        )
        run_mutations = (
            ("id", producer["run_id"] + 1),
            ("run_attempt", 2), ("event", "pull_request"),
            ("path", ".github/workflows/other.yml"), ("workflow_id", 1),
            ("head_sha", "0" * 40), ("head_branch", "other"),
            ("status", "in_progress"), ("conclusion", "failure"),
            ("repository.id", 1), ("repository.full_name", "other/repository"),
            ("head_repository.id", 1),
            ("head_repository.full_name", "other/repository"),
        )
        for field, value in run_mutations:
            candidate = copy.deepcopy(run)
            if "." in field:
                outer, inner = field.split(".", 1)
                candidate[outer][inner] = value
            else:
                candidate[field] = value
            with self.subTest(source_run=field), self.assertRaises(ValueError):
                inputs.validate_source_workflow_metadata(candidate, selected, self.lock)
        artifact_mutations = (
            ("workflow_run.id", self.lock["run_id"]),
            ("workflow_run.head_sha", self.lock["source_commit"]),
            ("workflow_run.repository_id", 1),
            ("workflow_run.head_repository_id", 1),
            ("id", artifact["id"] + 1), ("name", "other"),
            ("size_in_bytes", artifact["bytes"] + 1),
            ("digest", "sha256:" + "0" * 64), ("expired", True),
        )
        for field, value in artifact_mutations:
            candidate = copy.deepcopy(metadata)
            if field.startswith("workflow_run."):
                candidate["workflow_run"][field.removeprefix("workflow_run.")] = value
            else:
                candidate[field] = value
            with self.subTest(source_artifact=field), self.assertRaises(ValueError):
                inputs.validate_source_artifact_metadata(candidate, selected, self.lock)
        for field, value in (("run_id", self.lock["run_id"]),
                             ("tested_commit", self.lock["source_commit"])):
            changed_selected = copy.deepcopy(selected)
            changed_selected[field] = value
            with self.subTest(source_lock=field), self.assertRaises(ValueError):
                inputs.validate_source_workflow_metadata(run, changed_selected, self.lock)
        changed_lock = copy.deepcopy(self.lock)
        changed_lock["source_image_producer"]["run_id"] += 1
        with self.assertRaisesRegex(ValueError, "producer selection changed"):
            inputs.validate_selection(
                self.fixture_root, changed_lock, "generic")

    def test_download_gate_rejects_live_metadata_before_any_zip(self):
        images = self.fixture_images
        source = images["images"]["generic"]
        producer = source["producer"]

        def artifact_record(binding, run_id, head_sha, repository_id):
            return {
                "id": binding["id"], "name": binding["name"],
                "size_in_bytes": binding["bytes"],
                "digest": "sha256:" + binding["sha256"], "expired": False,
                "workflow_run": {
                    "id": run_id, "head_sha": head_sha,
                    "repository_id": repository_id,
                    "head_repository_id": repository_id,
                },
            }

        records = {
            "candidate_run": {
                "id": self.lock["run_id"],
                "run_attempt": self.lock["run_attempt"],
                "status": "completed", "conclusion": "success",
                "event": "workflow_dispatch", "path": self.lock["workflow"],
                "head_sha": self.lock["source_commit"],
                "repository": self.lock["repository"],
                "head_repository": self.lock["repository"],
            },
            "candidate_artifact": artifact_record(
                self.lock["candidate_artifact"], self.lock["run_id"],
                self.lock["source_commit"], self.lock["repository"]["id"]),
            "evidence_artifact": artifact_record(
                self.lock["evidence_artifact"], self.lock["run_id"],
                self.lock["source_commit"], self.lock["repository"]["id"]),
            "source_run": {
                "id": producer["run_id"],
                "run_attempt": producer["run_attempt"],
                "event": producer["event"], "path": producer["workflow"]["path"],
                "workflow_id": producer["workflow"]["id"],
                "head_sha": producer["head_sha"],
                "head_branch": producer["head_branch"],
                "status": producer["status"],
                "conclusion": producer["conclusion"],
                "repository": producer["repository"],
                "head_repository": producer["head_repository"],
            },
            "source_artifact": artifact_record(
                source["artifact"], producer["run_id"],
                producer["head_sha"], producer["repository"]["id"]),
        }
        self.assertIs(
            inputs.validate_download_metadata(
                self.fixture_root, self.lock, images, records, "generic"),
            source,
        )
        for name in records:
            changed = copy.deepcopy(records)
            if name.endswith("run"):
                changed[name]["status"] = "in_progress"
            else:
                changed[name]["expired"] = True
            with self.subTest(record=name), self.assertRaisesRegex(
                    ValueError, "metadata differs"):
                inputs.validate_download_metadata(
                    self.fixture_root, self.lock, images, changed, "generic")

    def test_inventory_canonicalization_accepts_order_only_and_rejects_bad_rows(self):
        rows = ["zstd\t0\t1.6.0\t1.fc45\tx86_64",
                "audit-libs\t0\t4.2.1\t2.fc45\tx86_64",
                "gpg-pubkey\t0\t4f50a611\t6888bc98\t(none)"]
        raw = ("\n".join(rows) + "\n").encode()
        reordered = ("\n".join(reversed(rows)) + "\n").encode()
        self.assertEqual(package_inventory.parse_inventory(raw), sorted(rows))
        self.assertEqual(package_inventory.inventory_digest(raw),
                         package_inventory.inventory_digest(reordered))
        faults = (
            ("\n".join(rows + [rows[0]]) + "\n").encode(),
            b"missing-fields\t0\t1\n",
            (rows[0] + "\textra\n").encode(),
            ("\n".join(rows)).encode(),
            (rows[0] + "\n\n" + rows[1] + "\n").encode(),
        )
        for raw_fault in faults:
            with self.subTest(raw=raw_fault), self.assertRaises(ValueError):
                package_inventory.inventory_digest(raw_fault)

    def test_current_source_controller_rejects_semantically_rebound_inventory(self):
        producer = self.lock["source_image_producer"]
        inventory = self.lock["source_package_plan"]["inventory"]
        controller_relative = (Path("docs/security/reports/P0-03-desktop")
                               / str(producer["run_id"]) / "controller-inputs.json")
        paths = (
            Path("image/desktop-images.lock.json"),
            Path("image/base-images.json"),
            Path(inventory["path"]),
            controller_relative,
        )
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for relative in paths:
                target = root / relative
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes((ROOT / relative).read_bytes())
            roots = self.lock["source_package_plan"]["requested_root_nevras"]
            inputs.validate_source_package_plan(
                root, self.lock, roots, "generic")

            controller = inputs.unique_json(root / controller_relative)
            controller["package_inventory"]["raw_sha256"] = "0" * 64
            raw = (json.dumps(controller, sort_keys=True) + "\n").encode()
            (root / controller_relative).write_bytes(raw)
            images = inputs.unique_json(root / "image/desktop-images.lock.json")
            selected = images["images"]["generic"]
            selected["controller_inputs"]["bytes"] = len(raw)
            selected["controller_inputs"]["sha256"] = hashlib.sha256(raw).hexdigest()
            selected["manifest"]["controller_inputs_sha256"] = hashlib.sha256(raw).hexdigest()
            selected["manifest_sha256"] = hashlib.sha256(
                (json.dumps(selected["manifest"], indent=2) + "\n").encode()
            ).hexdigest()
            (root / "image/desktop-images.lock.json").write_text(
                json.dumps(images, indent=2) + "\n")
            with self.assertRaisesRegex(
                    ValueError, "retained source controller input bytes changed"):
                inputs.validate_source_package_plan(
                    root, self.lock, roots, "generic")

    def test_current_source_controller_is_bound_to_immutable_manifest_bytes(self):
        producer = self.lock["source_image_producer"]
        relative = (Path("docs/security/reports/P0-03-desktop")
                    / str(producer["run_id"]) / "controller-inputs.json")
        paths = (
            Path("image/desktop-images.lock.json"),
            Path("image/base-images.json"),
            Path(self.lock["source_package_plan"]["inventory"]["path"]),
            relative,
        )
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for path in paths:
                target = root / path
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes((self.fixture_root / path).read_bytes())
            controller = inputs.unique_json(root / relative)
            first = sorted(controller["payload"])[0]
            controller["payload"][first]["sha256"] = "0" * 64
            raw = (json.dumps(controller, indent=2) + "\n").encode()
            (root / relative).write_bytes(raw)
            images = inputs.unique_json(root / "image/desktop-images.lock.json")
            selected = images["images"]["generic"]
            selected["controller_inputs"]["bytes"] = len(raw)
            selected["controller_inputs"]["sha256"] = hashlib.sha256(raw).hexdigest()
            selected["manifest"]["controller_inputs_sha256"] = hashlib.sha256(raw).hexdigest()
            (root / "image/desktop-images.lock.json").write_text(
                json.dumps(images, indent=2) + "\n")
            with self.assertRaisesRegex(
                    ValueError, "retained source controller input bytes changed"):
                inputs.validate_selection(root, self.lock, "generic")

    def test_retained_source_inventory_requires_exact_signed_roots_and_empty_delta(self):
        roots = self.lock["source_package_plan"]["requested_root_nevras"]
        plan = inputs.validate_source_package_plan(
            ROOT, self.lock, roots, "generic")
        self.assertEqual(plan["source_package_count"], 2184)
        self.assertEqual(plan["additive_nevras"], [])
        before = package_inventory.parse_inventory(
            (ROOT / self.lock["source_package_plan"]["inventory"]["path"]).read_bytes())
        identities = {
            name: {"identity": plan["requested_root_identities"][name],
                   "nevra": nevra, "path": "/rpms/" + name + ".rpm"}
            for name, nevra in roots.items()
        }
        identities["libzstd"] = {
            "identity": "libzstd\t0\t1.6.0\t1.fc45\tx86_64",
            "nevra": "libzstd-1.6.0-1.fc45.x86_64", "path": "/rpms/libzstd.rpm"}
        self.assertEqual(install.select_delta(
            before, identities, roots, plan["requested_root_identities"], []), [])
        changed_root_identities = dict(plan["requested_root_identities"])
        changed_root_identities["moby-engine"] = (
            "moby-engine\t0\t0\t0.fc45\tx86_64")
        with self.assertRaises(ValueError):
            install.select_delta(before, identities, roots, changed_root_identities, [])
        with self.assertRaises(ValueError):
            install.select_delta(before, identities, roots, plan["requested_root_identities"],
                                 [identities["libzstd"]["nevra"]])
        changed_roots = dict(roots)
        changed_roots["moby-engine"] = "moby-engine-0-0.fc45.x86_64"
        with self.assertRaises(ValueError):
            inputs.validate_source_package_plan(
                ROOT, self.lock, changed_roots, "generic")
        for field, value in (
            ("additive_nevras", ["fedora-release-45-14.noarch"]),
            ("replacements_allowed", True),
            ("inventory.run_id", 46107995231),
            ("inventory.retained_from_run_id", 46264979084),
            ("inventory.canonical_sha256", "0" * 64),
            ("requested_root_nevras.moby-engine", "moby-engine-0-0.fc45.x86_64"),
        ):
            changed = copy.deepcopy(self.lock)
            if "." in field:
                outer, inner = field.split(".", 1)
                changed["source_package_plan"][outer][inner] = value
            else:
                changed["source_package_plan"][field] = value
            with self.subTest(source_plan=field), self.assertRaises(ValueError):
                inputs.validate_selection(ROOT, changed, "generic")

    def test_discovery_evidence_rejects_mutated_bindings_closure_and_claims(self):
        values = self.discovery_records()
        inputs.validate_discovery_records(
            self.fixture_root, self.lock, *values, "generic")
        summary, bindings, guest, guest_raw, bindings_raw = values
        mutations = []
        changed = copy.deepcopy(summary); changed["os_qualified"] = True
        mutations.append((changed, bindings, guest, guest_raw, bindings_raw))
        changed = copy.deepcopy(bindings); changed["files"]["dnf.conf"] = "0" * 64
        changed_raw = (json.dumps(changed, sort_keys=True) + "\n").encode()
        rebound = copy.deepcopy(summary); rebound["input_bindings_sha256"] = hashlib.sha256(changed_raw).hexdigest()
        mutations.append((rebound, changed, guest, guest_raw, changed_raw))
        changed = copy.deepcopy(guest); changed["packages"][0]["signature_verified"] = False
        changed_raw = (json.dumps(changed, sort_keys=True) + "\n").encode()
        rebound = copy.deepcopy(summary); rebound["rpm_manifest_sha256"] = hashlib.sha256(changed_raw).hexdigest()
        mutations.append((rebound, bindings, changed, changed_raw, bindings_raw))
        changed = copy.deepcopy(guest); changed["closure_package_count"] -= 1
        changed_raw = (json.dumps(changed, sort_keys=True) + "\n").encode()
        rebound = copy.deepcopy(summary); rebound["rpm_manifest_sha256"] = hashlib.sha256(changed_raw).hexdigest()
        mutations.append((rebound, bindings, changed, changed_raw, bindings_raw))
        for candidate in mutations:
            with self.subTest(case=len(candidate[2].get("packages", []))), self.assertRaises(ValueError):
                inputs.validate_discovery_records(
                    self.fixture_root, self.lock, *candidate, "generic")

    def test_candidate_zip_streams_only_exact_members(self):
        packages = [
            {"filename": "one.rpm", "bytes": 3, "sha256": hashlib.sha256(b"one").hexdigest(),
             "nevra": "one-1-1.x86_64", "vendor": "Fedora", "license": "MIT",
             "signature_verified": True, "key_fingerprint": "A" * 40},
            {"filename": "two.rpm", "bytes": 3, "sha256": hashlib.sha256(b"two").hexdigest(),
             "nevra": "two-1-1.x86_64", "vendor": "Fedora", "license": "MIT",
             "signature_verified": True, "key_fingerprint": "A" * 40},
        ]
        guest = {"key": {"fingerprint": "A" * 40}, "packages": packages}
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            candidate, evidence = root / "candidate.zip", root / "evidence.zip"
            with zipfile.ZipFile(candidate, "w") as bundle:
                bundle.writestr("evidence/result.json", json.dumps(guest))
                bundle.writestr("rpms/one.rpm", b"one")
                bundle.writestr("rpms/two.rpm", b"two")
            with zipfile.ZipFile(evidence, "w") as bundle:
                bundle.writestr("result.json", "{}")
                bundle.writestr("input-bindings.json", "{}")
                empty = zipfile.ZipInfo("empty-command.stderr")
                empty.create_system = 3
                empty.external_attr = ((stat.S_IFREG | 0o600) << 16) | 0x20
                empty.compress_type = zipfile.ZIP_DEFLATED
                bundle.writestr(empty, b"")
            lock = {"package_count": 2, "package_bytes": 6,
                    "candidate_artifact": {"id": 1, "name": "container-runtime-rpm-candidates"},
                    "evidence_artifact": {"id": 2, "name": "container-runtime-fedora-package-evidence"}}
            self.artifact(candidate, lock["candidate_artifact"])
            self.artifact(evidence, lock["evidence_artifact"])
            inputs.unpack_discovery_artifacts(candidate, evidence, lock, root / "output")
            self.assertEqual((root / "output/rpms/one.rpm").read_bytes(), b"one")
            with candidate.open("ab") as stream:
                stream.write(b"changed")
            with self.assertRaises(ValueError):
                inputs.unpack_discovery_artifacts(candidate, evidence, lock, root / "changed")

    def test_zip_rejects_link_special_traversal_and_extra_members(self):
        packages = [{"filename": "one.rpm", "bytes": 3, "sha256": hashlib.sha256(b"one").hexdigest(),
                     "nevra": "one-1-1.x86_64", "vendor": "Fedora", "license": "MIT",
                     "signature_verified": True, "key_fingerprint": "A" * 40}]
        guest = {"key": {"fingerprint": "A" * 40}, "packages": packages}
        for case in ("traversal", "link", "special", "extra"):
            with self.subTest(case=case), tempfile.TemporaryDirectory() as directory:
                root = Path(directory); candidate = root / "candidate.zip"; evidence = root / "evidence.zip"
                with zipfile.ZipFile(candidate, "w") as bundle:
                    bundle.writestr("evidence/result.json", json.dumps(guest))
                    bundle.writestr("rpms/one.rpm", b"one")
                    if case == "traversal": bundle.writestr("../escape", b"x")
                    elif case == "extra": bundle.writestr("rpms/extra.rpm", b"x")
                    else:
                        row = zipfile.ZipInfo("linked")
                        row.external_attr = ((stat.S_IFLNK if case == "link" else stat.S_IFIFO)
                                             | 0o777) << 16
                        bundle.writestr(row, "target")
                with zipfile.ZipFile(evidence, "w") as bundle:
                    bundle.writestr("result.json", "{}")
                    bundle.writestr("input-bindings.json", "{}")
                lock = {"package_count": 1, "package_bytes": 3,
                        "candidate_artifact": {"id": 1, "name": "container-runtime-rpm-candidates"},
                        "evidence_artifact": {"id": 2, "name": "container-runtime-fedora-package-evidence"}}
                self.artifact(candidate, lock["candidate_artifact"])
                self.artifact(evidence, lock["evidence_artifact"])
                with self.assertRaises(ValueError):
                    inputs.unpack_discovery_artifacts(candidate, evidence, lock, root / "output")

    def test_delta_is_additive_exact_and_transaction_is_closed(self):
        before = ["base\t0\t1\t1\tx86_64", "keep\t0\t1\t1\tx86_64"]
        identities = {
            "keep": {"identity": before[1], "nevra": "keep-1-1.x86_64", "path": "/rpms/keep.rpm"},
            "new": {"identity": "new\t0\t1\t1\tx86_64", "nevra": "new-1-1.x86_64", "path": "/rpms/new.rpm"},
        }
        roots = {"keep": "keep-1-1.x86_64"}
        root_identities = {"keep": identities["keep"]["identity"]}
        delta = install.select_delta(
            before, identities, roots, root_identities, ["new-1-1.x86_64"])
        after = sorted(before + [identities["new"]["identity"]])
        before_hash, after_hash = install.require_transaction(before, after, delta,
                                                               [identities["keep"]["identity"]])
        self.assertEqual(len(before_hash), 64); self.assertEqual(len(after_hash), 64)
        changed = copy.deepcopy(identities); changed["new"]["identity"] = "base\t0\t2\t1\tx86_64"
        with self.assertRaises(ValueError):
            install.select_delta(before, changed, roots, root_identities, ["new-1-1.x86_64"])
        with self.assertRaises(ValueError): install.require_transaction(before, after + ["extra\t0\t1\t1\tx86_64"], delta, after)
        with self.assertRaises(ValueError):
            install.select_delta(before, identities, roots, root_identities,
                                 ["keep-1-1.x86_64"])

    def test_generated_contract_is_accepted_but_remains_unqualified(self):
        runsc = container_hosted.load_authenticated_runsc(ROOT, verify=lambda *args: None)
        summary, _, _, _, _ = self.discovery_records()
        packages = self.package_rows()
        images = self.fixture_images
        selected = images["images"]["generic"]
        package_plan = inputs.validate_source_package_plan(
            ROOT, self.lock,
            self.lock["source_package_plan"]["requested_root_nevras"],
            "generic")
        install_record = {
            "before_inventory_sha256": package_plan["source_inventory_sha256"],
            "after_inventory_sha256": package_plan["source_inventory_sha256"],
            "source_inventory_sha256": package_plan["source_inventory_sha256"],
            "requested_root_nevras": package_plan["requested_root_nevras"],
            "added_nevras": [], "rpm_transaction_empty": True,
            "daemon_configuration_sha256": inputs.digest(ROOT / "image/container/daemon.json"),
        }
        contract = inputs.build_contract(
            self.fixture_root, self.lock, summary, packages, install_record, runsc,
            "generic")
        container_hosted.validate_fedora_contract(
            contract, runsc, self.fixture_root,
            selected["tested_commit"], "generic")
        self.assertTrue(contract["installed"])
        self.assertFalse(contract["qualified"])
        self.assertFalse(contract["os_qualified"])
        self.assertFalse(contract["release_qualified"])
        for field, value in (
            ("repository", {"id": 1, "full_name": "other/repository"}),
            ("run_id", self.lock["run_id"] + 1),
            ("run_attempt", self.lock["run_attempt"] + 1),
            ("source_commit", "0" * 40),
            ("artifact", {**self.lock["candidate_artifact"], "sha256": "0" * 64}),
        ):
            changed = copy.deepcopy(contract)
            changed["discovery"][field] = value
            with self.subTest(binding=field), self.assertRaises(ValueError):
                container_hosted.validate_fedora_contract(
                    changed, runsc, self.fixture_root,
                    selected["tested_commit"],
                    "generic")
        changed = copy.deepcopy(contract)
        changed["installation"]["image_producer"]["run_attempt"] += 1
        with self.assertRaises(ValueError):
            container_hosted.validate_fedora_contract(
                changed, runsc, self.fixture_root,
                selected["tested_commit"], "generic")

    def test_nested_build_resources_bind_observed_path_and_requested_parent(self):
        clean_events = ("low 0\nhigh 0\nmax 3\noom 0\noom_kill 0\n"
                        "oom_group_kill 0\nsock_throttled 0")
        requested_parent = (
            "/system.slice/symbi-container-image-build-test.service/image-build/run")
        installer_cgroup = requested_parent + "/libpod-" + "a" * 64
        raw_cgroup_identity = "0::" + installer_cgroup + "\n"
        direct = {
            "observed_cgroup": installer_cgroup,
            "cgroup_identity": install.cgroup_identity_observation(
                raw_cgroup_identity),
            "limits": copy.deepcopy(inputs.INSTALL_DIRECT_LIMITS),
            "cgroup_final": {
                **inputs.INSTALL_DIRECT_LIMITS, "memory.peak": "1048576",
                "memory.events": clean_events,
                "cpu.stat": "usage_usec 1\nuser_usec 1\nsystem_usec 0",
            },
        }
        inputs.validate_install_resources(direct, requested_parent)
        direct_parent = copy.deepcopy(direct)
        direct_parent["observed_cgroup"] = requested_parent
        direct_parent["cgroup_identity"] = install.cgroup_identity_observation(
            "0::" + requested_parent + "\n")
        inputs.validate_install_resources(direct_parent, requested_parent)
        parent_path = Path(
            "/sys/fs/cgroup/system.slice/symbi-container-image-build-test.service/image-build")
        parent = {
            "image_build_parent_cgroup":
                "/system.slice/symbi-container-image-build-test.service/image-build",
            "image_run_cgroup_parent":
                "/system.slice/symbi-container-image-build-test.service/image-build/run",
            "image_build_limits_verified": copy.deepcopy(
                runtime_image_build.BUILD_PARENT_LIMITS),
            "image_build_cgroup_final": {
                **runtime_image_build.BUILD_PARENT_LIMITS, "memory.peak": "2097152",
                "memory.events": clean_events, "cpu.stat": "usage_usec 2",
            },
        }
        runtime_image_build.validate_build_parent_record(parent, parent_path)

        direct_mutations = (
            ("observed_cgroup", None,
             requested_parent.replace("/run", "/other") + "/leaf"),
            ("observed_cgroup", None, requested_parent + "away/leaf"),
            ("observed_cgroup", None, requested_parent + "//leaf"),
            ("observed_cgroup", None, requested_parent + "/../escape"),
            ("cgroup_identity", "bytes", direct["cgroup_identity"]["bytes"] + 1),
            ("cgroup_identity", "sha256", "0" * 64),
            ("cgroup_identity", "hex", direct["cgroup_identity"]["hex"].upper()),
            ("limits", "pids.max", "128"),
            ("cgroup_final", "pids.max", "128"),
            ("cgroup_final", "memory.events", clean_events.replace("oom 0", "oom 1")),
            ("cgroup_final", "memory.events", clean_events.replace("low 0\n", "")),
            ("cgroup_final", "memory.events", clean_events + "\nmax 4"),
            ("cgroup_final", "memory.events",
             clean_events.replace("sock_throttled 0", "sock_throttled unknown")),
            ("cgroup_final", "cpu.stat", "user_usec 1\nsystem_usec 0"),
            ("cgroup_final", "cpu.stat", "usage_usec 1\nusage_usec 2"),
            ("cgroup_final", "cpu.stat", "usage_usec unknown"),
        )
        for section, field, value in direct_mutations:
            changed = copy.deepcopy(direct)
            if field is None:
                changed[section] = value
            else:
                changed[section][field] = value
            with self.subTest(level="direct", section=section, field=field), \
                    self.assertRaises(ValueError):
                inputs.validate_install_resources(changed, requested_parent)

        parent_mutations = (
            ("image_build_parent_cgroup", None, "/system.slice/other/image-build"),
            ("image_run_cgroup_parent", None,
             "/system.slice/symbi-container-image-build-test.service/other/run"),
            ("image_build_limits_verified", "pids.max", "max"),
            ("image_build_cgroup_final", "pids.max", "max"),
            ("image_build_cgroup_final", "memory.events",
             clean_events.replace("oom_kill 0", "oom_kill 1")),
            ("image_build_cgroup_final", "memory.events",
             clean_events.replace("high 0\n", "")),
            ("image_build_cgroup_final", "cpu.stat", "user_usec 1"),
            ("image_build_cgroup_final", "cpu.stat",
             "usage_usec 1\nusage_usec 2"),
        )
        for section, field, value in parent_mutations:
            changed = copy.deepcopy(parent)
            if field is None:
                changed[section] = value
            else:
                changed[section][field] = value
            with self.subTest(level="parent", section=section, field=field), \
                    self.assertRaises(ValueError):
                runtime_image_build.validate_build_parent_record(changed, parent_path)

        self.assertEqual(
            install.unified_cgroup_path(raw_cgroup_identity),
            installer_cgroup)
        self.assertEqual(
            install.cgroup_identity_observation(b"0::/\n"),
            {"hex": "303a3a2f0a", "bytes": 5,
             "sha256": "e57fd7b21104f091de366ace1464596378a498b0a5e63f1b21147a8998c20107"})
        undecodable = install.cgroup_identity_observation(b"0::/group/\xff\n")
        self.assertEqual(undecodable["hex"], "303a3a2f67726f75702fff0a")
        with self.assertRaisesRegex(ValueError, "not UTF-8"):
            install.unified_cgroup_path(b"0::/group/\xff\n")
        with tempfile.TemporaryDirectory() as temporary:
            identity_path = Path(temporary) / "cgroup"
            identity_path.write_bytes(raw_cgroup_identity.encode())
            self.assertEqual(install.read_cgroup_identity(identity_path),
                             raw_cgroup_identity.encode())
            identity_path.write_bytes(
                b"x" * (install.MAX_CGROUP_IDENTITY_BYTES + 1))
            with self.assertRaisesRegex(ValueError, "exceeds its bound"):
                install.read_cgroup_identity(identity_path)
        unusual_leaf = r"libpod payload-[buildah]\\x2dfoo,bar=1.scope"
        unusual_path = requested_parent + "/" + unusual_leaf
        self.assertEqual(
            install.unified_cgroup_path("0::" + unusual_path + "\n"),
            unusual_path)
        unusual_direct = copy.deepcopy(direct)
        unusual_direct["observed_cgroup"] = unusual_path
        unusual_direct["cgroup_identity"] = install.cgroup_identity_observation(
            "0::" + unusual_path + "\n")
        inputs.validate_install_resources(unusual_direct, requested_parent)
        for raw in ("", "1:name:/group\n", "0::/group\n0::/other\n",
                    "0::relative\n", "0::/\n", "0::/group/../escape\n",
                    "0::/group/.\n", "0:://group\n", "0::/group/\n",
                    "0::/group/nul\x00name\n",
                    "0::/group/control\tname\n", "0::/group/del\x7fname\n",
                    "0::/group/line\u2028name\n",
                    "0::/group/bidi\u202ename\n"):
            with self.subTest(cgroup_identity=raw), self.assertRaises(ValueError):
                install.unified_cgroup_path(raw)
        with self.assertRaisesRegex(ValueError, "exceeds its bound"):
            install.unified_cgroup_path(
                "0::/" + "x" * install.MAX_CGROUP_PATH_BYTES + "\n")

        for unsafe_path in (
                requested_parent + "/control\tleaf",
                requested_parent + "/../escape",
                requested_parent + "//leaf"):
            unsafe_direct = copy.deepcopy(direct)
            unsafe_direct["observed_cgroup"] = unsafe_path
            unsafe_direct["cgroup_identity"] = install.cgroup_identity_observation(
                "0::" + unsafe_path + "\n")
            with self.subTest(unsafe_validator_path=unsafe_path), \
                    self.assertRaises(ValueError):
                inputs.validate_install_resources(unsafe_direct, requested_parent)

    def test_failed_build_retains_bounded_installer_result_without_masking_failure(self):
        requested_parent = (
            "/system.slice/symbi-container-image-build-test.service/image-build/run")
        installer_cgroup = requested_parent + "/libpod-" + "b" * 64
        clean_events = ("low 0\nhigh 0\nmax 0\noom 0\noom_kill 0\n"
                        "oom_group_kill 0\nsock_throttled 0")
        result = {
            "schema": 1, "passed": False, "installed": False,
            "observed_cgroup": installer_cgroup,
            "cgroup_identity": install.cgroup_identity_observation(
                "0::" + installer_cgroup + "\n"),
            "limits": copy.deepcopy(inputs.INSTALL_DIRECT_LIMITS),
            "cgroup_final": {
                **inputs.INSTALL_DIRECT_LIMITS, "memory.peak": "1048576",
                "memory.events": clean_events,
                "cpu.stat": "usage_usec 2\nuser_usec 1\nsystem_usec 1",
            },
            "failure": "ValueError: deliberate installer failure",
        }
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            output, evidence = root / "output", root / "evidence"
            output.mkdir(mode=0o700); evidence.mkdir()
            raw = (json.dumps(result, indent=2) + "\n").encode()
            build_record, saved = {}, []
            failure = RuntimeError("primary image build failure")

            def fail_build():
                (output / "result.json").write_bytes(raw)
                (output / "result.json").chmod(0o600)
                raise failure

            try:
                runtime_image_build.run_with_install_retention(
                    fail_build, output, evidence, requested_parent,
                    build_record, lambda: saved.append(copy.deepcopy(build_record)))
            except RuntimeError as caught:
                self.assertIs(caught, failure)
            else:
                self.fail("the primary build failure was not restored")
            self.assertEqual((evidence / "install/result.json").read_bytes(), raw)
            self.assertEqual(build_record["observed_installer_cgroup"], installer_cgroup)
            self.assertEqual(build_record["installer_cgroup_identity"],
                             result["cgroup_identity"])
            self.assertEqual(build_record["retained_install_result"]["bytes"], len(raw))
            self.assertTrue(saved)

            mismatched = copy.deepcopy(result)
            mismatched["observed_cgroup"] = requested_parent
            other_output, other_evidence = root / "other-output", root / "other-evidence"
            other_output.mkdir(mode=0o700); other_evidence.mkdir()
            mismatch_raw = (json.dumps(mismatched) + "\n").encode()
            (other_output / "result.json").write_bytes(mismatch_raw)
            (other_output / "result.json").chmod(0o600)
            mismatch_record = {}
            with self.assertRaisesRegex(ValueError, "resource evidence is incomplete"):
                runtime_image_build.run_with_install_retention(
                    lambda: None, other_output, other_evidence, requested_parent,
                    mismatch_record, lambda: None)
            self.assertEqual(
                (other_evidence / "install/result.json").read_bytes(), mismatch_raw)

            unsafe_output, unsafe_evidence = root / "unsafe-output", root / "unsafe-evidence"
            unsafe_output.mkdir(mode=0o700); unsafe_evidence.mkdir()
            (unsafe_output / "real.json").write_bytes(raw)
            (unsafe_output / "real.json").chmod(0o600)
            (unsafe_output / "result.json").symlink_to("real.json")
            unsafe_failure = RuntimeError("preserve this failure")
            unsafe_record = {}

            def fail_unsafe():
                raise unsafe_failure

            try:
                runtime_image_build.run_with_install_retention(
                    fail_unsafe, unsafe_output, unsafe_evidence, requested_parent,
                    unsafe_record, lambda: None)
            except RuntimeError as caught:
                self.assertIs(caught, unsafe_failure)
            else:
                self.fail("unsafe diagnostic copy masked the primary failure")
            self.assertIn("bounded regular file",
                          unsafe_record["install_evidence_retention_failure"])
            self.assertFalse((unsafe_evidence / "install").exists())

            linked_output, linked_evidence = root / "linked-output", root / "linked-evidence"
            linked_output.mkdir(mode=0o700); linked_evidence.mkdir()
            (linked_output / "result.json").write_bytes(raw)
            (linked_output / "result.json").chmod(0o600)
            outside = root / "outside"
            outside.mkdir()
            (linked_evidence / "install").symlink_to(outside, target_is_directory=True)
            linked_failure = RuntimeError("preserve destination failure")
            linked_record = {}

            def fail_linked():
                raise linked_failure

            try:
                runtime_image_build.run_with_install_retention(
                    fail_linked, linked_output, linked_evidence, requested_parent,
                    linked_record, lambda: None)
            except RuntimeError as caught:
                self.assertIs(caught, linked_failure)
            else:
                self.fail("unsafe retained destination masked the primary failure")
            self.assertIn("direct regular directory",
                          linked_record["install_evidence_retention_failure"])
            self.assertEqual(list(outside.iterdir()), [])

    def test_manual_hosted_workflow_has_bounded_offline_build_and_false_claims(self):
        workflow = (ROOT / ".github/workflows/container-runtime-image.yml").read_text()
        wrapper = (ROOT / "scripts/check-container-runtime-image.sh").read_text()
        builder = (ROOT / "image/container/runtime_image_build.py").read_text()
        installer = (ROOT / "image/container/install.py").read_text()
        self.assertIn("workflow_dispatch:", workflow)
        self.assertNotIn("\n  push:", workflow)
        self.assertIn("actions: read", workflow)
        self.assertIn("atomic-image-run.json", workflow)
        selection_check = (
            "validate_selection(root, candidates, variant=variant)")
        self.assertIn(selection_check, workflow)
        self.assertIn("require_desktop_image(images, pins, variant)", workflow)
        self.assertIn("validate_download_metadata(root, candidates, images", workflow)
        producer_check = (
            'python3 -m image.boot.producer_metadata "$SYMBI_IMAGE_VARIANT"')
        self.assertIn(producer_check, workflow)
        self.assertIn("SYMBI_GITHUB_TOKEN: ${{ github.token }}", workflow)
        self.assertIn("unset SYMBI_GITHUB_TOKEN GH_TOKEN GITHUB_TOKEN", workflow)
        self.assertIn("python3 -m image.container.transfer", workflow)
        self.assertNotIn("> .cache/container-runtime", workflow)
        first_zip = workflow.index("actions/artifacts/${values[1]}/zip")
        self.assertLess(workflow.index(selection_check), first_zip)
        self.assertLess(workflow.index(selection_check),
                        workflow.index("mkdir -m 0700 .cache"))
        self.assertLess(
            workflow.index("unset SYMBI_GITHUB_TOKEN GH_TOKEN GITHUB_TOKEN"),
            workflow.index(selection_check))
        self.assertLess(
            workflow.index(producer_check),
            workflow.index("validate_download_metadata(root, candidates, images"))
        self.assertLess(
            workflow.index("validate_download_metadata(root, candidates, images"),
            first_zip)
        self.assertIn("check-container-runtime-image.sh prepare", workflow)
        self.assertIn("check-container-runtime-image.sh build", workflow)
        self.assertIn("MemoryMax=4G", wrapper)
        self.assertIn("MemorySwapMax=0", wrapper)
        self.assertIn('"--network=none"', builder)
        self.assertIn('"--cgroupns=host"', builder)
        self.assertIn('"--jobs=1"', builder)
        self.assertNotIn('"--pids-limit=128"', builder)
        self.assertIn(
            '"--cgroup-parent=" + record["image_run_cgroup_parent"]', builder)
        self.assertEqual(install.LIMITS, inputs.INSTALL_DIRECT_LIMITS)
        self.assertEqual(install.LIMITS["pids.max"], "max")
        self.assertEqual(runtime_image_build.BUILD_PARENT_LIMITS["pids.max"], "128")
        self.assertLess(installer.index("record ="),
                        installer.index("require(limits == LIMITS"))
        self.assertLess(installer.index("    save()\n    try:"),
                        installer.index("require(limits == LIMITS"))
        main = installer[installer.index("def main():"):]
        self.assertLess(main.index('record["cgroup_identity"] ='),
                        main.index("cgroup = unified_cgroup_path"))
        self.assertIn("package_inventory.py", (ROOT / "image/container/runtime_image_prepare.py").read_text())
        self.assertIn('"qualified": False', installer)
        self.assertNotIn("--nodeps", installer)
        self.assertNotIn("--force", installer)


if __name__ == "__main__":
    unittest.main()
