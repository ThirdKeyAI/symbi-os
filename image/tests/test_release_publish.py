"""Release publication safety tests; no registry or signing side effects."""
import base64
import hashlib
import io
import json
import os
from pathlib import Path
import stat
import tarfile
import tempfile
import unittest
from unittest import mock
import zipfile

from image.release import (
    candidate_artifact,
    fetch_inputs,
    github_state,
    promote,
    publish,
    stage,
)
from image.release.contract import QUALIFICATION_REPOSITORIES
from image.toolchain import bootstrap_crane


class CandidateArtifactTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def test_extracts_only_bounded_regular_members(self):
        archive = self.root / "candidate.zip"
        with zipfile.ZipFile(archive, "w") as bundle:
            bundle.writestr("manifest.json", json.dumps({"schema": 1}))
            bundle.writestr("generic/p0-03.json", "{}")
        output = self.root / "output"
        candidate_artifact.extract(archive, output)
        self.assertEqual(json.loads((output / "manifest.json").read_text()),
                         {"schema": 1})

    def test_refuses_traversal_and_links(self):
        for index, row in enumerate(("../escape", "linked")):
            with self.subTest(row=row):
                archive = self.root / f"unsafe-{index}.zip"
                with zipfile.ZipFile(archive, "w") as bundle:
                    bundle.writestr("manifest.json", "{}")
                    info = zipfile.ZipInfo(row)
                    if row == "linked":
                        info.external_attr = (stat.S_IFLNK | 0o777) << 16
                    bundle.writestr(info, "target")
                with self.assertRaises(ValueError):
                    candidate_artifact.extract(archive, self.root / f"out-{index}")


class GitHubStateTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def _response(self, status, body):
        path = self.root / f"response-{status}.txt"
        path.write_bytes(
            f"HTTP/2.0 {status} status\r\ncontent-type: application/json\r\n\r\n".encode()
            + json.dumps(body).encode()
        )
        return path

    def test_release_lookup_distinguishes_missing_from_api_failure(self):
        missing = self._response(404, {"message": "Not Found"})
        self.assertEqual(
            github_state.release_action(
                missing, command_status=1, release_tag="v0.1.0"
            ), "create",
        )
        failure = self._response(503, {"message": "unavailable"})
        with self.assertRaisesRegex(ValueError, "without an authenticated 404"):
            github_state.release_action(
                failure, command_status=1, release_tag="v0.1.0"
            )

    def test_only_exact_draft_is_resumable(self):
        document = {
            "tag_name": "v0.1.0", "name": "Symbi OS v0.1.0",
            "draft": True, "prerelease": False, "assets": [],
        }
        self.assertEqual(github_state.release_action(
            self._response(200, document), command_status=0,
            release_tag="v0.1.0",
        ), "resume")
        document["draft"] = False
        with self.assertRaisesRegex(ValueError, "resumable draft"):
            github_state.release_action(
                self._response(200, document), command_status=0,
                release_tag="v0.1.0",
            )

    def test_only_attempt_qualified_immutable_assets_are_resumable(self):
        valid = [
            "symbi-os-prepublication-evidence-17-2.tar.gz",
            "symbi-os-prepublication-evidence-17-2.tar.gz.sha256",
            "publication-17-2.json",
            "publication-17-2.bundle.json",
            "symbi-os-release-evidence-17-2.tar.gz",
            "symbi-os-release-evidence-17-2.tar.gz.sha256",
        ]
        document = {
            "tag_name": "v0.1.0", "name": "Symbi OS v0.1.0",
            "draft": True, "prerelease": False,
            "assets": [{"name": name, "state": "uploaded"} for name in valid],
        }
        self.assertEqual(github_state.release_action(
            self._response(200, document), command_status=0,
            release_tag="v0.1.0",
        ), "resume")
        document["assets"][0]["name"] = "symbi-os-prepublication-evidence.tar.gz"
        with self.assertRaisesRegex(ValueError, "unexpected"):
            github_state.release_action(
                self._response(200, document), command_status=0,
                release_tag="v0.1.0",
            )

    def test_qualification_packages_must_be_private_and_linked(self):
        paths = {}
        for variant, name in github_state.PACKAGE_NAMES.items():
            path = self.root / f"{variant}.json"
            path.write_text(json.dumps({
                "name": name, "package_type": "container",
                "visibility": "private",
                "repository": {"full_name": "ThirdKeyAI/symbi-os"},
            }))
            paths[variant] = path
        github_state.validate_packages(paths)
        document = json.loads(paths["generic"].read_text())
        document["visibility"] = "public"
        paths["generic"].write_text(json.dumps(document))
        with self.assertRaisesRegex(ValueError, "private container package"):
            github_state.validate_packages(paths)

    def test_production_packages_must_be_public_and_linked(self):
        paths = {}
        for variant, name in github_state.PRODUCTION_PACKAGE_NAMES.items():
            path = self.root / f"production-{variant}.json"
            path.write_text(json.dumps({
                "name": name, "package_type": "container",
                "visibility": "public",
                "repository": {"full_name": "ThirdKeyAI/symbi-os"},
            }))
            paths[variant] = path
        github_state.validate_packages(
            paths, names=github_state.PRODUCTION_PACKAGE_NAMES,
            visibility="public",
        )
        document = json.loads(paths["nvidia"].read_text())
        document["visibility"] = "private"
        paths["nvidia"].write_text(json.dumps(document))
        with self.assertRaisesRegex(ValueError, "public container package"):
            github_state.validate_packages(
                paths, names=github_state.PRODUCTION_PACKAGE_NAMES,
                visibility="public",
            )

    def test_release_source_must_precede_the_exact_protected_main_head(self):
        source = "a" * 40
        main = "b" * 40
        branch = self.root / "main.json"
        compare = self.root / "compare.json"
        branch.write_text(json.dumps({
            "name": "main", "protected": True,
            "commit": {"sha": main},
        }))
        comparison = {
            "status": "ahead", "ahead_by": 3, "behind_by": 0,
            "base_commit": {"sha": source},
            "merge_base_commit": {"sha": source},
            "head_commit": {"sha": main},
        }
        compare.write_text(json.dumps(comparison))
        self.assertEqual(github_state.protected_main_sha(branch), main)
        self.assertEqual(github_state.validate_release_source(
            branch, compare, source_commit=source,
        ), main)

        invalid_branches = (
            {"name": "main", "protected": False, "commit": {"sha": main}},
            {"name": "other", "protected": True, "commit": {"sha": main}},
            {"name": "main", "protected": True, "commit": {"sha": "short"}},
        )
        for document in invalid_branches:
            with self.subTest(branch=document):
                branch.write_text(json.dumps(document))
                with self.assertRaisesRegex(ValueError, "protected main"):
                    github_state.validate_release_source(
                        branch, compare, source_commit=source,
                    )

    def test_release_source_refuses_divergence_or_changed_api_binding(self):
        source = "a" * 40
        main = "b" * 40
        branch = self.root / "main.json"
        compare = self.root / "compare.json"
        branch.write_text(json.dumps({
            "name": "main", "protected": True,
            "commit": {"sha": main},
        }))
        valid = {
            "status": "ahead", "ahead_by": 1, "behind_by": 0,
            "base_commit": {"sha": source},
            "merge_base_commit": {"sha": source},
            "head_commit": {"sha": main},
        }
        mutations = (
            ("status", "identical"),
            ("status", "diverged"),
            ("behind_by", 1),
            ("ahead_by", 0),
            ("ahead_by", True),
            ("base_commit", {"sha": "c" * 40}),
            ("merge_base_commit", {"sha": "c" * 40}),
            ("head_commit", {"sha": "c" * 40}),
        )
        for key, value in mutations:
            with self.subTest(key=key, value=value):
                document = dict(valid)
                document[key] = value
                compare.write_text(json.dumps(document))
                with self.assertRaisesRegex(ValueError, "not equal to or an ancestor"):
                    github_state.validate_release_source(
                        branch, compare, source_commit=source,
                    )
        compare.write_text(json.dumps(valid))
        for malformed in ("short", "A" * 40):
            with self.subTest(source=malformed), self.assertRaisesRegex(
                    ValueError, "full lowercase"):
                github_state.validate_release_source(
                    branch, compare, source_commit=malformed,
                )

        identical = {
            "status": "identical", "ahead_by": 0, "behind_by": 0,
            "base_commit": {"sha": main},
            "merge_base_commit": {"sha": main},
            "head_commit": {"sha": main},
        }
        compare.write_text(json.dumps(identical))
        self.assertEqual(github_state.validate_release_source(
            branch, compare, source_commit=main,
        ), main)


class PublisherBoundaryTests(unittest.TestCase):
    def test_secret_bearing_tool_must_match_the_exact_binary_pin(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        binary = Path(temporary.name) / "cosign"
        binary.write_bytes(b"authenticated executable")
        expected = hashlib.sha256(binary.read_bytes()).hexdigest()
        self.assertEqual(
            publish._regular_tool(
                binary, "Cosign", expected, binary.stat().st_size,
                expected_size=binary.stat().st_size,
            ),
            binary,
        )
        binary.write_bytes(b"changed executable")
        with self.assertRaisesRegex(ValueError, "unsafe"):
            publish._regular_tool(
                binary, "Cosign", expected, 1024,
                expected_size=binary.stat().st_size,
            )

    def test_repository_release_public_key_matches_committed_trust(self):
        trust = json.loads(
            (publish.ROOT / "image/release-trust.json").read_text()
        )
        key = publish._trusted_public_key(trust)
        self.assertEqual(publish.digest_path(key), trust["public_key_sha256"])

    def test_non_signing_commands_never_inherit_key_material(self):
        seen = []

        def run(*_args, **kwargs):
            seen.append(kwargs["env"])
            return mock.Mock(returncode=0, stdout=b"ok", stderr=b"")

        environment = {
            "COSIGN_PRIVATE_KEY": "secret-key", "COSIGN_PASSWORD": "password",
            "GH_TOKEN": "registry-token", "GITHUB_TOKEN": "workflow-token",
            "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "oidc-token",
            "SIGSTORE_ID_TOKEN": "sigstore-token", "COSIGN_KEY": "other-key",
            "PATH": "/usr/bin:/bin",
        }
        with mock.patch.dict(os.environ, environment, clear=True), \
                mock.patch.object(publish.subprocess, "run", side_effect=run):
            publish._run(["crane", "version"])
            publish._run(["cosign", "sign"], signing_secret=True)
        self.assertNotIn("COSIGN_PRIVATE_KEY", seen[0])
        self.assertNotIn("COSIGN_PASSWORD", seen[0])
        for name in ("GH_TOKEN", "GITHUB_TOKEN", "ACTIONS_ID_TOKEN_REQUEST_TOKEN",
                     "SIGSTORE_ID_TOKEN", "COSIGN_KEY"):
            self.assertNotIn(name, seen[0])
            self.assertNotIn(name, seen[1])
        self.assertEqual(seen[1]["COSIGN_PRIVATE_KEY"], "secret-key")

    def test_publisher_refuses_non_hosted_or_wrong_tag_context(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            with self.assertRaisesRegex(ValueError, "protected-tag"):
                publish._require_hosted_environment("1" * 40, "v0.1.0")

    def test_run_ids_are_strictly_positive_decimal(self):
        self.assertEqual(fetch_inputs._positive("17"), 17)
        for value in ("", "0", "-1", "1.0", " 1", "1 ", "01"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                fetch_inputs._positive(value)

    def test_registry_probe_only_accepts_explicit_missing_manifest(self):
        with mock.patch.object(
            publish, "_probe",
            return_value=(1, "", "MANIFEST_UNKNOWN: manifest unknown"),
        ):
            self.assertIsNone(publish._registry_digest(Path("crane"), "image:tag"))
        for error in (
            "UNAUTHORIZED: authentication required",
            "Get https://ghcr.io/v2/: connection timed out",
            "unexpected status code 503 Service Unavailable",
            "TOOMANYREQUESTS: rate limit exceeded",
        ):
            with self.subTest(error=error), mock.patch.object(
                publish, "_probe", return_value=(1, "", error),
            ), self.assertRaisesRegex(ValueError, "without proving absence"):
                publish._registry_digest(Path("crane"), "image:tag")

    def test_all_variants_copy_before_any_signing(self):
        manifest = {"variants": {
            variant: {
                "qualification_subject": f"qualification/{variant}@sha256:" +
                                         ("a" if variant == "generic" else "b") * 64,
                "repository": f"production/{variant}",
                "subject": f"production/{variant}@sha256:" +
                           ("a" if variant == "generic" else "b") * 64,
                "evidence": {"p0_03": {"sha256": "c" * 64}},
            }
            for variant in ("generic", "nvidia")
        }}
        signed = mock.Mock()
        with mock.patch.object(
            publish, "_upload_subject",
            side_effect=["production/generic:release-candidate-7",
                         ValueError("second copy failed")],
        ), mock.patch.object(publish, "_sign_variant", signed):
            with self.assertRaisesRegex(ValueError, "second copy failed"):
                publish._copy_then_sign_variants(
                    Path("cosign"), Path("crane"), Path("public.key"),
                    manifest, Path("output"), {}, "d" * 64, 7,
                )
        signed.assert_not_called()

    def test_canonical_generic_tag_promotes_last(self):
        self.assertEqual(promote.PROMOTION_ORDER, ("nvidia", "generic"))

    def test_promotion_copies_from_immutable_subject_in_safe_order(self):
        plan = {"publication_targets": {}}
        for variant, letter in (("generic", "a"), ("nvidia", "b")):
            repository = f"ghcr.io/thirdkeyai/os-{variant}"
            digest = "sha256:" + letter * 64
            plan["publication_targets"][variant] = {
                "tag": f"{repository}:v0.1.0",
                "subject": f"{repository}@{digest}",
                "expected_digest": digest,
                "production_staging_tag": f"{repository}:release-candidate-7",
            }
        observed = {}

        def digest(_crane, reference):
            if reference.endswith(":v0.1.0"):
                return observed.get(reference)
            raise AssertionError(reference)

        def run(command, **_kwargs):
            self.assertEqual(command[1], "copy")
            source, target = command[2:]
            self.assertIn("@sha256:", source)
            self.assertNotIn("release-candidate", source)
            observed[target] = source.split("@", 1)[1]

        with mock.patch.object(promote, "_registry_digest", side_effect=digest), \
                mock.patch.object(promote, "_run", side_effect=run) as invoked:
            result = promote._promote_tags(Path("crane"), plan)
        copies = [call.args[0][2] for call in invoked.call_args_list]
        self.assertIn("os-nvidia", copies[0])
        self.assertIn("os-generic", copies[1])
        self.assertEqual(set(result), {"generic", "nvidia"})

    def test_promotion_preflights_both_tags_before_any_copy(self):
        plan = {"publication_targets": {}}
        for variant, letter in (("generic", "a"), ("nvidia", "b")):
            repository = f"ghcr.io/thirdkeyai/os-{variant}"
            digest = "sha256:" + letter * 64
            plan["publication_targets"][variant] = {
                "tag": f"{repository}:v0.1.0",
                "subject": f"{repository}@{digest}",
                "expected_digest": digest,
                "production_staging_tag": f"{repository}:release-candidate-7",
            }

        def digest(_crane, reference):
            if "nvidia" in reference:
                return "sha256:" + "f" * 64
            return None

        with mock.patch.object(
            promote, "_registry_digest", side_effect=digest,
        ), mock.patch.object(promote, "_run") as copied, \
                self.assertRaisesRegex(ValueError, "another digest"):
            promote._promote_tags(Path("crane"), plan)
        copied.assert_not_called()

    def test_duplicate_identical_provenance_attestations_are_retry_safe(self):
        statement = {
            "predicateType": publish.PROVENANCE_TYPE,
            "predicate": {"buildDefinition": {"buildType": "example"}},
            "subject": [{"name": "image", "digest": {"sha256": "a" * 64}}],
        }
        envelope = {
            "payload": base64.b64encode(json.dumps(statement).encode()).decode(),
        }
        with mock.patch.object(
            publish, "_run", return_value=json.dumps([envelope, envelope]).encode()
        ):
            observed = publish._verified_attestation(
                Path("cosign"), Path("key"), "subject",
                {"predicate": statement["predicate"]},
            )
        self.assertEqual(observed, statement)

    def test_conflicting_provenance_attestations_are_refused(self):
        predicate = {"buildDefinition": {"buildType": "example"}}
        statements = [
            {"predicateType": publish.PROVENANCE_TYPE, "predicate": predicate,
             "subject": [{"name": name}]}
            for name in ("first", "second")
        ]
        envelopes = [{"payload": base64.b64encode(json.dumps(row).encode()).decode()}
                     for row in statements]
        with mock.patch.object(
            publish, "_run", return_value=json.dumps(envelopes).encode()
        ), self.assertRaisesRegex(ValueError, "one unique"):
            publish._verified_attestation(
                Path("cosign"), Path("key"), "subject",
                {"predicate": predicate},
            )


class StagingBoundaryTests(unittest.TestCase):
    def test_unqualified_images_only_enter_isolated_qualification_repositories(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        uploaded = []

        def extract(_source, destination, *, variant, **_kwargs):
            destination.mkdir(parents=True)
            layout = destination / "oci"
            layout.mkdir()
            digest = "sha256:" + ("a" if variant == "generic" else "b") * 64
            return ({}, {"archive": {"manifest_digest": digest}}, layout,
                    destination / "archive")

        def upload(_crane, _layout, repository, digest, run_id):
            uploaded.append(repository)
            return f"{repository}:release-candidate-{run_id}"

        def configuration(path, **_kwargs):
            value = str(path)
            if "cosign-bootstrap" in value:
                return {"kind": "cosign-authentication"}
            if "crane-bootstrap" in value:
                return {"kind": "crane-authentication"}
            name = Path(path).name
            if name == "release-trust.json":
                return {
                    "repositories": {
                        "generic": "ghcr.io/thirdkeyai/symbiont-os",
                        "nvidia": "ghcr.io/thirdkeyai/symbiont-os-nvidia",
                    },
                    "public_key_sha256": "c" * 64,
                }
            if name == "base-images.json":
                return {"variants": {
                    variant: {"image": "base@sha256:" + "d" * 64}
                    for variant in ("generic", "nvidia")
                }}
            if name == "cosign.json":
                return {
                    "version": "v3.1.5", "source_revision": "e" * 40,
                    "assets": [{"name": "cosign-linux-amd64",
                                "sha256": "a" * 64, "bytes": 123}],
                }
            if name == "crane.json":
                return {"binary": {"sha256": "b" * 64,
                                   "bytes_maximum": 456}}
            if name.endswith("-signature.bundle.json"):
                body = {
                    "apiVersion": "0.0.1", "kind": "hashedrekord",
                    "spec": {
                        "data": {"hash": {"algorithm": "sha256",
                                           "value": "d" * 64}},
                        "signature": {
                            "content": base64.b64encode(b"signature").decode(),
                            "publicKey": {"content": base64.b64encode(
                                b"public-key"
                            ).decode()},
                        },
                    },
                }
                return {
                    "SignedEntryTimestamp": base64.b64encode(b"set").decode(),
                    "Payload": {
                        "body": base64.b64encode(json.dumps(body).encode()).decode(),
                        "integratedTime": 1, "logIndex": 0,
                        "logID": "e" * 64,
                    },
                }
            raise AssertionError(name)

        environment = {
            "GITHUB_RUN_ID": "17", "GITHUB_ACTOR": "release-reviewer",
            "GH_TOKEN": "registry-token", "HOME": str(root / "original-home"),
        }
        with mock.patch.dict(os.environ, environment, clear=True), \
                mock.patch.object(stage, "_require_hosted_environment"), \
                mock.patch.object(stage, "_regular_tool",
                                  side_effect=lambda p, *_args, **_kwargs: p), \
                mock.patch.object(stage, "read_json", side_effect=configuration), \
                mock.patch.object(stage, "_trusted_public_key", return_value=root / "key"), \
                mock.patch.object(stage, "extract_image", side_effect=extract), \
                mock.patch.object(stage, "_upload_layout", side_effect=upload), \
                mock.patch.object(stage, "_run"), \
                mock.patch.object(stage, "_verify_signature",
                                  side_effect=lambda _cosign, _key, subject: ([{
                                      "critical": {
                                          "type": "cosign container image signature",
                                          "identity": {"docker-reference":
                                                       subject.split("@", 1)[0]},
                                          "image": {"docker-manifest-digest":
                                                    subject.split("@", 1)[1]},
                                      },
                                  }], "f" * 64)), \
                mock.patch.object(stage, "_archive_tool_evidence",
                                  return_value={"schema": 1, "files": []}), \
                mock.patch.object(stage, "digest_path", return_value="1" * 64):
            receipt = stage.stage(
                root / "inputs", root / "output", source_commit="1" * 40,
                release_tag="v0.1.0", cosign=root / "cosign",
                crane=root / "crane", tool_evidence=root / "tools",
            )
        self.assertEqual(set(uploaded), set(QUALIFICATION_REPOSITORIES.values()))
        for variant, row in receipt["variants"].items():
            self.assertEqual(
                row["qualification_subject"].split("@", 1)[0],
                QUALIFICATION_REPOSITORIES[variant],
            )
            self.assertEqual(set(row), {
                "qualification_subject", "staging_tag", "image_origin",
                "signature_bundle_sha256",
            })


class PromotionEvidenceTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def _archive(self, *, unsafe=None):
        archive = self.root / ("unsafe.tar.gz" if unsafe else "evidence.tar.gz")
        with tarfile.open(archive, "w:gz") as bundle:
            if unsafe == "traversal":
                member = tarfile.TarInfo("../escape")
                raw = b"unsafe"
            elif unsafe == "link":
                member = tarfile.TarInfo("./linked")
                member.type = tarfile.SYMTYPE
                member.linkname = "manifest.json"
                bundle.addfile(member)
                return archive
            else:
                member = tarfile.TarInfo("./manifest.json")
                raw = b"{}\n"
            member.size = len(raw)
            bundle.addfile(member, io.BytesIO(raw))
        return archive

    def test_durable_archive_hash_is_checked_before_safe_extraction(self):
        archive = self._archive()
        sha256 = hashlib.sha256(archive.read_bytes()).hexdigest()
        output = promote._extract_prepublication(
            archive, self.root / "output", sha256,
        )
        self.assertEqual((output / "manifest.json").read_bytes(), b"{}\n")
        with self.assertRaisesRegex(ValueError, "changed"):
            promote._extract_prepublication(
                archive, self.root / "wrong-output", "f" * 64,
            )

    def test_durable_archive_refuses_traversal(self):
        for kind in ("traversal", "link"):
            with self.subTest(kind=kind):
                archive = self._archive(unsafe=kind)
                sha256 = hashlib.sha256(archive.read_bytes()).hexdigest()
                with self.assertRaisesRegex(ValueError, "unsafe|special"):
                    promote._extract_prepublication(
                        archive, self.root / f"output-{kind}", sha256,
                    )
        self.assertFalse((self.root / "escape").exists())

    def test_signed_plan_is_exact_and_covers_both_variants(self):
        source_commit = "1" * 40
        publisher_run_id = 17
        manifest = {"variants": {}}
        targets = {}
        verifications = {}
        for variant, letter in (("generic", "a"), ("nvidia", "b")):
            repository = f"ghcr.io/thirdkeyai/symbiont-os-{variant}"
            qualification = f"qualification/{variant}"
            digest = "sha256:" + letter * 64
            manifest["variants"][variant] = {
                "subject": f"{repository}@{digest}",
                "qualification_subject": f"{qualification}@{digest}",
            }
            targets[variant] = {
                "tag": f"{repository}:v0.1.0",
                "subject": f"{repository}@{digest}",
                "expected_digest": digest,
                "production_staging_tag": (
                    f"{repository}:release-candidate-{publisher_run_id}"
                ),
            }
            verifications[variant] = {
                "subject": f"{qualification}@{digest}",
                "signature_payload_sha256": "c" * 64,
                "verified_signatures": [{"critical": {
                    "type": "cosign container image signature",
                    "identity": {"docker-reference": qualification},
                    "image": {"docker-manifest-digest": digest},
                }}],
            }
        plan = {
            "schema": 1, "kind": "signed-prepublication-plan",
            "release_tag": "v0.1.0", "source_commit": source_commit,
            "publisher_run_id": publisher_run_id, "publisher_run_attempt": 2,
            "candidate_run_id": 9,
            "publication_targets": targets,
            "qualification_verifications": verifications,
            "foundation_image_qualified": True,
            "os_controls_qualified": False, "release_qualified": False,
            "qualification_scope": promote.QUALIFICATION_SCOPE,
        }
        (self.root / "publication-plan.json").write_text(json.dumps(plan))
        self.assertEqual(promote._validate_plan(
            self.root, manifest, source_commit=source_commit,
            release_tag="v0.1.0", candidate_run_id=9,
            publisher_run_id=publisher_run_id, publisher_run_attempt=2,
        ), plan)
        plan["publication_targets"].pop("nvidia")
        (self.root / "publication-plan.json").write_text(json.dumps(plan))
        with self.assertRaisesRegex(ValueError, "both variants"):
            promote._validate_plan(
                self.root, manifest, source_commit=source_commit,
                release_tag="v0.1.0", candidate_run_id=9,
                publisher_run_id=publisher_run_id, publisher_run_attempt=2,
            )


class CraneExtractionTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def _archive(self, link=False):
        archive = self.root / "crane.tar.gz"
        payload = b"authenticated-crane"
        with tarfile.open(archive, "w:gz") as bundle:
            for name in sorted(bootstrap_crane.MEMBERS):
                info = tarfile.TarInfo(name)
                raw = payload if name == "crane" else name.encode()
                if link and name == "krane":
                    info.type = tarfile.SYMTYPE
                    info.linkname = "crane"
                    bundle.addfile(info)
                else:
                    info.size = len(raw)
                    bundle.addfile(info, io.BytesIO(raw))
        return archive, payload

    def test_exact_archive_extracts_hash_pinned_binary(self):
        archive, payload = self._archive()
        target = self.root / "crane"
        bootstrap_crane._extract(archive, target, {
            "name": "crane", "bytes_maximum": 1024,
            "sha256": hashlib.sha256(payload).hexdigest(),
        })
        self.assertEqual(target.read_bytes(), payload)

    def test_archive_link_is_refused(self):
        archive, payload = self._archive(link=True)
        with self.assertRaises(ValueError):
            bootstrap_crane._extract(archive, self.root / "crane", {
                "name": "crane", "bytes_maximum": 1024,
                "sha256": hashlib.sha256(payload).hexdigest(),
            })


if __name__ == "__main__":
    unittest.main()
