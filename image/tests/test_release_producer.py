"""Inert release-producer fixtures; these are not release evidence."""
import base64
import hashlib
import io
import json
import os
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest import mock
import zipfile

from image.release import producer
from image.release.contract import validate_candidate_bundle


HEX40 = "1" * 40
TAG = "v0.1.0"
REPOSITORY_ID = 77


def cosign_signature_bundle(label):
    body = {
        "apiVersion": "0.0.1", "kind": "hashedrekord",
        "spec": {
            "data": {"hash": {
                "algorithm": "sha256",
                "value": hashlib.sha256(label.encode()).hexdigest(),
            }},
            "signature": {
                "content": base64.b64encode(b"fixture-signature").decode(),
                "publicKey": {
                    "content": base64.b64encode(b"fixture-public-key").decode(),
                },
            },
        },
    }
    return {
        "SignedEntryTimestamp": base64.b64encode(b"fixture-set").decode(),
        "Payload": {
            "body": base64.b64encode(json.dumps(body).encode()).decode(),
            "integratedTime": 1, "logIndex": 0, "logID": "a" * 64,
        },
    }


class CandidateProducerTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.inputs = self.root / "inputs"
        self.inputs.mkdir()
        self.output = self.root / "candidate"
        self.bases = json.loads((producer.ROOT / "image/base-images.json").read_text())
        self.trust = json.loads((producer.ROOT / "image/release-trust.json").read_text())
        self.runtime_pin = json.loads(
            (producer.ROOT / "image/assembly/runtime-development.lock.json").read_text()
        )
        self.cargo_lock = (
            b'version = 3\n\n[[package]]\nname = "fixture"\n'
            b'version = "1.0.0"\n'
        )
        self.runtime_pin["cargo_lock_sha256"] = hashlib.sha256(
            self.cargo_lock
        ).hexdigest()
        self.cosign_pins = json.loads(
            (producer.ROOT / "image/toolchain/cosign.json").read_text()
        )
        self.crane_pins = json.loads(
            (producer.ROOT / "image/toolchain/crane.json").read_text()
        )
        self.syft_pins = json.loads(
            (producer.ROOT / "image/toolchain/syft.json").read_text()
        )
        self._cosign_key = b"fixture cosign public key\n"
        self._cosign_bundle = b'{"fixture":"cosign-kms-bundle"}\n'
        self._crane_provenance = b'{"fixture":"crane-provenance"}\n'
        self.cosign_pins["public_key_sha256"] = hashlib.sha256(
            self._cosign_key
        ).hexdigest()
        for row in self.cosign_pins["assets"]:
            if row["name"].endswith(".sigstore.json"):
                row["sha256"] = hashlib.sha256(self._cosign_bundle).hexdigest()
                row["bytes"] = len(self._cosign_bundle)
        self.crane_pins["provenance"]["sha256"] = hashlib.sha256(
            self._crane_provenance
        ).hexdigest()
        self.crane_pins["provenance"]["bytes"] = len(self._crane_provenance)
        syft_version = self.syft_pins["version"].removeprefix("v")
        syft_archive = f"syft_{syft_version}_linux_amd64.tar.gz"
        syft_checksums = f"syft_{syft_version}_checksums.txt"
        syft_bundle = syft_checksums + ".sigstore.json"
        self._syft_checksums = (
            next(row["sha256"] for row in self.syft_pins["assets"]
                 if row["name"] == syft_archive)
            + "  " + syft_archive + "\n"
        ).encode()
        self._syft_bundle = b'{"fixture":"syft-checksum-bundle"}\n'
        for row in self.syft_pins["assets"]:
            if row["name"] == syft_checksums:
                row["sha256"] = hashlib.sha256(self._syft_checksums).hexdigest()
                row["bytes"] = len(self._syft_checksums)
            elif row["name"] == syft_bundle:
                row["sha256"] = hashlib.sha256(self._syft_bundle).hexdigest()
                row["bytes"] = len(self._syft_bundle)
        self.expected_origins = {}
        self.supplements = {}

    def _candidate_tool_evidence(self):
        version = self.syft_pins["version"].removeprefix("v")
        checksums = f"syft_{version}_checksums.txt"
        syft_bundle = checksums + ".sigstore.json"
        cosign_binary = next(
            row["sha256"] for row in self.cosign_pins["assets"]
            if row["name"] == "cosign-linux-amd64"
        )
        cosign_auth = {
            "binary_sha256": cosign_binary,
            "source_revision": self.cosign_pins["source_revision"],
            "public_key_sha256": self.cosign_pins["public_key_sha256"],
            "signature_verified_before_execution": True,
            "authentication": (
                "Pinned publisher public key and OpenSSL SHA-256 verification "
                "of release KMS signature"
            ),
            "trust_origin": self.cosign_pins["public_key_source"],
            "scope": (
                "Authenticate Syft release checksums; no image signing or publication"
            ),
        }
        syft_auth = {
            "schema": 1,
            "binary_sha256": self.syft_pins["binary"]["sha256"],
            "source_revision": self.syft_pins["source_revision"],
            "release_checksum_signature_verified": True,
            "release_identity": self.syft_pins["release_identity"],
            "scope": (
                "SPDX generation for exact candidate OCI layouts; no release credentials"
            ),
        }
        files = {
            "cosign-bootstrap/pins.json": self._raw(self.cosign_pins),
            "cosign-bootstrap/release-cosign.pub": self._cosign_key,
            "cosign-bootstrap/release-kms.sig": b"fixture-signature\n",
            "cosign-bootstrap/cosign-linux-amd64-kms.sigstore.json":
                self._cosign_bundle,
            "cosign-bootstrap/openssl-verification.txt": b"Verified OK\n",
            "cosign-bootstrap/version.json": self._raw({
                "gitVersion": self.cosign_pins["version"],
                "gitCommit": self.cosign_pins["source_revision"],
            }),
            "cosign-bootstrap/verification.json": self._raw(cosign_auth),
            "syft-bootstrap/pins.json": self._raw(self.syft_pins),
            "syft-bootstrap/" + checksums: self._syft_checksums,
            "syft-bootstrap/" + syft_bundle: self._syft_bundle,
            "syft-bootstrap/checksum-verification.txt": b"Verified OK\n",
            "syft-bootstrap/version.json": self._raw({
                "version": version,
                "gitCommit": self.syft_pins["source_revision"],
            }),
            "syft-bootstrap/verification.json": self._raw(syft_auth),
        }
        root = self.output / "candidate-tool-authentication"
        for name, raw in files.items():
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(raw)

    def _oci(self, variant):
        config = json.dumps({"architecture": "amd64", "os": "linux"}).encode()
        layer = ("opaque-" + variant).encode()
        config_digest = hashlib.sha256(config).hexdigest()
        layer_digest = hashlib.sha256(layer).hexdigest()
        manifest = json.dumps({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": {
                "mediaType": "application/vnd.oci.image.config.v1+json",
                "digest": "sha256:" + config_digest, "size": len(config),
            },
            "layers": [{
                "mediaType": "application/vnd.oci.image.layer.v1.tar",
                "digest": "sha256:" + layer_digest, "size": len(layer),
            }],
        }, separators=(",", ":")).encode()
        manifest_digest = hashlib.sha256(manifest).hexdigest()
        index = json.dumps({
            "schemaVersion": 2,
            "manifests": [{
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "digest": "sha256:" + manifest_digest,
                "size": len(manifest),
            }],
        }, separators=(",", ":")).encode()
        files = {
            "oci-layout": b'{"imageLayoutVersion":"1.0.0"}',
            "index.json": index,
            "blobs/sha256/" + config_digest: config,
            "blobs/sha256/" + layer_digest: layer,
            "blobs/sha256/" + manifest_digest: manifest,
        }
        archive = self.root / (variant + ".oci.tar.gz")
        with tarfile.open(archive, "w:gz") as output:
            for name, raw in files.items():
                row = tarfile.TarInfo(name)
                row.size = len(raw)
                output.addfile(row, io.BytesIO(raw))
        return archive, "sha256:" + config_digest, "sha256:" + manifest_digest

    def _metadata(self, directory, *, workflow, artifact_name, artifact_zip,
                  run_id, source_commit=HEX40):
        directory.mkdir(parents=True, exist_ok=True)
        payload = artifact_zip.read_bytes()
        (directory / "artifact.zip").write_bytes(payload)
        run = {
            "id": run_id, "status": "completed", "conclusion": "success",
            "event": "workflow_dispatch", "head_sha": source_commit,
            "head_branch": TAG, "path": workflow,
            "head_repository": {
                "full_name": "ThirdKeyAI/symbi-os", "id": REPOSITORY_ID,
            },
        }
        artifact_id = run_id + 1000
        listing = {
            "total_count": 1,
            "artifacts": [{
                "id": artifact_id, "name": artifact_name,
                "size_in_bytes": len(payload), "expired": False,
                "digest": "sha256:" + hashlib.sha256(payload).hexdigest(),
                "archive_download_url": (
                    "https://api.github.com/repos/ThirdKeyAI/symbi-os/"
                    f"actions/artifacts/{artifact_id}/zip"
                ),
                "workflow_run": {
                    "id": run_id, "head_sha": source_commit,
                    "head_branch": TAG, "repository_id": REPOSITORY_ID,
                    "head_repository_id": REPOSITORY_ID,
                },
            }],
        }
        (directory / "run.json").write_text(json.dumps(run))
        (directory / "artifacts.json").write_text(json.dumps(listing))

    def _image_input(self, variant, run_id):
        archive, config_digest, manifest_digest = self._oci(variant)
        manifest = {
            "schema": 1, "built": True, "os_qualified": False,
            "source_commit": HEX40,
            "base": self.bases["variants"][variant]["image"],
            "variant": variant,
            "archive": {
                "name": f"symbiont-os-{variant}.oci.tar.gz",
                "bytes": archive.stat().st_size,
                "sha256": hashlib.sha256(archive.read_bytes()).hexdigest(),
                "image_id": config_digest,
            },
            "preparation_sha256": "2" * 64,
            "controller_inputs_sha256": "3" * 64,
        }
        artifact = self.root / f"image-{variant}.zip"
        raw_manifest = (json.dumps(manifest) + "\n").encode()
        with zipfile.ZipFile(artifact, "w", compression=zipfile.ZIP_STORED) as output:
            output.writestr("manifest.json", raw_manifest)
            output.write(archive, manifest["archive"]["name"])
        self._metadata(
            self.inputs / variant / "image",
            workflow=".github/workflows/desktop-image.yml",
            artifact_name=f"desktop-development-image-{variant}",
            artifact_zip=artifact, run_id=run_id,
        )
        self.expected_origins[variant] = {
            "producer_run_id": run_id,
            "producer_workflow": ".github/workflows/desktop-image.yml",
            "artifact_id": run_id + 1000,
            "artifact_name": f"desktop-development-image-{variant}",
            "artifact_digest": "sha256:" + hashlib.sha256(
                artifact.read_bytes()
            ).hexdigest(),
            "artifact_size": artifact.stat().st_size,
            "source_commit": HEX40, "source_ref": "refs/tags/" + TAG,
            "manifest_sha256": hashlib.sha256(raw_manifest).hexdigest(),
            "archive": {
                "name": manifest["archive"]["name"],
                "bytes": archive.stat().st_size,
                "sha256": manifest["archive"]["sha256"],
                "config_digest": config_digest,
                "manifest_digest": manifest_digest,
            },
        }
        return self.trust["repositories"][variant] + "@" + manifest_digest

    @staticmethod
    def _raw(document):
        return (json.dumps(document, indent=2) + "\n").encode()

    def _prepare_supplements(self, subjects):
        first_variant = next(iter(subjects))
        for variant in producer.VARIANTS:
            if variant not in subjects:
                subjects[variant] = subjects[first_variant].replace(
                    self.trust["repositories"][first_variant],
                    self.trust["repositories"][variant],
                )
                self.expected_origins[variant] = self.expected_origins[first_variant]
        cosign_binary = next(
            row["sha256"] for row in self.cosign_pins["assets"]
            if row["name"] == "cosign-linux-amd64"
        )
        cosign_auth = {
            "binary_sha256": cosign_binary,
            "source_revision": self.cosign_pins["source_revision"],
            "public_key_sha256": self.cosign_pins["public_key_sha256"],
            "signature_verified_before_execution": True,
            "authentication": "fixture", "trust_origin": "fixture",
            "scope": "Protected pre-qualification legacy image signing",
        }
        crane_auth = {
            "schema": 1, "binary_sha256": self.crane_pins["binary"]["sha256"],
            "source_revision": self.crane_pins["source_revision"],
            "slsa_provenance_verified_before_execution": True,
            "scope": "Exact OCI layout publication and immutable tag promotion",
        }
        tool_files = {
            "cosign-bootstrap/pins.json": self._raw(self.cosign_pins),
            "cosign-bootstrap/release-cosign.pub": self._cosign_key,
            "cosign-bootstrap/release-kms.sig": b"fixture-signature\n",
            "cosign-bootstrap/cosign-linux-amd64-kms.sigstore.json":
                self._cosign_bundle,
            "cosign-bootstrap/openssl-verification.txt": b"Verified OK\n",
            "cosign-bootstrap/version.json": b'{"fixture":true}\n',
            "cosign-bootstrap/verification.json": self._raw(cosign_auth),
            "crane-bootstrap/pins.json": self._raw(self.crane_pins),
            "crane-bootstrap/multiple.intoto.jsonl": self._crane_provenance,
            "crane-bootstrap/slsa-verification.txt": b"Verified\n",
            "crane-bootstrap/version.txt": b"v0.22.0\n",
            "crane-bootstrap/verification.json": self._raw(crane_auth),
        }
        tool_archive = self._raw({
            "schema": 1, "kind": "stage-tool-authentication-archive",
            "files": [{
                "path": name, "bytes": len(raw),
                "sha256": hashlib.sha256(raw).hexdigest(),
                "content_base64": base64.b64encode(raw).decode(),
            } for name, raw in sorted(tool_files.items())],
        })
        cosign_auth_raw = self._raw(cosign_auth)
        crane_auth_raw = self._raw(crane_auth)
        bundles = {
            variant: self._raw(cosign_signature_bundle(variant))
            for variant in producer.VARIANTS
        }
        stage_run = 91
        receipt_rows = {}
        for variant in producer.VARIANTS:
            digest = subjects[variant].split("@", 1)[1]
            qualification_repository = producer.QUALIFICATION_REPOSITORIES[variant]
            receipt_rows[variant] = {
                "qualification_subject": qualification_repository + "@" + digest,
                "staging_tag": qualification_repository
                + f":release-candidate-{stage_run}",
                "image_origin": self.expected_origins[variant],
                "signature_bundle_sha256": hashlib.sha256(
                    bundles[variant]
                ).hexdigest(),
            }
        receipt = self._raw({
            "schema": 1, "purpose": "native-release-qualification",
            "release_tag": TAG, "source_commit": HEX40,
            "workflow_ref": (
                "https://github.com/ThirdKeyAI/symbi-os/.github/workflows/"
                "release-stage.yml@refs/tags/" + TAG
            ),
            "producer_run_id": stage_run,
            "tool": {"name": "cosign", "version": self.cosign_pins["version"],
                     "source_revision": self.cosign_pins["source_revision"]},
            "tool_authentication": {
                "cosign_sha256": hashlib.sha256(cosign_auth_raw).hexdigest(),
                "crane_sha256": hashlib.sha256(crane_auth_raw).hexdigest(),
                "archive_sha256": hashlib.sha256(tool_archive).hexdigest(),
            },
            "variants": receipt_rows,
        })
        common_stage_origin = {
            "producer_run_id": stage_run,
            "producer_workflow": ".github/workflows/release-stage.yml",
            "artifact_id": 1091, "artifact_name": "symbi-os-signed-staging",
            "artifact_digest": "sha256:" + "8" * 64,
            "artifact_size": 4096, "source_commit": HEX40,
            "source_ref": "refs/tags/" + TAG,
        }
        package_id = "registry+https://example.invalid#index#fixture@1.0.0"
        metadata_raw = self._raw({
            "version": 1,
            "packages": [{"id": package_id, "name": "fixture",
                          "version": "1.0.0"}],
            "workspace_default_members": [package_id],
            "resolve": {"nodes": [{"id": package_id, "dependencies": []}]},
        })
        cargo_deny_raw = b""
        cve_response_raw = self._raw({
            "packages": 1, "matched": [],
            "generated_at": "2026-11-26T00:00:00Z",
            "updated": {"osv": "2026-11-26T00:00:00Z"},
            "attribution": ["fixture attribution"],
        })
        self.runtime_pin["qualified"] = True
        self.runtime_pin["oq_05"] = {
            "cargo_deny_version": "0.20.2",
            "cargo_deny_binary_sha256": "8" * 64,
            "rustsec_revision": "9" * 40,
            "cve_bz_response_sha256": hashlib.sha256(
                cve_response_raw
            ).hexdigest(),
            "reviewed_at": "2026-11-26T00:00:00Z",
        }
        tools_raw = self._raw({
            "schema": 1, "kind": "oq-05-tool-authentication",
            "cargo": {
                "version": "cargo 1.100.0", "exit_code": 0,
                "metadata_argv": [
                    "cargo", "metadata", "--locked", "--filter-platform",
                    "x86_64-unknown-linux-gnu", "--format-version", "1",
                ],
            },
            "cargo_deny": {
                "version": "0.20.2", "binary_sha256": "8" * 64,
                "exit_code": 0,
                "argv": [
                    "cargo", "deny", "--locked", "--format", "json",
                    "--config", "deny.toml", "check", "advisories",
                    "-D", "warnings",
                ],
                "config_sha256": hashlib.sha256(
                    (producer.ROOT / "deny.toml").read_bytes()
                ).hexdigest(),
                "advisory_database_repository":
                    "https://github.com/RustSec/advisory-db",
                "advisory_database_revision": "9" * 40,
                "advisory_database_commit_at": "2026-11-25T00:00:00Z",
            },
            "cve_bz": {
                "method": "POST",
                "url": "https://cve.bz/api/public/check-stack?name=Cargo.lock",
                "status": 200, "content_type": "application/json",
            },
        })
        review_raw = self._raw({
            "schema": 1, "kind": "oq-05-observation-binding",
            "source": {
                "repository": "https://github.com/ThirdKeyAI/Symbiont",
                "revision": self.runtime_pin["source_revision"],
            },
            "runtime": {
                "cargo_lock_sha256": self.runtime_pin["cargo_lock_sha256"],
                "binaries": {
                    name: row["sha256"]
                    for name, row in self.runtime_pin["binaries"].items()
                },
            },
            "sources": {
                "cargo_lock_sha256": hashlib.sha256(self.cargo_lock).hexdigest(),
                "cargo_metadata_sha256": hashlib.sha256(metadata_raw).hexdigest(),
                "cargo_deny_sha256": hashlib.sha256(cargo_deny_raw).hexdigest(),
                "cve_bz_request_sha256": hashlib.sha256(self.cargo_lock).hexdigest(),
                "cve_bz_response_sha256": hashlib.sha256(cve_response_raw).hexdigest(),
                "tool_authentication_sha256": hashlib.sha256(tools_raw).hexdigest(),
            },
        })
        for variant in producer.VARIANTS:
            chain_raw = self._raw({
                "schema": 1, "kind": "p0-03-qualification-stage-chain",
                "source_commit": HEX40, "release_tag": TAG, "variant": variant,
                "staging_artifact": common_stage_origin,
                "receipt_sha256": hashlib.sha256(receipt).hexdigest(),
                "qualification_signature_bundle_sha256": hashlib.sha256(
                    bundles[variant]
                ).hexdigest(),
                "tool_evidence": {
                    "cosign_sha256": hashlib.sha256(cosign_auth_raw).hexdigest(),
                    "crane_sha256": hashlib.sha256(crane_auth_raw).hexdigest(),
                    "archive_sha256": hashlib.sha256(tool_archive).hexdigest(),
                },
            })
            self.supplements[variant] = {
                "p0_03": {
                    "stage-chain.json": chain_raw,
                    "staging-receipt.json": receipt,
                    "qualification-signature.bundle.json": bundles[variant],
                    "stage-cosign-authentication.json": cosign_auth_raw,
                    "stage-crane-authentication.json": crane_auth_raw,
                    "stage-tool-authentication.json": tool_archive,
                },
                "p0_04": {
                    "oq-05-review.json": review_raw,
                    "Cargo.lock": self.cargo_lock,
                    "cargo-metadata.json": metadata_raw,
                    "cargo-deny.json": cargo_deny_raw,
                    "cve-bz-request.bin": self.cargo_lock,
                    "cve-bz-response.json": cve_response_raw,
                    "oq-05-tools.json": tools_raw,
                },
                "p0_05": {},
            }

    def _qualification(self, variant, card, subject, run_id):
        if variant not in self.supplements:
            self._prepare_supplements({variant: subject})
        report = {
            "schema": 1, "card": producer.CARD_NAMES[card],
            "passed": True, "qualified": True, "os_qualified": False,
            "release_qualified": False, "guest_booted": True,
            "evidence_origin": "hosted-native-qualification",
            "source_commit": HEX40, "variant": variant, "image_ref": subject,
        }
        if card == "p0_03":
            digest = subject.split("@", 1)[1]
            report.update(
                qualification_image_ref=(
                    producer.QUALIFICATION_REPOSITORIES[variant] + "@" + digest
                ),
                staging_run_id=91,
                stage_chain_sha256=hashlib.sha256(
                    self.supplements[variant][card]["stage-chain.json"]
                ).hexdigest(),
            )
            report["checks"] = {name: True for name in (
                "signed_boot", "unsigned_rebase_rejected", "wrong_key_rejected",
                "wrong_repository_rejected", "altered_manifest_rejected",
                "plugin_constructor_refused", "rollback_booted",
                "smoke_suite_passed", "desktop_profile_passed",
            )}
        elif card == "p0_04":
            report.update(
                runtime_revision=self.runtime_pin["source_revision"],
                binary_sha256=self.runtime_pin["binaries"]["symbi"]["sha256"],
                vertical_slice={
                    "passed": True,
                    "cedar": {"decisions": ["allowed", "denied"]},
                    "journal_before_effect": {
                        "receiver_effects": 1, "independently_verified": True,
                    },
                },
                oq_05_observation_sha256=hashlib.sha256(
                    self.supplements[variant][card]["oq-05-review.json"]
                ).hexdigest(),
            )
        else:
            report["checks"] = {name: True for name in (
                "managed_gvisor_route", "runsc_explicit", "escape_suite",
                "daemon_boundary", "cleanup_confirmed",
            )}
        artifact = self.root / f"{variant}-{card}.zip"
        with zipfile.ZipFile(artifact, "w") as output:
            output.writestr("result.json", json.dumps(report) + "\n")
            for name, raw in self.supplements[variant][card].items():
                output.writestr(name, raw)
        workflow, name = producer.QUALIFICATION_INPUTS[card]
        self._metadata(
            self.inputs / variant / card, workflow=workflow,
            artifact_name=name.format(variant=variant), artifact_zip=artifact,
            run_id=run_id,
        )

    def _spdx(self):
        return {
            "spdxVersion": "SPDX-2.3", "dataLicense": "CC0-1.0",
            "SPDXID": "SPDXRef-DOCUMENT", "name": "syft scan",
            "documentNamespace": "https://example.invalid/syft",
            "creationInfo": {
                "creators": ["Organization: Anchore, Inc", "Tool: syft-1.57.2"],
                "created": "2026-12-01T00:00:00Z",
            },
            "documentDescribes": ["SPDXRef-Package-root"],
            "packages": [{
                "name": "fixture", "SPDXID": "SPDXRef-Package-root",
                "downloadLocation": "NOASSERTION", "filesAnalyzed": False,
            }],
            "relationships": [],
        }

    def _all_inputs(self):
        subjects = {
            variant: self._image_input(variant, 100 + index)
            for index, variant in enumerate(producer.VARIANTS)
        }
        self._prepare_supplements(subjects)
        for index, variant in enumerate(producer.VARIANTS):
            subject = subjects[variant]
            for offset, card in enumerate(producer.CARDS, 1):
                self._qualification(variant, card, subject,
                                    200 + index * 10 + offset)

    def test_exact_artifacts_produce_a_two_variant_unsigned_candidate(self):
        self._all_inputs()
        with mock.patch.object(producer, "_run_syft", return_value=self._spdx()):
            for variant in producer.VARIANTS:
                producer.prepare_variant(
                    self.inputs, self.output / variant, variant=variant,
                    source_commit=HEX40, release_tag=TAG,
                    producer_run_id=999, syft=self.root / "unused",
                )
        self._candidate_tool_evidence()
        manifest = producer.assemble(
            self.output, source_commit=HEX40, release_tag=TAG,
            producer_run_id=999,
            cosign_pins=self.cosign_pins, crane_pins=self.crane_pins,
            runtime_lock=self.runtime_pin, syft_pins=self.syft_pins,
        )
        result = validate_candidate_bundle(
            self.output / "manifest.json", self.output,
            expected_purpose="release", expected_source_commit=HEX40,
            expected_tag=TAG, expected_producer_run_id=999,
            cosign_pins=self.cosign_pins, crane_pins=self.crane_pins,
            runtime_lock=self.runtime_pin, syft_pins=self.syft_pins,
        )
        self.assertTrue(result["candidate_only"])
        self.assertEqual(set(manifest["variants"]), {"generic", "nvidia"})
        self.assertFalse(any((self.output / variant / ".staging").exists()
                             for variant in producer.VARIANTS))
        for variant in producer.VARIANTS:
            self.assertEqual(
                set(manifest["variants"][variant]["evidence"]),
                {
                    "spdx", "provenance", "p0_03", "p0_04", "p0_05",
                    "stage_chain", "staging_receipt",
                    "qualification_signature_bundle",
                    "stage_cosign_authentication",
                    "stage_crane_authentication", "stage_tool_authentication",
                    "oq_05", "oq_05_cargo_lock", "oq_05_cargo_metadata",
                    "oq_05_cargo_deny", "oq_05_cve_bz_request",
                    "oq_05_cve_bz_response", "oq_05_tool_authentication",
                },
            )

    def test_changed_artifact_bytes_and_unqualified_report_are_refused(self):
        subject = self._image_input("generic", 100)
        path = self.inputs / "generic/image/artifact.zip"
        path.write_bytes(path.read_bytes() + b"changed")
        with self.assertRaisesRegex(ValueError, "ZIP differs"):
            producer.extract_image(
                self.inputs / "generic/image", self.root / "image-out",
                variant="generic", source_commit=HEX40,
                source_ref="refs/tags/" + TAG,
                base=self.bases["variants"]["generic"]["image"],
            )

        self._qualification("generic", "p0_03", subject, 201)
        report_zip = self.inputs / "generic/p0_03/artifact.zip"
        with zipfile.ZipFile(report_zip, "r") as original:
            report = json.loads(original.read("result.json"))
            retained_members = {
                name: original.read(name) for name in original.namelist()
                if name != "result.json"
            }
        report["release_qualified"] = True
        changed = self.root / "changed-report.zip"
        with zipfile.ZipFile(changed, "w") as output:
            output.writestr("result.json", json.dumps(report))
            for name, raw in retained_members.items():
                output.writestr(name, raw)
        self._metadata(
            self.inputs / "generic/p0_03",
            workflow=producer.QUALIFICATION_INPUTS["p0_03"][0],
            artifact_name="release-p0-03-generic", artifact_zip=changed,
            run_id=201,
        )
        with self.assertRaisesRegex(ValueError, "qualification"):
            producer.extract_qualification(
                self.inputs / "generic/p0_03", variant="generic", card="p0_03",
                subject=subject, source_commit=HEX40,
                source_ref="refs/tags/" + TAG,
            )

    def test_spdx_normalization_preserves_inventory_and_binds_subject(self):
        subject = "ghcr.io/thirdkeyai/symbiont-os@sha256:" + "a" * 64
        result = producer.normalize_spdx(
            self._spdx(), variant="generic",
            repository="ghcr.io/thirdkeyai/symbiont-os",
            image_digest="sha256:" + "a" * 64, subject=subject,
        )
        self.assertEqual(result["documentDescribes"], ["SPDXRef-SymbiOS-image"])
        self.assertEqual(len(result["packages"]), 2)
        self.assertIn({
            "spdxElementId": "SPDXRef-SymbiOS-image",
            "relationshipType": "CONTAINS",
            "relatedSpdxElement": "SPDXRef-Package-root",
        }, result["relationships"])

    def test_workflow_relative_image_paths_are_canonicalized_safely(self):
        self._image_input("generic", 100)
        (self.root / "relative-output").mkdir()
        previous = Path.cwd()
        os.chdir(self.root)
        self.addCleanup(os.chdir, previous)
        _, origin, layout, _ = producer.extract_image(
            Path("inputs/generic/image"), Path("relative-output/image"),
            variant="generic", source_commit=HEX40,
            source_ref="refs/tags/" + TAG,
            base=self.bases["variants"]["generic"]["image"],
        )
        self.assertTrue(layout.is_absolute())
        self.assertEqual(origin["source_commit"], HEX40)


if __name__ == "__main__":
    unittest.main()
