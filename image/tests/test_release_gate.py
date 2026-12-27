"""Fail-closed release-evidence and workflow acceptance tests.

The generated documents are synthetic schema fixtures.  Passing these tests is
not image, signature, boot, rollback, or sandbox qualification evidence.
"""
import copy
import base64
import hashlib
import json
from pathlib import Path
import re
import tempfile
import unittest

import yaml

from image.release.contract import (validate_artifact_metadata, validate_bundle,
                                    validate_candidate_bases,
                                    QUALIFICATION_REPOSITORIES,
                                    _validate_candidate_tool_archive)
from image.release.upstream import stage as stage_upstream


ROOT = Path(__file__).resolve().parents[2]
HEX40 = "1" * 40
PUBLIC_KEY_SHA256 = "f95a39bcd37e640d179a1f8f2cb2baeb44162e8d19f5b75e0fe1553f3ef777ac"
BUILDER_WORKFLOW = (
    "https://github.com/ThirdKeyAI/symbi-os/.github/workflows/"
    "release-candidate.yml@refs/tags/v0.1.0"
)
GATE_WORKFLOW = (
    "https://github.com/ThirdKeyAI/symbi-os/.github/workflows/"
    "release-images.yml@refs/tags/v0.1.0"
)
REPOSITORIES = {
    "generic": "ghcr.io/thirdkeyai/symbiont-os",
    "nvidia": "ghcr.io/thirdkeyai/symbiont-os-nvidia",
}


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
BASES = {
    "generic": (
        "ghcr.io/secureblue/sericea-main-hardened@sha256:" + "a" * 64
    ),
    "nvidia": (
        "ghcr.io/secureblue/sericea-nvidia-hardened@sha256:" + "b" * 64
    ),
}


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


class Bundle:
    def __init__(self, root):
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)
        self.path = self.root / "manifest.json"
        self.cosign_pins = json.loads(
            (ROOT / "image/toolchain/cosign.json").read_text()
        )
        self.crane_pins = json.loads(
            (ROOT / "image/toolchain/crane.json").read_text()
        )
        self.syft_pins = json.loads(
            (ROOT / "image/toolchain/syft.json").read_text()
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
        self.cargo_lock = (
            b'version = 3\n\n[[package]]\nname = "fixture"\n'
            b'version = "1.0.0"\n'
        )
        self.runtime_pin = json.loads(
            (ROOT / "image/assembly/runtime-development.lock.json").read_text()
        )
        self.runtime_pin["cargo_lock_sha256"] = hashlib.sha256(
            self.cargo_lock
        ).hexdigest()
        self.documents = {}
        self.manifest = {
            "schema": 1,
            "purpose": "release",
            "release_tag": "v0.1.0",
            "source": {
                "repository": "https://github.com/ThirdKeyAI/symbi-os",
                "commit": HEX40,
            },
            "workflow_ref": BUILDER_WORKFLOW,
            "gate_workflow_ref": GATE_WORKFLOW,
            "public_key_sha256": PUBLIC_KEY_SHA256,
            "variants": {},
        }
        candidate_cosign_auth = {
            "binary_sha256": next(
                row["sha256"] for row in self.cosign_pins["assets"]
                if row["name"] == "cosign-linux-amd64"
            ),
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
        candidate_syft_auth = {
            "schema": 1,
            "binary_sha256": self.syft_pins["binary"]["sha256"],
            "source_revision": self.syft_pins["source_revision"],
            "release_checksum_signature_verified": True,
            "release_identity": self.syft_pins["release_identity"],
            "scope": (
                "SPDX generation for exact candidate OCI layouts; no release credentials"
            ),
        }
        candidate_files = {
            "cosign-bootstrap/pins.json":
                (json.dumps(self.cosign_pins) + "\n").encode(),
            "cosign-bootstrap/release-cosign.pub": self._cosign_key,
            "cosign-bootstrap/release-kms.sig": b"fixture-signature\n",
            "cosign-bootstrap/cosign-linux-amd64-kms.sigstore.json":
                self._cosign_bundle,
            "cosign-bootstrap/openssl-verification.txt": b"Verified OK\n",
            "cosign-bootstrap/version.json": (json.dumps({
                "gitVersion": self.cosign_pins["version"],
                "gitCommit": self.cosign_pins["source_revision"],
            }) + "\n").encode(),
            "cosign-bootstrap/verification.json":
                (json.dumps(candidate_cosign_auth) + "\n").encode(),
            "syft-bootstrap/pins.json":
                (json.dumps(self.syft_pins) + "\n").encode(),
            "syft-bootstrap/" + syft_checksums: self._syft_checksums,
            "syft-bootstrap/" + syft_bundle: self._syft_bundle,
            "syft-bootstrap/checksum-verification.txt": b"Verified OK\n",
            "syft-bootstrap/version.json": (json.dumps({
                "version": syft_version,
                "gitCommit": self.syft_pins["source_revision"],
            }) + "\n").encode(),
            "syft-bootstrap/verification.json":
                (json.dumps(candidate_syft_auth) + "\n").encode(),
        }
        candidate_archive = {
            "schema": 1, "kind": "candidate-tool-authentication-archive",
            "files": [{
                "path": name, "bytes": len(raw),
                "sha256": hashlib.sha256(raw).hexdigest(),
                "content_base64": base64.b64encode(raw).decode(),
            } for name, raw in sorted(candidate_files.items())],
        }
        candidate_path = self.root / "candidate-tool-authentication.json"
        candidate_path.write_text(json.dumps(candidate_archive, indent=2) + "\n")
        self.manifest["candidate_tool_authentication"] = {
            "path": candidate_path.name, "sha256": sha256(candidate_path),
        }
        candidate_tool_sha256 = sha256(candidate_path)
        for index, variant in enumerate(("generic", "nvidia"), 2):
            digest = f"sha256:{str(index) * 64}"
            repository = REPOSITORIES[variant]
            subject = f"{repository}@{digest}"
            qualification_subject = (
                QUALIFICATION_REPOSITORIES[variant] + "@" + digest
            )
            image_origin = {
                "producer_run_id": 700 + index,
                "producer_workflow": ".github/workflows/desktop-image.yml",
                "source_commit": HEX40,
                "source_ref": "refs/tags/v0.1.0",
                "artifact_id": 800 + index,
                "artifact_name": f"desktop-development-image-{variant}",
                "artifact_digest": "sha256:" + str(index + 2) * 64,
                "artifact_size": 1024,
                "manifest_sha256": str(index + 3) * 64,
                "archive": {
                    "name": f"symbiont-os-{variant}.oci.tar.gz",
                    "bytes": 512,
                    "sha256": str(index + 4) * 64,
                    "config_digest": "sha256:" + str(index + 5) * 64,
                    "manifest_digest": digest,
                },
            }
            directory = self.root / variant
            directory.mkdir()
            spdx = {
                "spdxVersion": "SPDX-2.3",
                "dataLicense": "CC0-1.0",
                "SPDXID": "SPDXRef-DOCUMENT",
                "documentNamespace": f"https://thirdkey.ai/symbi-os/sbom/{digest}",
                "creationInfo": {
                    "creators": ["Tool: syft-1.57.2"],
                    "created": "2026-11-26T00:00:00Z",
                },
                "name": f"symbi-os-{variant}-{digest}",
                "documentDescribes": ["SPDXRef-OS-image"],
                "packages": [{
                    "name": repository,
                    "SPDXID": "SPDXRef-OS-image",
                    "versionInfo": digest,
                    "downloadLocation": "NOASSERTION",
                    "filesAnalyzed": False,
                    "primaryPackagePurpose": "OPERATING-SYSTEM",
                    "checksums": [{
                        "algorithm": "SHA256", "checksumValue": digest.removeprefix("sha256:")
                    }],
                    "externalRefs": [{
                        "referenceCategory": "OTHER",
                        "referenceType": "symbi-os-image",
                        "referenceLocator": subject,
                    }],
                }],
            }
            spdx_path = self.write(variant, "spdx", "sbom.spdx.json", spdx)
            provenance = {
                "_type": "https://in-toto.io/Statement/v1",
                "subject": [{"name": repository, "digest": {"sha256": digest[7:]}}],
                "predicateType": "https://slsa.dev/provenance/v1",
                "predicate": {
                    "buildDefinition": {
                        "buildType": (
                            "https://github.com/ThirdKeyAI/symbi-os/blob/main/"
                            "image/release/PROVENANCE.md#release-verification-v1"
                        ),
                        "externalParameters": {
                            "variant": variant,
                            "releaseTag": "v0.1.0",
                            "repository": repository,
                            "operation": "verify-existing-image",
                            "sourceImage": {
                                "producerWorkflow": image_origin["producer_workflow"],
                                "producerRunId": image_origin["producer_run_id"],
                                "artifactId": image_origin["artifact_id"],
                                "artifactSha256": image_origin["artifact_digest"][7:],
                                "manifestSha256": image_origin["manifest_sha256"],
                                "archiveSha256": image_origin["archive"]["sha256"],
                            },
                            "sbomSha256": sha256(spdx_path),
                            "toolAuthenticationSha256": candidate_tool_sha256,
                        },
                        "resolvedDependencies": [
                            {"uri": "git+https://github.com/ThirdKeyAI/symbi-os",
                             "digest": {"gitCommit": HEX40}},
                            {"uri": BASES[variant].split("@", 1)[0],
                             "digest": {"sha256": BASES[variant].rsplit(":", 1)[1]}},
                            {
                                "uri": (
                                    "https://github.com/ThirdKeyAI/symbi-os/actions/runs/"
                                    f"{image_origin['producer_run_id']}/artifacts/"
                                    f"{image_origin['artifact_id']}"
                                ),
                                "digest": {
                                    "sha256": image_origin["artifact_digest"][7:]
                                },
                            },
                        ],
                    },
                    "runDetails": {
                        "builder": {"id": BUILDER_WORKFLOW},
                        "metadata": {
                            "invocationId": "https://github.com/ThirdKeyAI/symbi-os/actions/runs/123"
                        },
                    },
                },
            }
            provenance_path = self.write(variant, "provenance", "provenance.json", provenance)
            common_verification = {
                "schema": 1,
                "verified": True,
                "subject": subject,
                "public_key_sha256": PUBLIC_KEY_SHA256,
                "tool": {"name": "cosign", "version": "v3.1.5",
                         "source_revision": "e5a0818ca5729481095773409e9c1b60cc278e8d"},
                "bundle_sha256": "c" * 64,
            }
            signature = {
                **common_verification,
                "kind": "cosign-signature-verification",
                "signature_payload_sha256": "d" * 64,
                "verified_signatures": [{
                    "critical": {
                        "type": "cosign container image signature",
                        "identity": {"docker-reference": repository},
                        "image": {"docker-manifest-digest": digest},
                    }
                }],
                "negative_controls": {
                    "unsigned": True,
                    "wrong_key": True,
                    "wrong_repository": True,
                    "altered_manifest": True,
                },
            }
            attestation = {
                **common_verification,
                "kind": "cosign-attestation-verification",
                "predicate_type": "https://slsa.dev/provenance/v1",
                "predicate_sha256": sha256(provenance_path),
                "statement_subjects": [{"name": repository, "digest": {"sha256": digest[7:]}}],
            }
            signature_bundle_path = self.write(
                variant, "cosign_signature_bundle",
                "cosign-signature.bundle.json",
                {"fixture": "signature", "variant": variant},
            )
            attestation_bundle_path = self.write(
                variant, "cosign_attestation_bundle",
                "cosign-attestation.bundle.json",
                {"fixture": "attestation", "variant": variant},
            )
            signature["bundle_sha256"] = sha256(signature_bundle_path)
            attestation["bundle_sha256"] = sha256(attestation_bundle_path)
            p0_03 = self.qualification(variant, subject, "P0-03")
            p0_03["checks"] = {
                "signed_boot": True,
                "unsigned_rebase_rejected": True,
                "wrong_key_rejected": True,
                "wrong_repository_rejected": True,
                "altered_manifest_rejected": True,
                "plugin_constructor_refused": True,
                "rollback_booted": True,
                "smoke_suite_passed": True,
                "desktop_profile_passed": True,
            }
            p0_03.update(
                qualification_image_ref=qualification_subject,
                staging_run_id=900 + index,
            )
            runtime_pin = self.runtime_pin
            p0_04 = self.qualification(variant, subject, "P0-04")
            p0_04.update(
                runtime_revision=runtime_pin["source_revision"],
                binary_sha256=runtime_pin["binaries"]["symbi"]["sha256"],
                vertical_slice={
                    "passed": True,
                    "cedar": {"decisions": ["allowed", "denied"]},
                    "journal_before_effect": {
                        "receiver_effects": 5, "independently_verified": True
                    },
                },
            )
            p0_05 = self.qualification(variant, subject, "P0-05")
            p0_05["checks"] = {
                "managed_gvisor_route": True,
                "runsc_explicit": True,
                "escape_suite": True,
                "daemon_boundary": True,
                "cleanup_confirmed": True,
            }
            cosign_pins = self.cosign_pins
            crane_pins = self.crane_pins
            cosign_binary = next(
                row["sha256"] for row in cosign_pins["assets"]
                if row["name"] == "cosign-linux-amd64"
            )
            cosign_auth = {
                "binary_sha256": cosign_binary,
                "source_revision": cosign_pins["source_revision"],
                "public_key_sha256": cosign_pins["public_key_sha256"],
                "signature_verified_before_execution": True,
                "authentication": "fixture",
                "trust_origin": cosign_pins["public_key_source"],
                "scope": "Protected pre-qualification legacy image signing",
            }
            crane_auth = {
                "schema": 1,
                "binary_sha256": crane_pins["binary"]["sha256"],
                "source_revision": crane_pins["source_revision"],
                "slsa_provenance_verified_before_execution": True,
                "scope": "Exact OCI layout publication and immutable tag promotion",
            }
            bundle_path = self.write(
                variant, "qualification_signature_bundle",
                "qualification-signature.bundle.json",
                cosign_signature_bundle(variant),
            )
            cosign_auth_path = self.write(
                variant, "stage_cosign_authentication",
                "stage-cosign-authentication.json", cosign_auth,
            )
            crane_auth_path = self.write(
                variant, "stage_crane_authentication",
                "stage-crane-authentication.json", crane_auth,
            )
            tool_files = {
                "cosign-bootstrap/pins.json":
                    (json.dumps(cosign_pins) + "\n").encode(),
                "cosign-bootstrap/release-cosign.pub": self._cosign_key,
                "cosign-bootstrap/release-kms.sig": b"fixture-signature\n",
                "cosign-bootstrap/cosign-linux-amd64-kms.sigstore.json":
                    self._cosign_bundle,
                "cosign-bootstrap/openssl-verification.txt": b"Verified OK\n",
                "cosign-bootstrap/version.json": b'{"fixture":true}\n',
                "cosign-bootstrap/verification.json":
                    (json.dumps(cosign_auth) + "\n").encode(),
                "crane-bootstrap/pins.json":
                    (json.dumps(crane_pins) + "\n").encode(),
                "crane-bootstrap/multiple.intoto.jsonl": self._crane_provenance,
                "crane-bootstrap/slsa-verification.txt": b"Verified\n",
                "crane-bootstrap/version.txt": b"v0.22.0\n",
                "crane-bootstrap/verification.json":
                    (json.dumps(crane_auth) + "\n").encode(),
            }
            tool_archive = {
                "schema": 1, "kind": "stage-tool-authentication-archive",
                "files": [{
                    "path": name, "bytes": len(raw),
                    "sha256": hashlib.sha256(raw).hexdigest(),
                    "content_base64": base64.b64encode(raw).decode(),
                } for name, raw in sorted(tool_files.items())],
            }
            tool_archive_path = self.write(
                variant, "stage_tool_authentication",
                "stage-tool-authentication.json", tool_archive,
            )
            stage_run_id = 900 + index
            stage_rows = {}
            for staged_variant in ("generic", "nvidia"):
                staged_repository = QUALIFICATION_REPOSITORIES[staged_variant]
                stage_rows[staged_variant] = {
                    "qualification_subject": staged_repository + "@" + digest,
                    "staging_tag": staged_repository
                    + f":release-candidate-{stage_run_id}",
                    "image_origin": image_origin,
                    "signature_bundle_sha256": sha256(bundle_path),
                }
            receipt = {
                "schema": 1, "purpose": "native-release-qualification",
                "release_tag": "v0.1.0", "source_commit": HEX40,
                "workflow_ref": (
                    "https://github.com/ThirdKeyAI/symbi-os/.github/workflows/"
                    "release-stage.yml@refs/tags/v0.1.0"
                ),
                "producer_run_id": stage_run_id,
                "tool": {"name": "cosign", "version": cosign_pins["version"],
                         "source_revision": cosign_pins["source_revision"]},
                "tool_authentication": {
                    "cosign_sha256": sha256(cosign_auth_path),
                    "crane_sha256": sha256(crane_auth_path),
                    "archive_sha256": sha256(tool_archive_path),
                },
                "variants": stage_rows,
            }
            receipt_path = self.write(
                variant, "staging_receipt", "staging-receipt.json", receipt,
            )
            stage_chain = {
                "schema": 1, "kind": "p0-03-qualification-stage-chain",
                "source_commit": HEX40, "release_tag": "v0.1.0",
                "variant": variant,
                "staging_artifact": {
                    "producer_run_id": stage_run_id,
                    "producer_workflow": ".github/workflows/release-stage.yml",
                    "artifact_id": 1900 + index,
                    "artifact_name": "symbi-os-signed-staging",
                    "artifact_digest": "sha256:" + "8" * 64,
                    "artifact_size": 4096,
                    "source_commit": HEX40,
                    "source_ref": "refs/tags/v0.1.0",
                },
                "receipt_sha256": sha256(receipt_path),
                "qualification_signature_bundle_sha256": sha256(bundle_path),
                "tool_evidence": {
                    "cosign_sha256": sha256(cosign_auth_path),
                    "crane_sha256": sha256(crane_auth_path),
                    "archive_sha256": sha256(tool_archive_path),
                },
            }
            chain_path = self.write(
                variant, "stage_chain", "stage-chain.json", stage_chain,
            )
            p0_03["stage_chain_sha256"] = sha256(chain_path)

            package_id = "registry+https://example.invalid#index#fixture@1.0.0"
            metadata = {
                "version": 1,
                "packages": [{"id": package_id, "name": "fixture",
                              "version": "1.0.0"}],
                "workspace_default_members": [package_id],
                "resolve": {"nodes": [{"id": package_id,
                                        "dependencies": []}]},
            }
            cargo_lock_path = self.write_raw(
                variant, "oq_05_cargo_lock", "Cargo.lock", self.cargo_lock,
            )
            metadata_path = self.write(
                variant, "oq_05_cargo_metadata", "cargo-metadata.json", metadata,
            )
            cargo_deny_path = self.write_raw(
                variant, "oq_05_cargo_deny", "cargo-deny.json", b"",
            )
            request_path = self.write_raw(
                variant, "oq_05_cve_bz_request", "cve-bz-request.bin",
                self.cargo_lock,
            )
            cve_response = {
                "packages": 1, "matched": [],
                "generated_at": "2026-11-26T00:00:00Z",
                "updated": {"osv": "2026-11-26T00:00:00Z"},
                "attribution": ["fixture attribution"],
            }
            response_path = self.write(
                variant, "oq_05_cve_bz_response", "cve-bz-response.json",
                cve_response,
            )
            self.runtime_pin["qualified"] = True
            self.runtime_pin["oq_05"] = {
                "cargo_deny_version": "0.20.2",
                "cargo_deny_binary_sha256": "8" * 64,
                "rustsec_revision": "9" * 40,
                "cve_bz_response_sha256": sha256(response_path),
                "reviewed_at": cve_response["generated_at"],
            }
            tools_path = self.write(
                variant, "oq_05_tool_authentication", "oq-05-tools.json", {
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
                            (ROOT / "deny.toml").read_bytes()
                        ).hexdigest(),
                        "advisory_database_repository":
                            "https://github.com/RustSec/advisory-db",
                        "advisory_database_revision": "9" * 40,
                        "advisory_database_commit_at":
                            "2026-11-25T00:00:00Z",
                    },
                    "cve_bz": {
                        "method": "POST",
                        "url": "https://cve.bz/api/public/check-stack?name=Cargo.lock",
                        "status": 200, "content_type": "application/json",
                    },
                },
            )
            review = {
                "schema": 1, "kind": "oq-05-observation-binding",
                "source": {
                    "repository": "https://github.com/ThirdKeyAI/Symbiont",
                    "revision": runtime_pin["source_revision"],
                },
                "runtime": {
                    "cargo_lock_sha256": runtime_pin["cargo_lock_sha256"],
                    "binaries": {
                        name: row["sha256"]
                        for name, row in runtime_pin["binaries"].items()
                    },
                },
                "sources": {
                    "cargo_lock_sha256": sha256(cargo_lock_path),
                    "cargo_metadata_sha256": sha256(metadata_path),
                    "cargo_deny_sha256": sha256(cargo_deny_path),
                    "cve_bz_request_sha256": sha256(request_path),
                    "cve_bz_response_sha256": sha256(response_path),
                    "tool_authentication_sha256": sha256(tools_path),
                },
            }
            review_path = self.write(
                variant, "oq_05", "oq-05-review.json", review,
            )
            p0_04["oq_05_observation_sha256"] = sha256(review_path)

            p0_03_path = self.write(variant, "p0_03", "p0-03.json", p0_03)
            self.write(variant, "p0_04", "p0-04.json", p0_04)
            self.write(variant, "p0_05", "p0-05.json", p0_05)
            provenance["predicate"]["buildDefinition"]["externalParameters"][
                "releaseEvidenceSha256"
            ] = {
                name: descriptor["sha256"]
                for name, descriptor in sorted(self.documents[variant].items())
                if name not in {
                    "spdx", "provenance", "cosign_signature_bundle",
                    "cosign_attestation_bundle",
                }
            }
            provenance_path = self.write(
                variant, "provenance", "provenance.json", provenance,
            )
            attestation["predicate_sha256"] = sha256(provenance_path)
            signature["negative_control_evidence"] = {
                "card": "P0-03", "sha256": sha256(p0_03_path),
            }
            self.write(variant, "cosign_signature", "cosign-signature.json", signature)
            self.write(variant, "cosign_attestation", "cosign-attestation.json", attestation)
            self.manifest["variants"][variant] = {
                "repository": repository,
                "subject": subject,
                "qualification_subject": qualification_subject,
                "base": BASES[variant],
                "image_origin": image_origin,
                "qualification_origins": {
                    "p0_03": self.origin(variant, "p0_03", 910 + index),
                    "p0_04": self.origin(variant, "p0_04", 920 + index),
                    "p0_05": self.origin(variant, "p0_05", 930 + index),
                },
                "evidence": self.documents[variant],
            }
        self._share_stage_receipt()
        self.save()

    def _share_stage_receipt(self):
        receipts = {
            variant: json.loads(
                self.document(variant, "staging_receipt").read_text()
            ) for variant in ("generic", "nvidia")
        }
        receipt = copy.deepcopy(receipts["generic"])
        run_id = receipt["producer_run_id"]
        receipt["variants"] = {
            variant: copy.deepcopy(receipts[variant]["variants"][variant])
            for variant in ("generic", "nvidia")
        }
        for row in receipt["variants"].values():
            row["staging_tag"] = (
                row["qualification_subject"].split("@", 1)[0]
                + f":release-candidate-{run_id}"
            )
        receipt_hash = None
        for variant in ("generic", "nvidia"):
            self.rewrite(variant, "staging_receipt", receipt)
            observed = sha256(self.document(variant, "staging_receipt"))
            receipt_hash = receipt_hash or observed
            self.assert_equal_for_fixture(receipt_hash, observed)
        shared_origin = json.loads(
            self.document("generic", "stage_chain").read_text()
        )["staging_artifact"]
        for variant in ("generic", "nvidia"):
            chain = json.loads(self.document(variant, "stage_chain").read_text())
            chain["staging_artifact"] = copy.deepcopy(shared_origin)
            chain["receipt_sha256"] = receipt_hash
            self.rewrite(variant, "stage_chain", chain)
            p0 = json.loads(self.document(variant, "p0_03").read_text())
            p0["staging_run_id"] = run_id
            p0["stage_chain_sha256"] = sha256(
                self.document(variant, "stage_chain")
            )
            self.rewrite(variant, "p0_03", p0)
            provenance = json.loads(
                self.document(variant, "provenance").read_text()
            )
            provenance["predicate"]["buildDefinition"]["externalParameters"][
                "releaseEvidenceSha256"
            ] = {
                name: descriptor["sha256"]
                for name, descriptor in sorted(
                    self.manifest["variants"][variant]["evidence"].items()
                )
                if name not in {
                    "spdx", "provenance", "cosign_signature",
                    "cosign_attestation", "cosign_signature_bundle",
                    "cosign_attestation_bundle",
                }
            }
            self.rewrite(variant, "provenance", provenance)
            signature = json.loads(
                self.document(variant, "cosign_signature").read_text()
            )
            signature["negative_control_evidence"]["sha256"] = sha256(
                self.document(variant, "p0_03")
            )
            self.rewrite(variant, "cosign_signature", signature)
            attestation = json.loads(
                self.document(variant, "cosign_attestation").read_text()
            )
            attestation["predicate_sha256"] = sha256(
                self.document(variant, "provenance")
            )
            self.rewrite(variant, "cosign_attestation", attestation)

    @staticmethod
    def assert_equal_for_fixture(left, right):
        if left != right:
            raise AssertionError("fixture staging receipts must be byte-identical")

    def qualification(self, variant, subject, card):
        return {
            "schema": 1,
            "card": card,
            "passed": True,
            "qualified": True,
            "os_qualified": False,
            "release_qualified": False,
            "guest_booted": True,
            "evidence_origin": "hosted-native-qualification",
            "source_commit": HEX40,
            "variant": variant,
            "image_ref": subject,
        }

    def origin(self, variant, card, run_id):
        names = {
            "p0_03": (".github/workflows/atomic-boot.yml", "release-p0-03"),
            "p0_04": (".github/workflows/landlock-qualification.yml", "release-p0-04"),
            "p0_05": (".github/workflows/landlock-qualification.yml", "release-p0-05"),
        }
        workflow, artifact = names[card]
        return {
            "producer_run_id": run_id,
            "producer_workflow": workflow,
            "artifact_id": run_id + 1000,
            "artifact_name": f"{artifact}-{variant}",
            "artifact_digest": "sha256:" + "7" * 64,
            "artifact_size": 1024,
            "source_commit": HEX40,
            "source_ref": "refs/tags/v0.1.0",
        }

    def write(self, variant, name, filename, document):
        path = self.root / variant / filename
        path.write_text(json.dumps(document, indent=2) + "\n")
        self.documents.setdefault(variant, {})[name] = {
            "path": str(path.relative_to(self.root)), "sha256": sha256(path)
        }
        return path

    def write_raw(self, variant, name, filename, raw):
        path = self.root / variant / filename
        path.write_bytes(raw)
        self.documents.setdefault(variant, {})[name] = {
            "path": str(path.relative_to(self.root)), "sha256": sha256(path)
        }
        return path

    def document(self, variant, name):
        descriptor = self.manifest["variants"][variant]["evidence"][name]
        return self.root / descriptor["path"]

    def rewrite(self, variant, name, document, *, update_hash=True):
        path = self.document(variant, name)
        path.write_text(json.dumps(document, indent=2) + "\n")
        if update_hash:
            self.manifest["variants"][variant]["evidence"][name]["sha256"] = sha256(path)
        self.save()

    def save(self):
        self.path.write_text(json.dumps(self.manifest, indent=2) + "\n")

    def make_upstream(self):
        workflow = (
            "https://github.com/ThirdKeyAI/symbi-os/.github/workflows/"
            "release-candidate.yml@refs/heads/main"
        )
        self.manifest.update(
            purpose="upstream-candidate",
            release_tag="upstream-check-123",
            workflow_ref=workflow,
            gate_workflow_ref=(
                "https://github.com/ThirdKeyAI/symbi-os/.github/workflows/"
                "upstream-check.yml@refs/heads/main"
            ),
        )
        self.manifest.pop("candidate_tool_authentication")
        for variant in ("generic", "nvidia"):
            entry = self.manifest["variants"][variant]
            entry.pop("qualification_subject")
            entry.pop("image_origin")
            entry.pop("qualification_origins")
            for name in (
                "stage_chain", "staging_receipt",
                "qualification_signature_bundle", "stage_cosign_authentication",
                "stage_crane_authentication", "stage_tool_authentication",
                "oq_05", "oq_05_cargo_lock", "oq_05_cargo_metadata",
                "oq_05_cargo_deny", "oq_05_cve_bz_request",
                "oq_05_cve_bz_response", "oq_05_tool_authentication",
            ):
                entry["evidence"].pop(name)
            for name in ("p0_03", "p0_04", "p0_05"):
                report = json.loads(self.document(variant, name).read_text())
                report["os_qualified"] = True
                report["release_qualified"] = True
                if name == "p0_03":
                    report.pop("qualification_image_ref")
                    report.pop("staging_run_id")
                    report.pop("stage_chain_sha256")
                elif name == "p0_04":
                    report.pop("oq_05_observation_sha256")
                self.rewrite(variant, name, report)
            signature = json.loads(
                self.document(variant, "cosign_signature").read_text()
            )
            signature["negative_control_evidence"]["sha256"] = sha256(
                self.document(variant, "p0_03")
            )
            self.rewrite(variant, "cosign_signature", signature)
            provenance = json.loads(self.document(variant, "provenance").read_text())
            definition = provenance["predicate"]["buildDefinition"]
            definition["buildType"] = (
                "https://thirdkey.ai/symbi-os/release-image/v1"
            )
            definition["externalParameters"] = {
                "variant": variant,
                "releaseTag": "upstream-check-123",
                "repository": REPOSITORIES[variant],
            }
            definition["resolvedDependencies"] = (
                definition["resolvedDependencies"][:2]
            )
            provenance["predicate"]["runDetails"]["builder"]["id"] = workflow
            self.rewrite(variant, "provenance", provenance)
            attestation = json.loads(self.document(variant, "cosign_attestation").read_text())
            attestation["predicate_sha256"] = sha256(self.document(variant, "provenance"))
            self.rewrite(variant, "cosign_attestation", attestation)
        self.save()
        return workflow


class ReleaseEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.bundle = Bundle(self.root)
        self.cosign_pins = self.bundle.cosign_pins
        self.crane_pins = self.bundle.crane_pins
        self.syft_pins = self.bundle.syft_pins
        self.bases = {"schema": 1, "variants": {
            variant: {"image": image, "public_key": "image/keys/secureblue-2026.pub",
                      "public_key_sha256": "9" * 64}
            for variant, image in BASES.items()
        }}
        self.trust = {"schema": 1, "repositories": REPOSITORIES,
                      "public_key_sha256": PUBLIC_KEY_SHA256}

    def validate(self):
        return validate_bundle(
            self.bundle.path,
            self.root,
            release_trust=self.trust,
            base_images=self.bases,
            runtime_lock=self.bundle.runtime_pin,
            cosign_pins=self.cosign_pins, crane_pins=self.crane_pins,
            syft_pins=self.syft_pins,
            expected_purpose="release",
            expected_source_commit=HEX40,
            expected_tag="v0.1.0",
            expected_workflow_ref=BUILDER_WORKFLOW,
            expected_gate_workflow_ref=GATE_WORKFLOW,
        )

    def test_complete_two_variant_bundle_passes(self):
        result = self.validate()
        self.assertEqual(result["source_commit"], HEX40)
        self.assertEqual(set(result["subjects"]), {"generic", "nvidia"})
        self.assertTrue(result["evidence_contract_satisfied"])
        self.assertFalse(result["release_qualified"])

    def test_runtime_lock_versions_do_not_bypass_release_qualification(self):
        for schema in (0, 3, True, "2", 2.0):
            self.bundle.runtime_pin["schema"] = schema
            with self.subTest(schema=schema), self.assertRaisesRegex(ValueError, "schema"):
                self.validate()
        self.bundle.runtime_pin["schema"] = 2
        self.bundle.runtime_pin["qualified"] = False
        with self.assertRaisesRegex(ValueError, "OQ-05 unresolved"):
            self.validate()

    def test_unmodified_runtime_cannot_claim_an_applied_patch(self):
        self.bundle.runtime_pin["schema"] = 2
        self.bundle.runtime_pin["patch_sha256"] = "e" * 64
        with self.assertRaisesRegex(ValueError, "Unmodified runtime"):
            self.validate()

    def test_candidate_tool_archive_rejects_changed_authentication(self):
        descriptor = self.bundle.manifest["candidate_tool_authentication"]
        document = json.loads((self.root / descriptor["path"]).read_text())
        row = next(
            value for value in document["files"]
            if value["path"] == "syft-bootstrap/verification.json"
        )
        changed = b'{"schema":1}\n'
        row.update(
            bytes=len(changed), sha256=hashlib.sha256(changed).hexdigest(),
            content_base64=base64.b64encode(changed).decode(),
        )
        with self.assertRaisesRegex(ValueError, "Syft authentication"):
            _validate_candidate_tool_archive(
                document, cosign_pins=self.cosign_pins,
                syft_pins=self.syft_pins,
            )

    def test_upstream_candidate_uses_the_reviewed_builder_identity(self):
        workflow = self.bundle.make_upstream()
        result = validate_bundle(
            self.bundle.path,
            self.root,
            release_trust=self.trust,
            base_images=self.bases,
            cosign_pins=self.cosign_pins, crane_pins=self.crane_pins,
            expected_purpose="upstream-candidate",
            expected_source_commit=HEX40,
            expected_workflow_ref=workflow,
            expected_gate_workflow_ref=(
                "https://github.com/ThirdKeyAI/symbi-os/.github/workflows/"
                "upstream-check.yml@refs/heads/main"
            ),
        )
        self.assertEqual(result["release_tag"], "upstream-check-123")
        self.bundle.manifest["workflow_ref"] = (
            "https://github.com/ThirdKeyAI/symbi-os/.github/workflows/"
            "upstream-check.yml@refs/heads/main"
        )
        self.bundle.save()
        with self.assertRaisesRegex(ValueError, "candidate builder"):
            validate_bundle(
                self.bundle.path, self.root, release_trust=self.trust,
                base_images=self.bases, cosign_pins=self.cosign_pins,
                crane_pins=self.crane_pins, expected_purpose="upstream-candidate",
                expected_source_commit=HEX40,
            )

    def test_authenticated_run_id_binds_invocation_and_candidate_identifier(self):
        result = validate_bundle(
            self.bundle.path, self.root, release_trust=self.trust,
            base_images=self.bases, runtime_lock=self.bundle.runtime_pin,
            cosign_pins=self.cosign_pins,
            crane_pins=self.crane_pins, syft_pins=self.syft_pins,
            expected_purpose="release",
            expected_source_commit=HEX40,
            expected_workflow_ref=BUILDER_WORKFLOW,
            expected_gate_workflow_ref=GATE_WORKFLOW,
            expected_producer_run_id=123,
        )
        self.assertTrue(result["evidence_contract_satisfied"])

        provenance = json.loads(
            self.bundle.document("generic", "provenance").read_text()
        )
        provenance["predicate"]["runDetails"]["metadata"]["invocationId"] = (
            "https://github.com/ThirdKeyAI/symbi-os/actions/runs/124"
        )
        self.bundle.rewrite("generic", "provenance", provenance)
        attestation = json.loads(
            self.bundle.document("generic", "cosign_attestation").read_text()
        )
        attestation["predicate_sha256"] = sha256(
            self.bundle.document("generic", "provenance")
        )
        self.bundle.rewrite("generic", "cosign_attestation", attestation)
        with self.assertRaisesRegex(ValueError, "invocation"):
            validate_bundle(
                self.bundle.path, self.root, release_trust=self.trust,
                base_images=self.bases, runtime_lock=self.bundle.runtime_pin,
                cosign_pins=self.cosign_pins,
                crane_pins=self.crane_pins, syft_pins=self.syft_pins,
                expected_purpose="release",
                expected_source_commit=HEX40,
                expected_producer_run_id=123,
            )

        self.bundle = Bundle(self.root / "upstream-run-binding")
        workflow = self.bundle.make_upstream()
        self.bundle.manifest["release_tag"] = "upstream-check-124"
        self.bundle.save()
        with self.assertRaisesRegex(ValueError, "candidate identifier"):
            validate_bundle(
                self.bundle.path, self.bundle.root,
                release_trust=self.trust, base_images=self.bases,
                cosign_pins=self.cosign_pins, crane_pins=self.crane_pins,
                expected_purpose="upstream-candidate",
                expected_source_commit=HEX40,
                expected_workflow_ref=workflow,
                expected_producer_run_id=123,
            )

    def test_candidate_builder_and_consumer_gate_are_distinct_and_exact(self):
        self.bundle.manifest["gate_workflow_ref"] = BUILDER_WORKFLOW
        self.bundle.save()
        with self.assertRaisesRegex(ValueError, "gate workflow"):
            self.validate()

        self.bundle.manifest["gate_workflow_ref"] = GATE_WORKFLOW
        self.bundle.manifest["workflow_ref"] = GATE_WORKFLOW
        self.bundle.save()
        for variant in ("generic", "nvidia"):
            provenance = json.loads(
                self.bundle.document(variant, "provenance").read_text()
            )
            provenance["predicate"]["runDetails"]["builder"]["id"] = GATE_WORKFLOW
            self.bundle.rewrite(variant, "provenance", provenance)
            attestation = json.loads(
                self.bundle.document(variant, "cosign_attestation").read_text()
            )
            attestation["predicate_sha256"] = sha256(
                self.bundle.document(variant, "provenance")
            )
            self.bundle.rewrite(variant, "cosign_attestation", attestation)
        with self.assertRaisesRegex(ValueError, "candidate builder"):
            self.validate()

    def test_linked_release_manifest_is_refused(self):
        alias = self.root / "linked-manifest.json"
        alias.symlink_to(self.bundle.path.name)
        with self.assertRaisesRegex(ValueError, "manifest"):
            validate_bundle(
                alias, self.root, release_trust=self.trust,
                base_images=self.bases, cosign_pins=self.cosign_pins,
                crane_pins=self.crane_pins, expected_purpose="release",
                expected_source_commit=HEX40,
            )

    def test_every_evidence_blob_is_hash_bound_and_unlinked(self):
        path = self.bundle.document("generic", "p0_03")
        path.write_text(path.read_text() + " ")
        with self.assertRaisesRegex(ValueError, "digest"):
            self.validate()

    def test_both_exact_variant_repositories_are_required(self):
        self.bundle.manifest["variants"].pop("nvidia")
        self.bundle.save()
        with self.assertRaisesRegex(ValueError, "variants"):
            self.validate()

    def test_final_bundle_requires_untampered_producer_origins(self):
        self.bundle.manifest["variants"]["generic"]["image_origin"].update(
            artifact_id=999999
        )
        self.bundle.save()
        with self.assertRaisesRegex(ValueError, "artifact origin|provenance"):
            self.validate()

    def test_spdx_subject_mismatch_fails(self):
        path = self.bundle.document("generic", "spdx")
        document = json.loads(path.read_text())
        document["packages"][0]["checksums"][0]["checksumValue"] = "0" * 64
        self.bundle.rewrite("generic", "spdx", document)
        with self.assertRaisesRegex(ValueError, "SPDX"):
            self.validate()

    def test_provenance_must_bind_source_base_builder_and_subject(self):
        mutations = [
            ("subject", lambda d: d["subject"][0]["digest"].update(sha256="0" * 64)),
            ("source", lambda d: d["predicate"]["buildDefinition"]["resolvedDependencies"][0]
             ["digest"].update(gitCommit="0" * 40)),
            ("base", lambda d: d["predicate"]["buildDefinition"]["resolvedDependencies"][1]
             ["digest"].update(sha256="0" * 64)),
            ("builder", lambda d: d["predicate"]["runDetails"]["builder"].update(id="other")),
            ("extra_dependency", lambda d: d["predicate"]["buildDefinition"]
             ["resolvedDependencies"].append({"uri": "other", "digest": {"sha256": "0" * 64}})),
        ]
        original = json.loads(self.bundle.document("generic", "provenance").read_text())
        for name, mutate in mutations:
            with self.subTest(name=name):
                document = copy.deepcopy(original)
                mutate(document)
                self.bundle.rewrite("generic", "provenance", document)
                # Keep the attestation's predicate digest synchronized so the
                # test reaches the semantic provenance check.
                attestation = json.loads(self.bundle.document("generic", "cosign_attestation").read_text())
                attestation["predicate_sha256"] = sha256(self.bundle.document("generic", "provenance"))
                self.bundle.rewrite("generic", "cosign_attestation", attestation)
                with self.assertRaisesRegex(ValueError, "provenance"):
                    self.validate()
        self.bundle.rewrite("generic", "provenance", original)

    def test_cosign_reports_require_exact_subject_key_predicate_and_controls(self):
        cases = [
            ("cosign_signature", "subject", "wrong"),
            ("cosign_signature", "public_key_sha256", "0" * 64),
            ("cosign_signature", "negative_controls", {"unsigned": True}),
            ("cosign_attestation", "predicate_sha256", "0" * 64),
        ]
        for index, (name, key, value) in enumerate(cases):
            with self.subTest(name=name, key=key):
                path = self.bundle.document("generic", name)
                document = json.loads(path.read_text())
                old = document[key]
                document[key] = value
                self.bundle.rewrite("generic", name, document)
                with self.assertRaisesRegex(ValueError, "Cosign"):
                    self.validate()
                document[key] = old
                self.bundle.rewrite("generic", name, document)

    def test_all_three_native_qualifications_bind_source_and_image(self):
        for name in ("p0_03", "p0_04", "p0_05"):
            with self.subTest(name=name):
                path = self.bundle.document("nvidia", name)
                document = json.loads(path.read_text())
                document["source_commit"] = "0" * 40
                self.bundle.rewrite("nvidia", name, document)
                if name == "p0_03":
                    signature_path = self.bundle.document("nvidia", "cosign_signature")
                    signature = json.loads(signature_path.read_text())
                    signature["negative_control_evidence"]["sha256"] = sha256(path)
                    self.bundle.rewrite("nvidia", "cosign_signature", signature)
                with self.assertRaisesRegex(ValueError, "qualification|provenance"):
                    self.validate()
                document["source_commit"] = HEX40
                self.bundle.rewrite("nvidia", name, document)
                if name == "p0_03":
                    signature["negative_control_evidence"]["sha256"] = sha256(path)
                    self.bundle.rewrite("nvidia", "cosign_signature", signature)

    def test_p0_specific_gates_cannot_be_replaced_by_generic_pass(self):
        for name, mutation in [
            ("p0_03", lambda d: d["checks"].update(rollback_booted=False)),
            ("p0_04", lambda d: d["vertical_slice"]["cedar"].update(decisions=["allowed"])),
            ("p0_05", lambda d: d["checks"].update(escape_suite=False)),
        ]:
            with self.subTest(name=name):
                path = self.bundle.document("generic", name)
                document = json.loads(path.read_text())
                mutation(document)
                self.bundle.rewrite("generic", name, document)
                with self.assertRaises(ValueError):
                    self.validate()
                self.bundle = Bundle(self.root / (name + "-reset"))
                self.root = self.bundle.root

    def test_oq_05_rejects_producer_authored_dispositions(self):
        review = json.loads(self.bundle.document("generic", "oq_05").read_text())
        review["dispositions"] = [{"decision": "fixed", "rationale": "claim"}]
        self.bundle.rewrite("generic", "oq_05", review)
        with self.assertRaisesRegex(ValueError, "OQ-05|provenance"):
            self.validate()


class CandidateBaseTests(unittest.TestCase):
    def setUp(self):
        self.current = {"schema": 1, "status": "verified", "variants": {
            variant: {"image": image, "public_key": "image/keys/secureblue-2026.pub",
                      "public_key_sha256": "9" * 64}
            for variant, image in BASES.items()
        }}

    def test_candidate_changes_only_digests_and_preserves_trust(self):
        candidate = copy.deepcopy(self.current)
        candidate["variants"]["generic"]["image"] = (
            BASES["generic"].split("@", 1)[0] + "@sha256:" + "e" * 64
        )
        result = validate_candidate_bases(candidate, self.current)
        self.assertEqual(result["changed_variants"], ["generic"])

    def test_unchanged_mutable_or_rekeyed_candidate_fails(self):
        candidates = [copy.deepcopy(self.current) for _ in range(4)]
        candidates[1]["variants"]["generic"]["image"] = (
            BASES["generic"].split("@", 1)[0] + ":latest"
        )
        candidates[2]["variants"]["generic"].update(
            image=BASES["generic"].split("@", 1)[0] + "@sha256:" + "e" * 64,
            public_key_sha256="0" * 64,
        )
        candidates[3]["status"] = "unreviewed"
        candidates[3]["variants"]["generic"]["image"] = (
            BASES["generic"].split("@", 1)[0] + "@sha256:" + "e" * 64
        )
        for candidate in candidates:
            with self.assertRaises(ValueError):
                validate_candidate_bases(candidate, self.current)


class ArtifactOriginTests(unittest.TestCase):
    def setUp(self):
        self.run = {
            "id": 123,
            "status": "completed",
            "conclusion": "success",
            "event": "workflow_dispatch",
            "head_sha": HEX40,
            "head_branch": "v0.1.0",
            "path": ".github/workflows/release-candidate.yml",
            "head_repository": {"full_name": "ThirdKeyAI/symbi-os", "id": 77},
        }
        self.artifacts = {
            "total_count": 1,
            "artifacts": [{
                "id": 456,
                "name": "symbi-os-release-evidence",
                "size_in_bytes": 123456,
                "expired": False,
                "digest": "sha256:" + "f" * 64,
                "archive_download_url": (
                    "https://api.github.com/repos/ThirdKeyAI/symbi-os/actions/artifacts/456/zip"
                ),
                "workflow_run": {
                    "id": 123, "head_sha": HEX40, "head_branch": "v0.1.0",
                    "repository_id": 77, "head_repository_id": 77,
                },
            }],
        }

    def validate(self):
        return validate_artifact_metadata(
            self.run, self.artifacts, run_id=123,
            artifact_name="symbi-os-release-evidence",
            source_commit=HEX40,
            source_ref="refs/tags/v0.1.0",
        )

    def test_exact_successful_candidate_workflow_artifact_passes(self):
        result = self.validate()
        self.assertEqual(result["artifact_id"], 456)
        self.assertEqual(result["artifact_digest"], "sha256:" + "f" * 64)

    def test_wrong_workflow_source_or_artifact_binding_fails(self):
        mutations = [
            (self.run, "path", ".github/workflows/ci.yml"),
            (self.run, "conclusion", "failure"),
            (self.run, "head_sha", "0" * 40),
            (self.run, "head_branch", "main"),
            (self.artifacts["artifacts"][0], "expired", True),
            (self.artifacts["artifacts"][0]["workflow_run"], "id", 999),
            (self.artifacts["artifacts"][0]["workflow_run"], "head_branch", "main"),
            (self.artifacts["artifacts"][0], "digest", None),
        ]
        for target, key, value in mutations:
            with self.subTest(key=key, value=value):
                old = target[key]
                target[key] = value
                with self.assertRaises(ValueError):
                    self.validate()
                target[key] = old

    def test_upstream_staging_requires_authenticated_artifact_metadata(self):
        with self.assertRaisesRegex(ValueError, "artifact metadata"):
            stage_upstream(
                Path("candidate.json"), Path("current.json"),
                Path("manifest.json"), Path("."), Path("output"),
                source_commit=HEX40, workflow_ref="builder",
                gate_workflow_ref="gate",
                artifact_source_ref="refs/heads/main",
            )


class WorkflowContractTests(unittest.TestCase):
    def load(self, name):
        return yaml.safe_load((ROOT / ".github/workflows" / name).read_text())

    def test_release_workflow_has_only_protected_publisher_authority(self):
        document = self.load("release-images.yml")
        self.assertIn("workflow_dispatch", document[True])
        self.assertEqual(document["permissions"], {
            "contents": "write", "actions": "read", "packages": "write",
        })
        job = document["jobs"]["publish-release-images"]
        self.assertEqual(job["environment"]["name"], "symbi-os-release")
        self.assertIn("refs/tags/v", job["if"])
        text = (ROOT / ".github/workflows/release-images.yml").read_text()
        self.assertIn("actions/checkout@34e114876b0b11c390a56381ad16ebd13914f8d5", text)
        self.assertIn("actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02", text)
        self.assertIn("slsa-framework/slsa-verifier/actions/installer@ea584f4502babc6f60d9bc799dbbb13c1caa9ee6", text)
        self.assertIn("--artifact-metadata", text)
        self.assertIn("--producer-workflow .github/workflows/release-candidate.yml", text)
        self.assertIn("--expected-gate-workflow-ref", text)
        self.assertIn("--candidate-only", text)
        self.assertIn("image/release/contract.py", text)
        self.assertIn("image/release/publish.py", text)
        self.assertIn("image/release/promote.py", text)
        self.assertIn("image/toolchain/bootstrap_crane.py", text)
        self.assertIn("image/release/github_state.py production-packages", text)
        self.assertIn("symbiont-os-nvidia-qualification", text)
        self.assertIn("symbiont-os-nvidia", text)
        self.assertIn("gh release create", text)
        self.assertNotIn("id-token: write", text)
        steps = job["steps"]
        secret_steps = [step for step in steps if "COSIGN_PRIVATE_KEY" in step.get("env", {})]
        self.assertEqual(len(secret_steps), 2)
        self.assertEqual([step["name"] for step in secret_steps], [
            "Prepare and sign complete prepublication evidence",
            "Verify durable evidence, promote both digests and sign the receipt",
        ])
        self.assertIn("image/release/publish.py", secret_steps[0]["run"])
        self.assertIn("image/release/promote.py", secret_steps[1]["run"])
        for step in steps:
            if step not in secret_steps:
                self.assertNotIn("COSIGN_PRIVATE_KEY", step.get("env", {}))
                self.assertNotIn("COSIGN_PASSWORD", step.get("env", {}))
        self.assertEqual(document["concurrency"]["group"],
                         "symbi-os-protected-signing")
        publisher = text.index("image/release/publish.py")
        durable = text.index('cmp ".cache/$PREPUBLICATION_ASSET"')
        promoter = text.index("image/release/promote.py")
        receipt = text.index("publication.bundle.json", promoter)
        self.assertLess(publisher, durable)
        self.assertLess(durable, promoter)
        self.assertLess(promoter, receipt)

    def test_staging_signer_is_protected_and_cannot_promote_a_release(self):
        document = self.load("release-stage.yml")
        self.assertEqual(document["permissions"], {
            "contents": "read", "actions": "read", "packages": "write",
        })
        job = document["jobs"]["sign-for-native-qualification"]
        self.assertEqual(job["environment"]["name"], "symbi-os-release")
        self.assertIn("refs/tags/v", job["if"])
        text = (ROOT / ".github/workflows/release-stage.yml").read_text()
        self.assertIn("image/release/stage.py", text)
        self.assertIn("name: symbi-os-signed-staging", text)
        self.assertIn("qualification", (ROOT / "image/release/stage.py").read_text())
        self.assertNotIn("gh release create", text)
        self.assertNotIn("contents: write", text)
        self.assertNotIn("id-token: write", text)
        secret_steps = [step for step in job["steps"]
                        if "COSIGN_PRIVATE_KEY" in step.get("env", {})]
        self.assertEqual(len(secret_steps), 1)
        self.assertIn("image/release/stage.py", secret_steps[0]["run"])
        self.assertEqual(document["concurrency"]["group"],
                         "symbi-os-protected-signing")
        upload = next(step for step in job["steps"]
                      if step["name"].startswith("Retain subjects"))
        self.assertIs(upload["with"]["overwrite"], True)

    def test_manual_upstream_pr_requires_full_candidate_evidence(self):
        document = self.load("upstream-check.yml")
        self.assertNotIn("schedule", document[True])
        self.assertIn("workflow_dispatch", document[True])
        self.assertEqual(document["concurrency"]["cancel-in-progress"], True)
        self.assertEqual(document["jobs"]["qualify-candidate"]["permissions"],
                         {"contents": "read", "actions": "read"})
        self.assertEqual(document["jobs"]["qualify-candidate"]["if"],
                         "github.ref == 'refs/heads/main'")
        self.assertEqual(document["jobs"]["propose-bump"]["permissions"],
                         {"contents": "write", "pull-requests": "write", "actions": "read"})
        text = (ROOT / ".github/workflows/upstream-check.yml").read_text()
        self.assertIn("image/release/upstream.py", text)
        self.assertIn("--artifact-metadata", text)
        self.assertIn("release-candidate.yml", text)
        self.assertIn("bash scripts/check.sh", text)
        self.assertIn("needs: qualify-candidate", text)
        self.assertIn("gh pr create", text)
        self.assertNotIn("pull_request_target", text)

    def test_upstream_checkouts_are_exact_and_write_token_is_final_step_only(self):
        document = self.load("upstream-check.yml")
        checkout_steps = []
        for job in document["jobs"].values():
            for step in job.get("steps", []):
                if str(step.get("uses", "")).startswith("actions/checkout@"):
                    checkout_steps.append(step)
        self.assertEqual(len(checkout_steps), 2)
        for step in checkout_steps:
            with self.subTest(step=step["name"]):
                self.assertEqual(step["with"]["ref"], "${{ github.sha }}")
                self.assertIs(step["with"]["persist-credentials"], False)

        text = (ROOT / ".github/workflows/upstream-check.yml").read_text()
        self.assertEqual(
            text.count('test "$(git rev-parse HEAD)" = "$GITHUB_SHA"'), 2
        )
        propose = document["jobs"]["propose-bump"]
        self.assertNotIn("GH_TOKEN", propose.get("env", {}))
        final_step = propose["steps"][-1]
        self.assertEqual(final_step["env"], {"GH_TOKEN": "${{ github.token }}"})
        for step in propose["steps"][:-1]:
            self.assertNotIn("GH_TOKEN", step.get("env", {}))

    def test_candidate_workflow_authenticates_inputs_without_publish_authority(self):
        candidate = self.load("release-candidate.yml")
        self.assertIn("workflow_dispatch", candidate[True])
        self.assertEqual(candidate["permissions"], {
            "contents": "read", "actions": "read",
        })
        text = (ROOT / ".github/workflows/release-candidate.yml").read_text()
        self.assertIn("image/release/fetch_inputs.py", text)
        self.assertIn("image/release/producer.py", text)
        self.assertIn("candidate-tool-evidence", text)
        self.assertIn("image/toolchain/bootstrap_syft.py", text)
        self.assertIn("actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02", text)
        self.assertNotIn("actions/download-artifact@", text)
        upload = next(step for step in
                      candidate["jobs"]["build-authenticated-candidate"]["steps"]
                      if step["name"].startswith("Upload the bounded"))
        self.assertIs(upload["with"]["overwrite"], True)
        for forbidden in (
            "packages: write", "id-token: write", "COSIGN_PRIVATE_KEY",
            "image/release/publish.py", "gh release create", " podman push",
        ):
            self.assertNotIn(forbidden, text)

    def test_producer_and_protected_consumer_remain_separate(self):
        workflows = ROOT / ".github/workflows"
        producer = workflows / "release-candidate.yml"
        self.assertTrue(producer.is_file())
        producer_text = producer.read_text()
        self.assertIn("name: symbi-os-release-evidence", producer_text)
        candidate_job = self.load("release-candidate.yml")["jobs"]["build-authenticated-candidate"]
        self.assertNotIn("environment", candidate_job)
        consumers = {
            "release-images.yml": "symbi-os-release-evidence",
            "upstream-check.yml": "symbi-os-upstream-candidate",
        }
        for name, artifact in consumers.items():
            with self.subTest(consumer=name, artifact=artifact):
                text = (workflows / name).read_text()
                self.assertIn(".github/workflows/release-candidate.yml", text)
                self.assertIn(artifact, text)
                self.assertNotIn(f"--producer-workflow .github/workflows/{name}", text)

    def test_all_actions_are_pinned_to_exact_commits(self):
        for name in (
            "release-candidate.yml", "release-images.yml", "release-stage.yml",
            "upstream-check.yml",
        ):
            text = (ROOT / ".github/workflows" / name).read_text()
            actions = re.findall(r"^\s*uses:\s*([^\s#]+)", text, re.MULTILINE)
            self.assertTrue(actions, name)
            for action in actions:
                with self.subTest(workflow=name, action=action):
                    self.assertRegex(action, r"^[^@]+@[a-f0-9]{40}$")

    def test_dispatch_inputs_and_tool_outputs_are_not_shell_interpolated(self):
        for name in (
            "release-candidate.yml", "release-images.yml", "release-stage.yml",
        ):
            for job in self.load(name)["jobs"].values():
                for step in job.get("steps", []):
                    command = step.get("run", "")
                    with self.subTest(workflow=name, step=step.get("name")):
                        self.assertNotIn("${{ inputs.", command)
                        self.assertNotIn("${{ steps.", command)

    def test_release_workflows_gate_the_tag_on_exact_protected_main(self):
        jobs = {
            "release-candidate.yml": "build-authenticated-candidate",
            "release-stage.yml": "sign-for-native-qualification",
            "release-images.yml": "publish-release-images",
        }
        for name, job_name in jobs.items():
            with self.subTest(workflow=name):
                steps = self.load(name)["jobs"][job_name]["steps"]
                gate = next(index for index, step in enumerate(steps)
                            if step["name"] ==
                            "Require exact tagged commit on protected main")
                command = steps[gate]["run"]
                identity = command
                if name == "release-candidate.yml":
                    identity = steps[gate - 1]["run"] + command
                self.assertIn('test "$GITHUB_WORKFLOW_SHA" = "$GITHUB_SHA"',
                              identity)
                self.assertIn('test "$GITHUB_REF_TYPE" = tag', identity)
                self.assertIn('test "$GITHUB_REF_PROTECTED" = true', identity)
                self.assertIn("branches/main", command)
                self.assertIn("compare/$GITHUB_SHA...$main_sha", command)
                self.assertIn("github_state.py protected-main", command)
                self.assertIn("github_state.py protected-source", command)
                first_effect = next(
                    index for index, step in enumerate(steps)
                    if ("fetch_inputs.py" in step.get("run", "")
                        or "candidate_artifact.py" in step.get("run", ""))
                )
                self.assertLess(gate, first_effect)
                for index, step in enumerate(steps):
                    if "COSIGN_PRIVATE_KEY" in step.get("env", {}):
                        self.assertLess(gate, index)


if __name__ == "__main__":
    unittest.main()
