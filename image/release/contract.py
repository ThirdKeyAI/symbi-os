#!/usr/bin/env python3
"""Validate a complete, immutable two-variant release evidence bundle.

This module performs offline structural and subject-binding checks.  It does
not create evidence, verify a cryptographic signature itself, sign an image, or
publish anything.  The protected workflow must supply reports produced by the
real native and cryptographic checks; absent or inconsistent reports fail.
"""
import argparse
import base64
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import tomllib


ROOT = Path(__file__).resolve().parents[2]
SOURCE_REPOSITORY = "https://github.com/ThirdKeyAI/symbi-os"
SOURCE_URI = "git+https://github.com/ThirdKeyAI/symbi-os"
VARIANTS = {"generic", "nvidia"}
BASE_EVIDENCE = {
    "spdx", "provenance", "cosign_signature", "cosign_attestation",
    "cosign_signature_bundle", "cosign_attestation_bundle",
    "p0_03", "p0_04", "p0_05",
}
BASE_CANDIDATE_EVIDENCE = {"spdx", "provenance", "p0_03", "p0_04", "p0_05"}
RELEASE_SUPPLEMENTAL_EVIDENCE = {
    "stage_chain", "staging_receipt", "qualification_signature_bundle",
    "stage_cosign_authentication", "stage_crane_authentication",
    "stage_tool_authentication",
    "oq_05", "oq_05_cargo_lock", "oq_05_cargo_metadata",
    "oq_05_cargo_deny", "oq_05_cve_bz_request",
    "oq_05_cve_bz_response", "oq_05_tool_authentication",
}
EVIDENCE = BASE_EVIDENCE | RELEASE_SUPPLEMENTAL_EVIDENCE
CANDIDATE_EVIDENCE = BASE_CANDIDATE_EVIDENCE | RELEASE_SUPPLEMENTAL_EVIDENCE
SHA256 = re.compile(r"[a-f0-9]{64}")
COMMIT = re.compile(r"[a-f0-9]{40}")
REPOSITORY = re.compile(
    r"[a-z0-9]+(?:[.-][a-z0-9]+)*(?::[0-9]+)?/"
    r"[a-z0-9]+(?:[._-][a-z0-9]+)*(?:/[a-z0-9]+(?:[._-][a-z0-9]+)*)+"
)
INVOCATION = re.compile(r"https://github\.com/ThirdKeyAI/symbi-os/actions/runs/[1-9][0-9]*")
BUILD_TYPE = (
    "https://github.com/ThirdKeyAI/symbi-os/blob/main/"
    "image/release/PROVENANCE.md#release-verification-v1"
)
LEGACY_BUILD_TYPE = "https://thirdkey.ai/symbi-os/release-image/v1"
PROVENANCE_TYPE = "https://slsa.dev/provenance/v1"
STATEMENT_TYPE = "https://in-toto.io/Statement/v1"
QUALIFICATION_ORIGIN = "hosted-native-qualification"
PRODUCER_WORKFLOW = ".github/workflows/release-candidate.yml"
P0_03_CHECKS = {
    "signed_boot", "unsigned_rebase_rejected", "wrong_key_rejected",
    "wrong_repository_rejected", "altered_manifest_rejected",
    "plugin_constructor_refused", "rollback_booted", "smoke_suite_passed",
    "desktop_profile_passed",
}
P0_05_CHECKS = {
    "managed_gvisor_route", "runsc_explicit", "escape_suite",
    "daemon_boundary", "cleanup_confirmed",
}
SIGNATURE_CONTROLS = {
    "unsigned", "wrong_key", "wrong_repository", "altered_manifest",
}
QUALIFICATION_REPOSITORIES = {
    "generic": "ghcr.io/thirdkeyai/symbiont-os-qualification",
    "nvidia": "ghcr.io/thirdkeyai/symbiont-os-nvidia-qualification",
}
OQ_05_RAW_EVIDENCE = {
    "oq_05_cargo_lock", "oq_05_cargo_deny", "oq_05_cve_bz_request",
}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest_path(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def unique_json_bytes(raw, description="JSON document"):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            require(key not in result, f"duplicate key in {description}")
            result[key] = value
        return result

    try:
        document = json.loads(raw, object_pairs_hook=unique)
    except (json.JSONDecodeError, UnicodeDecodeError) as error:
        raise ValueError(f"malformed {description}") from error
    require(isinstance(document, dict), f"{description} must be an object")
    return document


def _bundle_base64(value, description, *, minimum=1, maximum=256 * 1024):
    require(isinstance(value, str), f"{description} must be base64")
    try:
        raw = base64.b64decode(value, validate=True)
    except (ValueError, TypeError) as error:
        raise ValueError(f"{description} must be base64") from error
    require(minimum <= len(raw) <= maximum,
            f"{description} has an invalid decoded size")
    return raw


def _bounded_bundle_json(value, *, depth=0, budget=None):
    if budget is None:
        budget = [4096]
    budget[0] -= 1
    require(budget[0] >= 0 and depth <= 16,
            "Cosign bundle JSON exceeds structural bounds")
    if isinstance(value, dict):
        require(len(value) <= 128, "Cosign bundle object is too large")
        for key, item in value.items():
            require(isinstance(key, str) and 0 < len(key) <= 128
                    and all(ord(character) >= 0x20 for character in key),
                    "Cosign bundle has an unsafe object key")
            _bounded_bundle_json(item, depth=depth + 1, budget=budget)
    elif isinstance(value, list):
        require(len(value) <= 1024, "Cosign bundle array is too large")
        for item in value:
            _bounded_bundle_json(item, depth=depth + 1, budget=budget)
    elif isinstance(value, str):
        require(len(value.encode()) <= 256 * 1024,
                "Cosign bundle string is too large")
    else:
        require(value is None or isinstance(value, (bool, int, float)),
                "Cosign bundle has an unsupported JSON value")


def validate_cosign_signature_bundle(document):
    """Require one bounded canonical Cosign signature-bundle shape.

    This is input hardening only.  Registry verification with pinned Cosign is
    the authority for the signature and subject.
    """
    require(isinstance(document, dict), "Cosign signature bundle must be an object")
    _bounded_bundle_json(document)
    if set(document) == {"SignedEntryTimestamp", "Payload"}:
        _bundle_base64(document["SignedEntryTimestamp"], "signed entry timestamp",
                       maximum=16 * 1024)
        payload = document["Payload"]
        require(isinstance(payload, dict) and set(payload) == {
            "body", "integratedTime", "logIndex", "logID",
        } and type(payload["integratedTime"]) is int
                and payload["integratedTime"] > 0
                and type(payload["logIndex"]) is int and payload["logIndex"] >= 0
                and isinstance(payload["logID"], str)
                and SHA256.fullmatch(payload["logID"]),
                "legacy Cosign bundle payload is malformed")
        body = unique_json_bytes(
            _bundle_base64(payload["body"], "Rekor body"), "Rekor body",
        )
        spec = body.get("spec") if isinstance(body, dict) else None
        data = spec.get("data") if isinstance(spec, dict) else None
        hashed = data.get("hash") if isinstance(data, dict) else None
        signature = spec.get("signature") if isinstance(spec, dict) else None
        public_key = signature.get("publicKey") if isinstance(signature, dict) else None
        require(set(body) == {"apiVersion", "kind", "spec"}
                and body.get("apiVersion") == "0.0.1"
                and body.get("kind") == "hashedrekord"
                and isinstance(spec, dict) and set(spec) == {"data", "signature"}
                and isinstance(data, dict) and set(data) == {"hash"}
                and isinstance(hashed, dict)
                and set(hashed) == {"algorithm", "value"}
                and hashed.get("algorithm") == "sha256"
                and isinstance(hashed.get("value"), str)
                and SHA256.fullmatch(hashed["value"])
                and isinstance(signature, dict)
                and set(signature) == {"content", "publicKey"}
                and isinstance(public_key, dict) and set(public_key) == {"content"},
                "legacy Cosign bundle Rekor body is malformed")
        _bundle_base64(signature["content"], "Rekor signature", maximum=16 * 1024)
        _bundle_base64(public_key["content"], "Rekor public key",
                       maximum=64 * 1024)
        return
    require(set(document) == {
        "mediaType", "verificationMaterial", "messageSignature",
    } and document.get("mediaType") ==
            "application/vnd.dev.sigstore.bundle.v0.3+json",
            "unsupported Cosign signature bundle schema")
    material = document["verificationMaterial"]
    signature = document["messageSignature"]
    digest = signature.get("messageDigest") if isinstance(signature, dict) else None
    require(isinstance(material, dict)
            and isinstance(material.get("tlogEntries"), list)
            and 0 < len(material["tlogEntries"]) <= 16
            and isinstance(signature, dict)
            and set(signature) == {"messageDigest", "signature"}
            and isinstance(digest, dict)
            and set(digest) == {"algorithm", "digest"}
            and digest.get("algorithm") == "SHA2_256",
            "Sigstore bundle signature material is malformed")
    require(len(_bundle_base64(
        digest["digest"], "Sigstore message digest", maximum=64,
    )) == 32, "Sigstore message digest is not SHA-256")
    _bundle_base64(signature["signature"], "Sigstore signature",
                   maximum=16 * 1024)


def read_json(path, *, maximum, description):
    path = Path(path)
    try:
        info = path.lstat()
    except OSError as error:
        raise ValueError(f"missing {description}") from error
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1
            and not path.is_symlink(),
            f"{description} must be a regular unlinked file")
    require(0 < info.st_size <= maximum, f"{description} exceeds its size bound")
    return unique_json_bytes(path.read_bytes(), description)


def sha256_value(value, description):
    require(isinstance(value, str) and SHA256.fullmatch(value)
            and value != "0" * 64, f"nonzero SHA-256 required for {description}")
    return value


def commit_value(value, description="source commit"):
    require(isinstance(value, str) and COMMIT.fullmatch(value)
            and value != "0" * 40, f"full nonzero Git commit required for {description}")
    return value


def repository_value(value):
    require(isinstance(value, str) and REPOSITORY.fullmatch(value),
            "canonical lowercase image repository required")
    return value


def image_reference(value):
    require(isinstance(value, str) and value.count("@") == 1,
            "immutable image subject required")
    repository, image_digest = value.split("@", 1)
    repository_value(repository)
    require(image_digest.startswith("sha256:"), "SHA-256 image subject required")
    sha256_value(image_digest.removeprefix("sha256:"), "image subject")
    return repository, image_digest


def all_true(document, expected, description):
    require(isinstance(document, dict) and set(document) == expected
            and all(value is True for value in document.values()),
            f"complete successful {description} required")


def _configuration(value, default_path, description):
    if value is None:
        return read_json(default_path, maximum=1024 * 1024, description=description)
    require(isinstance(value, dict), f"{description} must be an object")
    return value


def _evidence_path(root, descriptor, name, seen):
    require(isinstance(descriptor, dict) and set(descriptor) == {"path", "sha256"},
            f"exact path and digest required for {name}")
    relative = descriptor["path"]
    require(isinstance(relative, str) and relative and "\\" not in relative,
            f"portable relative path required for {name}")
    relative_path = Path(relative)
    require(not relative_path.is_absolute() and ".." not in relative_path.parts
            and relative_path.parts[0] not in ("", "."),
            f"evidence path escapes the bundle for {name}")
    root = root.resolve(strict=True)
    candidate = root / relative_path
    try:
        resolved = candidate.resolve(strict=True)
    except OSError as error:
        raise ValueError(f"missing evidence file for {name}") from error
    require(resolved.is_relative_to(root) and resolved == candidate.absolute(),
            f"linked or escaping evidence file for {name}")
    require(resolved not in seen, "one evidence file cannot satisfy two release gates")
    seen.add(resolved)
    maximum = 32 * 1024 * 1024 if name == "spdx" else 4 * 1024 * 1024
    if name.split("/", 1)[-1] in OQ_05_RAW_EVIDENCE:
        info = resolved.lstat()
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1
                and not resolved.is_symlink() and info.st_size <= maximum,
                f"unsafe or oversized raw evidence for {name}")
        document = resolved.read_bytes()
    else:
        document = read_json(resolved, maximum=maximum, description=name)
    require(digest_path(resolved) == sha256_value(descriptor["sha256"], name),
            f"evidence digest mismatch for {name}")
    return document, resolved


def validate_spdx(document, repository, image_digest, subject, *, syft_version):
    require(document.get("spdxVersion") == "SPDX-2.3"
            and document.get("dataLicense") == "CC0-1.0"
            and document.get("SPDXID") == "SPDXRef-DOCUMENT",
            "SPDX 2.3 document identity required")
    namespace = document.get("documentNamespace")
    require(isinstance(namespace, str) and namespace.startswith("https://")
            and image_digest in namespace, "SPDX namespace must bind the image digest")
    creation = document.get("creationInfo") or {}
    expected_creator = "Tool: syft-" + syft_version.removeprefix("v")
    require(isinstance(creation.get("creators"), list) and creation["creators"]
            and all(isinstance(item, str) and item for item in creation["creators"])
            and creation["creators"].count(expected_creator) == 1
            and sum(item.startswith("Tool: syft-")
                    for item in creation["creators"]) == 1
            and isinstance(creation.get("created"), str), "SPDX creation tool and time required")
    described = document.get("documentDescribes")
    require(isinstance(described, list) and len(described) == 1,
            "SPDX must describe exactly one primary image package")
    packages = document.get("packages")
    require(isinstance(packages, list) and packages, "SPDX package inventory required")
    matches = [item for item in packages if isinstance(item, dict)
               and item.get("SPDXID") == described[0]]
    require(len(matches) == 1, "SPDX primary image package is missing or duplicated")
    package = matches[0]
    required_checksum = {"algorithm": "SHA256", "checksumValue": image_digest[7:]}
    required_reference = {"referenceCategory": "OTHER", "referenceType": "symbi-os-image",
                          "referenceLocator": subject}
    require(package.get("name") == repository and package.get("versionInfo") == image_digest
            and package.get("primaryPackagePurpose") == "OPERATING-SYSTEM"
            and package.get("filesAnalyzed") is False
            and required_checksum in package.get("checksums", [])
            and required_reference in package.get("externalRefs", []),
            "SPDX primary package does not bind the exact image subject")


def validate_provenance(document, *, variant, repository, image_digest, base,
                        source_commit, release_tag, workflow_ref, image_origin,
                        spdx_sha256, release_evidence_sha256=None,
                        producer_run_id=None, tool_authentication_sha256=None):
    require(document.get("_type") == STATEMENT_TYPE
            and document.get("predicateType") == PROVENANCE_TYPE,
            "SLSA provenance statement type required")
    subject = document.get("subject")
    expected_subject = [{"name": repository, "digest": {"sha256": image_digest[7:]}}]
    require(subject == expected_subject, "provenance subject does not match the image")
    predicate = document.get("predicate") or {}
    definition = predicate.get("buildDefinition") or {}
    build_type = BUILD_TYPE if image_origin is not None else LEGACY_BUILD_TYPE
    require(definition.get("buildType") == build_type,
            "reviewed Symbi OS provenance build type required")
    parameters = definition.get("externalParameters")
    if image_origin is None:
        require(parameters == {"variant": variant, "releaseTag": release_tag,
                               "repository": repository},
                "legacy upstream provenance parameters changed")
        dependencies = definition.get("resolvedDependencies")
        require(isinstance(dependencies, list), "provenance dependencies required")
        source_matches = [row for row in dependencies if isinstance(row, dict)
                          and row.get("uri") == SOURCE_URI
                          and row.get("digest") == {"gitCommit": source_commit}]
        base_repository, base_digest = image_reference(base)
        base_matches = [row for row in dependencies if isinstance(row, dict)
                        and row.get("uri") == base_repository
                        and row.get("digest") == {"sha256": base_digest[7:]}]
        require(len(dependencies) == 2 and len(source_matches) == 1
                and len(base_matches) == 1,
                "legacy upstream provenance dependencies changed")
    else:
        _validate_verification_provenance(
            definition, parameters, variant=variant, repository=repository,
            release_tag=release_tag, source_commit=source_commit, base=base,
            image_origin=image_origin, spdx_sha256=spdx_sha256,
            release_evidence_sha256=release_evidence_sha256,
            tool_authentication_sha256=tool_authentication_sha256,
        )
    details = predicate.get("runDetails") or {}
    require((details.get("builder") or {}).get("id") == workflow_ref,
            "provenance builder identity differs from the protected workflow")
    invocation = (details.get("metadata") or {}).get("invocationId")
    expected_invocation = None
    if producer_run_id is not None:
        expected_invocation = SOURCE_REPOSITORY + f"/actions/runs/{producer_run_id}"
    require(isinstance(invocation, str) and INVOCATION.fullmatch(invocation)
            and (expected_invocation is None or invocation == expected_invocation),
            "provenance invocation must identify the authenticated producer run")


def _validate_verification_provenance(definition, parameters, *, variant,
                                      repository, release_tag, source_commit,
                                      base, image_origin, spdx_sha256,
                                      release_evidence_sha256,
                                      tool_authentication_sha256):
    expected_origin = {
        "producerWorkflow": image_origin["producer_workflow"],
        "producerRunId": image_origin["producer_run_id"],
        "artifactId": image_origin["artifact_id"],
        "artifactSha256": image_origin["artifact_digest"][7:],
        "manifestSha256": image_origin["manifest_sha256"],
        "archiveSha256": image_origin["archive"]["sha256"],
    }
    require(parameters == {
        "variant": variant, "releaseTag": release_tag,
        "repository": repository, "operation": "verify-existing-image",
        "sourceImage": expected_origin, "sbomSha256": spdx_sha256,
        "releaseEvidenceSha256": release_evidence_sha256,
        "toolAuthenticationSha256": tool_authentication_sha256,
    },
            "provenance external parameters do not bind the release")
    dependencies = definition.get("resolvedDependencies")
    require(isinstance(dependencies, list), "provenance dependencies required")
    source_matches = [row for row in dependencies if isinstance(row, dict)
                      and row.get("uri") == SOURCE_URI
                      and row.get("digest") == {"gitCommit": source_commit}]
    base_repository, base_digest = image_reference(base)
    base_matches = [row for row in dependencies if isinstance(row, dict)
                    and row.get("uri") == base_repository
                    and row.get("digest") == {"sha256": base_digest[7:]}]
    artifact_uri = (SOURCE_REPOSITORY + "/actions/runs/"
                    + str(image_origin["producer_run_id"]) + "/artifacts/"
                    + str(image_origin["artifact_id"]))
    artifact_matches = [row for row in dependencies if isinstance(row, dict)
                        and row.get("uri") == artifact_uri
                        and row.get("digest") == {
                            "sha256": image_origin["artifact_digest"][7:]
                        }]
    require(len(dependencies) == 3 and len(source_matches) == 1
            and len(base_matches) == 1 and len(artifact_matches) == 1,
            "verification provenance must bind source, base and image artifact")


def validate_cosign_tool(report, pins):
    tool = report.get("tool") or {}
    require(tool == {"name": "cosign", "version": pins.get("version"),
                     "source_revision": pins.get("source_revision")},
            "Cosign report does not identify the pinned verifier")


def validate_signature(report, *, subject, repository, image_digest,
                       public_key_sha256, p0_03_sha256, cosign_pins):
    require(report.get("schema") == 1
            and report.get("kind") == "cosign-signature-verification"
            and report.get("verified") is True
            and report.get("subject") == subject
            and report.get("public_key_sha256") == public_key_sha256,
            "Cosign signature report does not bind the exact subject and key")
    validate_cosign_tool(report, cosign_pins)
    sha256_value(report.get("bundle_sha256"), "Cosign signature bundle")
    sha256_value(report.get("signature_payload_sha256"), "Cosign signature payload")
    all_true(report.get("negative_controls"), SIGNATURE_CONTROLS,
             "Cosign signature negative controls")
    require(report.get("negative_control_evidence") == {
        "card": "P0-03", "sha256": p0_03_sha256,
    }, "signature rejection controls must bind the exact P0-03 report")
    signatures = report.get("verified_signatures")
    require(isinstance(signatures, list) and signatures,
            "Cosign verified signature output required")
    expected = {
        "type": "cosign container image signature",
        "identity": {"docker-reference": repository},
        "image": {"docker-manifest-digest": image_digest},
    }
    require(all(isinstance(row, dict) and row.get("critical") == expected
                for row in signatures), "Cosign verified signature subject mismatch")


def validate_attestation(report, *, subject, repository, image_digest,
                         public_key_sha256, provenance_sha256, cosign_pins):
    require(report.get("schema") == 1
            and report.get("kind") == "cosign-attestation-verification"
            and report.get("verified") is True
            and report.get("subject") == subject
            and report.get("public_key_sha256") == public_key_sha256
            and report.get("predicate_type") == PROVENANCE_TYPE
            and report.get("predicate_sha256") == provenance_sha256,
            "Cosign attestation report does not bind the provenance predicate")
    validate_cosign_tool(report, cosign_pins)
    sha256_value(report.get("bundle_sha256"), "Cosign attestation bundle")
    require(report.get("statement_subjects") == [
        {"name": repository, "digest": {"sha256": image_digest[7:]}}
    ], "Cosign attestation subject mismatch")


def validate_qualification(report, *, card, variant, subject, source_commit,
                           release_supplements=True):
    require(report.get("schema") == 1 and report.get("card") == card
            and report.get("passed") is True and report.get("qualified") is True
            and report.get("os_qualified") is (not release_supplements)
            and report.get("release_qualified") is (not release_supplements)
            and report.get("guest_booted") is True
            and report.get("evidence_origin") == QUALIFICATION_ORIGIN
            and report.get("source_commit") == source_commit
            and report.get("variant") == variant
            and report.get("image_ref") == subject,
            f"{card} qualification is incomplete or bound to another source/image")
    # P0 card summaries qualify a bounded image route. They are deliberately
    # distinct from the canonical OS-wide control report schema consumed by
    # scripts/check-security-controls.py and cannot claim a control result.
    require(not ({"control_ids", "control_scope", "controls_qualified"} & set(report)),
            f"{card} summary cannot masquerade as OS-wide control qualification")
    if card == "P0-03":
        all_true(report.get("checks"), P0_03_CHECKS, "P0-03 release checks")
        if release_supplements:
            qualification_repository, qualification_digest = image_reference(
                report.get("qualification_image_ref")
            )
            require(qualification_repository == QUALIFICATION_REPOSITORIES[variant]
                    and qualification_digest == subject.split("@", 1)[1]
                    and type(report.get("staging_run_id")) is int
                    and report["staging_run_id"] > 0,
                    "P0-03 must bind the isolated signed qualification subject")
            sha256_value(report.get("stage_chain_sha256"),
                         "P0-03 staging chain")
    elif card == "P0-04":
        commit_value(report.get("runtime_revision"), "P0-04 runtime revision")
        sha256_value(report.get("binary_sha256"), "P0-04 runtime binary")
        vertical = report.get("vertical_slice") or {}
        decisions = (vertical.get("cedar") or {}).get("decisions")
        journal = vertical.get("journal_before_effect") or {}
        require(vertical.get("passed") is True and isinstance(decisions, list)
                and len(decisions) == 2 and set(decisions) == {"allowed", "denied"}
                and type(journal.get("receiver_effects")) is int
                and journal["receiver_effects"] > 0
                and journal.get("independently_verified") is True,
                "P0-04 qualification lacks Cedar and journal-before-effect evidence")
        if release_supplements:
            sha256_value(report.get("oq_05_observation_sha256"),
                         "P0-04 OQ-05 observation")
    elif card == "P0-05":
        all_true(report.get("checks"), P0_05_CHECKS, "P0-05 gVisor checks")
    else:
        raise ValueError("unknown qualification card")


def _oq_05_selected_packages(cargo_lock, metadata, runtime):
    require(hashlib.sha256(cargo_lock).hexdigest() == runtime["cargo_lock_sha256"],
            "retained OQ-05 Cargo.lock differs from the runtime pin")
    try:
        lock = tomllib.loads(cargo_lock.decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as error:
        raise ValueError("retained OQ-05 Cargo.lock is malformed") from error
    lock_rows = lock.get("package")
    require(isinstance(lock_rows, list) and lock_rows,
            "retained OQ-05 Cargo.lock has no package graph")
    locked = set()
    for row in lock_rows:
        require(isinstance(row, dict) and isinstance(row.get("name"), str)
                and isinstance(row.get("version"), str),
                "retained OQ-05 Cargo.lock package is malformed")
        locked.add((row["name"], row["version"]))

    require(isinstance(metadata, dict) and metadata.get("version") == 1,
            "Cargo metadata format version 1 is required")
    packages = metadata.get("packages")
    resolve = metadata.get("resolve")
    require(isinstance(packages, list) and isinstance(resolve, dict)
            and isinstance(resolve.get("nodes"), list),
            "retained Cargo metadata lacks its resolved graph")
    by_id = {}
    for row in packages:
        require(isinstance(row, dict) and isinstance(row.get("id"), str)
                and isinstance(row.get("name"), str)
                and isinstance(row.get("version"), str)
                and row["id"] not in by_id,
                "retained Cargo metadata package is malformed or duplicated")
        by_id[row["id"]] = (row["name"], row["version"])
    graph = {}
    for row in resolve["nodes"]:
        require(isinstance(row, dict) and row.get("id") in by_id
                and isinstance(row.get("dependencies"), list)
                and all(value in by_id for value in row["dependencies"])
                and row["id"] not in graph,
                "retained Cargo metadata graph is malformed")
        graph[row["id"]] = row["dependencies"]
    roots = metadata.get("workspace_default_members")
    require(isinstance(roots, list) and roots
            and all(value in graph for value in roots),
            "Cargo metadata workspace roots are missing from the graph")
    selected_ids = set()
    pending = list(roots)
    while pending:
        package_id = pending.pop()
        if package_id in selected_ids:
            continue
        selected_ids.add(package_id)
        pending.extend(graph[package_id])
    selected = {by_id[value] for value in selected_ids}
    require(selected and selected <= locked,
            "resolved runtime graph differs from the retained Cargo.lock")
    return selected, len(lock_rows)


def validate_oq_05(document, cargo_lock, cargo_metadata, cargo_deny,
                   cve_request, cve_response, tool_authentication, *,
                   descriptors, report, source_commit, runtime_pin):
    """Derive OQ-05 from raw graph/scanner inputs; review prose has no effect."""
    require(isinstance(document, dict) and set(document) == {
        "schema", "kind", "source", "runtime", "sources",
    } and document.get("schema") == 1
            and document.get("kind") == "oq-05-observation-binding",
            "exact OQ-05 observation binding schema required")
    require(report.get("oq_05_observation_sha256") ==
            descriptors["oq_05"]["sha256"],
            "P0-04 does not bind the retained OQ-05 observation")
    source = document.get("source")
    require(source == {
        "repository": "https://github.com/ThirdKeyAI/Symbiont",
        "revision": runtime_pin.get("source_revision"),
    } and source["revision"] == report.get("runtime_revision"),
            "OQ-05 source differs from the qualified runtime")
    runtime = document.get("runtime")
    expected_binaries = {
        name: row.get("sha256")
        for name, row in (runtime_pin.get("binaries") or {}).items()
    }
    require(isinstance(runtime, dict) and set(runtime) == {
        "cargo_lock_sha256", "binaries",
    } and runtime.get("cargo_lock_sha256") ==
            runtime_pin.get("cargo_lock_sha256")
            and runtime.get("binaries") == expected_binaries
            and expected_binaries.get("symbi") == report.get("binary_sha256")
            and set(expected_binaries) == {
                "symbi", "symbi-sandbox-supervisor",
            }, "OQ-05 observation is not bound to both shipped runtime binaries")
    oq_pin = runtime_pin.get("oq_05")
    require(runtime_pin.get("qualified") is True
            and isinstance(oq_pin, dict) and set(oq_pin) == {
                "cargo_deny_version", "cargo_deny_binary_sha256",
                "rustsec_revision", "cve_bz_response_sha256", "reviewed_at",
            }, "OQ-05 unresolved: the runtime pin has no reviewed release inputs")
    sha256_value(oq_pin.get("cargo_deny_binary_sha256"),
                 "cargo-deny binary")
    sha256_value(oq_pin.get("cve_bz_response_sha256"),
                 "cve.bz response")
    commit_value(oq_pin.get("rustsec_revision"), "RustSec advisory database")
    sha256_value(runtime["cargo_lock_sha256"], "OQ-05 Cargo.lock")
    sources = document.get("sources")
    names = {
        "cargo_lock": "oq_05_cargo_lock",
        "cargo_metadata": "oq_05_cargo_metadata",
        "cargo_deny": "oq_05_cargo_deny",
        "cve_bz_request": "oq_05_cve_bz_request",
        "cve_bz_response": "oq_05_cve_bz_response",
        "tool_authentication": "oq_05_tool_authentication",
    }
    require(isinstance(sources, dict)
            and set(sources) == {name + "_sha256" for name in names}
            and all(sources[name + "_sha256"] == descriptors[key]["sha256"]
                    for name, key in names.items()),
            "OQ-05 binding does not cover every retained raw input")

    selected, lock_package_count = _oq_05_selected_packages(
        cargo_lock, cargo_metadata, runtime,
    )
    require(cve_request == cargo_lock,
            "retained cve.bz request differs from the reviewed Cargo.lock")
    require(isinstance(tool_authentication, dict)
            and set(tool_authentication) == {
                "schema", "kind", "cargo", "cargo_deny", "cve_bz",
            } and tool_authentication.get("schema") == 1
            and tool_authentication.get("kind") == "oq-05-tool-authentication",
            "exact OQ-05 tool authentication is required")
    cargo_tool = tool_authentication["cargo"]
    require(isinstance(cargo_tool, dict) and set(cargo_tool) == {
        "version", "metadata_argv", "exit_code",
    } and cargo_tool.get("metadata_argv") == [
        "cargo", "metadata", "--locked", "--filter-platform",
        "x86_64-unknown-linux-gnu", "--format-version", "1",
    ] and cargo_tool.get("exit_code") == 0
            and isinstance(cargo_tool.get("version"), str)
            and cargo_tool["version"],
            "reviewed locked Cargo metadata invocation is required")
    deny_tool = tool_authentication["cargo_deny"]
    require(isinstance(deny_tool, dict) and set(deny_tool) == {
        "version", "binary_sha256", "argv", "exit_code", "config_sha256",
        "advisory_database_repository", "advisory_database_revision",
        "advisory_database_commit_at",
    } and deny_tool.get("version") == oq_pin["cargo_deny_version"] == "0.20.2"
            and deny_tool.get("binary_sha256") ==
            oq_pin["cargo_deny_binary_sha256"]
            and deny_tool.get("argv") == [
                "cargo", "deny", "--locked", "--format", "json",
                "--config", "deny.toml", "check", "advisories",
                "-D", "warnings",
            ] and deny_tool.get("exit_code") == 0
            and deny_tool.get("config_sha256") == digest_path(ROOT / "deny.toml")
            and deny_tool.get("advisory_database_repository") ==
            "https://github.com/RustSec/advisory-db"
            and deny_tool.get("advisory_database_revision") ==
            oq_pin["rustsec_revision"]
            and isinstance(deny_tool.get("advisory_database_commit_at"), str),
            "authenticated zero-warning cargo-deny invocation is required")
    require(cargo_deny == b"",
            "OQ-05 remains unresolved: cargo-deny emitted an advisory or warning")
    cve_tool = tool_authentication["cve_bz"]
    require(isinstance(cve_tool, dict) and set(cve_tool) == {
        "method", "url", "status", "content_type",
    } and cve_tool == {
        "method": "POST",
        "url": "https://cve.bz/api/public/check-stack?name=Cargo.lock",
        "status": 200,
        "content_type": "application/json",
    }, "exact successful cve.bz stack-check request is required")
    require(isinstance(cve_response, dict)
            and set(cve_response) == {
                "packages", "matched", "generated_at", "updated", "attribution",
            }
            and isinstance(cve_response.get("packages"), int)
            and cve_response["packages"] == lock_package_count
            and cve_response["packages"] >= len(selected)
            and cve_response.get("matched") == []
            and isinstance(cve_response.get("generated_at"), str)
            and isinstance(cve_response.get("updated"), dict)
            and cve_response["updated"]
            and isinstance(cve_response.get("attribution"), list)
            and cve_response["attribution"],
            "OQ-05 remains unresolved: cve.bz did not return a complete zero-match result")
    require(descriptors["oq_05_cve_bz_response"]["sha256"] ==
            oq_pin["cve_bz_response_sha256"]
            and cve_response["generated_at"] == oq_pin["reviewed_at"],
            "cve.bz evidence differs from the reviewed runtime pin")
    try:
        generated = datetime.fromisoformat(
            cve_response["generated_at"].replace("Z", "+00:00")
        ).astimezone(timezone.utc)
        rustsec_at = datetime.fromisoformat(
            deny_tool["advisory_database_commit_at"].replace("Z", "+00:00")
        ).astimezone(timezone.utc)
        osv_at = datetime.fromisoformat(
            cve_response["updated"]["osv"].replace("Z", "+00:00")
        ).astimezone(timezone.utc)
    except (KeyError, TypeError, ValueError) as error:
        raise ValueError("OQ-05 source freshness timestamps are malformed") from error
    require(0 <= (generated - rustsec_at).total_seconds() <= 90 * 86400
            and 0 <= (generated - osv_at).total_seconds() <= 24 * 3600,
            "OQ-05 advisory sources are stale relative to the reviewed response")


def validate_stage_chain(chain, receipt, bundle, cosign_auth, crane_auth, *,
                         tool_archive,
                         descriptors, report, entry, variant, source_commit,
                         release_tag, cosign_pins, crane_pins):
    require(set(chain) == {
        "schema", "kind", "source_commit", "release_tag", "variant",
        "staging_artifact", "receipt_sha256",
        "qualification_signature_bundle_sha256", "tool_evidence",
    } and chain.get("schema") == 1
            and chain.get("kind") == "p0-03-qualification-stage-chain"
            and chain.get("source_commit") == source_commit
            and chain.get("release_tag") == release_tag
            and chain.get("variant") == variant,
            "exact P0-03 staging chain schema required")
    require(report.get("stage_chain_sha256") ==
            descriptors["stage_chain"]["sha256"],
            "P0-03 does not bind the retained staging chain")
    origin = chain.get("staging_artifact")
    required_origin = {
        "producer_run_id", "producer_workflow", "artifact_id", "artifact_name",
        "artifact_digest", "artifact_size", "source_commit", "source_ref",
    }
    require(isinstance(origin, dict) and set(origin) == required_origin
            and type(origin.get("producer_run_id")) is int
            and origin["producer_run_id"] > 0
            and origin.get("producer_workflow") ==
            ".github/workflows/release-stage.yml"
            and type(origin.get("artifact_id")) is int and origin["artifact_id"] > 0
            and origin.get("artifact_name") == "symbi-os-signed-staging"
            and isinstance(origin.get("artifact_digest"), str)
            and origin["artifact_digest"].startswith("sha256:")
            and SHA256.fullmatch(origin["artifact_digest"][7:])
            and type(origin.get("artifact_size")) is int
            and 0 < origin["artifact_size"] <= 16 * 1024**2
            and origin.get("source_commit") == source_commit
            and origin.get("source_ref") == "refs/tags/" + release_tag,
            "P0-03 staging artifact origin is incomplete")
    require(report.get("staging_run_id") == origin["producer_run_id"],
            "P0-03 staging run differs from its retained origin")
    require(chain.get("receipt_sha256") ==
            descriptors["staging_receipt"]["sha256"]
            and chain.get("qualification_signature_bundle_sha256") ==
            descriptors["qualification_signature_bundle"]["sha256"]
            and chain.get("tool_evidence") == {
                "cosign_sha256": descriptors["stage_cosign_authentication"]["sha256"],
                "crane_sha256": descriptors["stage_crane_authentication"]["sha256"],
                "archive_sha256": descriptors["stage_tool_authentication"]["sha256"],
            }, "P0-03 staging chain does not bind all retained bytes")
    validate_cosign_signature_bundle(bundle)
    require(set(receipt) == {
        "schema", "purpose", "release_tag", "source_commit", "workflow_ref",
        "producer_run_id", "tool", "tool_authentication", "variants",
    } and receipt.get("schema") == 1
            and receipt.get("purpose") == "native-release-qualification"
            and receipt.get("release_tag") == release_tag
            and receipt.get("source_commit") == source_commit
            and receipt.get("producer_run_id") == origin["producer_run_id"]
            and receipt.get("workflow_ref") == SOURCE_REPOSITORY
            + "/.github/workflows/release-stage.yml@refs/tags/" + release_tag,
            "staging receipt identity differs from the tagged staging run")
    require(receipt.get("tool") == {
        "name": "cosign", "version": cosign_pins.get("version"),
        "source_revision": cosign_pins.get("source_revision"),
    } and receipt.get("tool_authentication") == {
        "cosign_sha256": descriptors["stage_cosign_authentication"]["sha256"],
        "crane_sha256": descriptors["stage_crane_authentication"]["sha256"],
        "archive_sha256": descriptors["stage_tool_authentication"]["sha256"],
    }, "staging receipt does not bind authenticated pinned tools")
    cosign_binaries = [
        row.get("sha256") for row in cosign_pins.get("assets", [])
        if isinstance(row, dict) and row.get("name") == "cosign-linux-amd64"
    ]
    require(len(cosign_binaries) == 1,
            "Cosign pin lacks one authenticated Linux binary")
    expected_cosign_binary = cosign_binaries[0]
    require(cosign_auth.get("binary_sha256") == expected_cosign_binary
            and cosign_auth.get("source_revision") == cosign_pins.get("source_revision")
            and cosign_auth.get("public_key_sha256") ==
            cosign_pins.get("public_key_sha256")
            and cosign_auth.get("signature_verified_before_execution") is True,
            "retained Cosign authentication differs from the pin")
    require(crane_auth == {
        "schema": 1,
        "binary_sha256": crane_pins.get("binary", {}).get("sha256"),
        "source_revision": crane_pins.get("source_revision"),
        "slsa_provenance_verified_before_execution": True,
        "scope": "Exact OCI layout publication and immutable tag promotion",
    }, "retained Crane authentication differs from the pin")
    _validate_stage_tool_archive(
        tool_archive, cosign_auth=cosign_auth, crane_auth=crane_auth,
        cosign_pins=cosign_pins, crane_pins=crane_pins,
    )
    variants = receipt.get("variants")
    require(isinstance(variants, dict) and set(variants) == VARIANTS,
            "staging receipt must cover both exact variants")
    row = variants[variant]
    expected_digest = entry["subject"].split("@", 1)[1]
    qualification_subject = entry["qualification_subject"]
    qualification_repository = QUALIFICATION_REPOSITORIES[variant]
    require(isinstance(row, dict) and set(row) == {
        "qualification_subject", "staging_tag", "image_origin",
        "signature_bundle_sha256",
    } and row.get("qualification_subject") == qualification_subject
            and row.get("staging_tag") == qualification_repository
            + ":release-candidate-" + str(origin["producer_run_id"])
            and row.get("image_origin") == entry["image_origin"]
            and row.get("signature_bundle_sha256") ==
            descriptors["qualification_signature_bundle"]["sha256"],
            "staging receipt does not bind the exact uploaded image and raw bundle")
    require(qualification_subject == qualification_repository + "@" + expected_digest,
            "staging receipt qualification subject changed")


def _validate_stage_tool_archive(document, *, cosign_auth, crane_auth,
                                 cosign_pins, crane_pins):
    expected_paths = {
        "cosign-bootstrap/pins.json",
        "cosign-bootstrap/release-cosign.pub",
        "cosign-bootstrap/release-kms.sig",
        "cosign-bootstrap/cosign-linux-amd64-kms.sigstore.json",
        "cosign-bootstrap/openssl-verification.txt",
        "cosign-bootstrap/version.json",
        "cosign-bootstrap/verification.json",
        "crane-bootstrap/pins.json",
        "crane-bootstrap/multiple.intoto.jsonl",
        "crane-bootstrap/slsa-verification.txt",
        "crane-bootstrap/version.txt",
        "crane-bootstrap/verification.json",
    }
    require(isinstance(document, dict) and set(document) == {
        "schema", "kind", "files",
    } and document.get("schema") == 1
            and document.get("kind") == "stage-tool-authentication-archive"
            and isinstance(document.get("files"), list),
            "exact stage tool authentication archive required")
    decoded = {}
    for row in document["files"]:
        require(isinstance(row, dict) and set(row) == {
            "path", "bytes", "sha256", "content_base64",
        } and row.get("path") in expected_paths
                and row["path"] not in decoded
                and type(row.get("bytes")) is int
                and 0 < row["bytes"] <= 1024**2,
                "stage tool authentication archive member is malformed")
        try:
            raw = base64.b64decode(row.get("content_base64", ""), validate=True)
        except (ValueError, TypeError) as error:
            raise ValueError("stage tool authentication archive is not base64") from error
        require(len(raw) == row["bytes"]
                and hashlib.sha256(raw).hexdigest() ==
                sha256_value(row.get("sha256"), "stage tool evidence"),
                "stage tool authentication archive member digest mismatch")
        decoded[row["path"]] = raw
    require(set(decoded) == expected_paths,
            "stage tool authentication archive is incomplete")
    require(unique_json_bytes(decoded["cosign-bootstrap/pins.json"], "Cosign pins")
            == cosign_pins
            and unique_json_bytes(decoded["crane-bootstrap/pins.json"], "Crane pins")
            == crane_pins
            and unique_json_bytes(
                decoded["cosign-bootstrap/verification.json"],
                "Cosign authentication",
            ) == cosign_auth
            and unique_json_bytes(
                decoded["crane-bootstrap/verification.json"],
                "Crane authentication",
            ) == crane_auth,
            "stage tool authentication archive differs from reviewed records")
    cosign_bundle = next(row for row in cosign_pins["assets"]
                         if row["name"].endswith(".sigstore.json"))
    require(hashlib.sha256(decoded["cosign-bootstrap/release-cosign.pub"]).hexdigest()
            == cosign_pins["public_key_sha256"]
            and hashlib.sha256(decoded[
                "cosign-bootstrap/cosign-linux-amd64-kms.sigstore.json"
            ]).hexdigest() == cosign_bundle["sha256"]
            and hashlib.sha256(decoded[
                "crane-bootstrap/multiple.intoto.jsonl"
            ]).hexdigest() == crane_pins["provenance"]["sha256"]
            and decoded["cosign-bootstrap/openssl-verification.txt"].strip()
            == b"Verified OK"
            and decoded["crane-bootstrap/slsa-verification.txt"].strip()
            and decoded["cosign-bootstrap/version.json"].strip()
            and decoded["crane-bootstrap/version.txt"].strip(),
            "stage tool cryptographic authentication evidence is incomplete")


def _validate_candidate_tool_archive(document, *, cosign_pins, syft_pins):
    version = syft_pins.get("version", "").removeprefix("v")
    expected_paths = {
        "cosign-bootstrap/pins.json",
        "cosign-bootstrap/release-cosign.pub",
        "cosign-bootstrap/release-kms.sig",
        "cosign-bootstrap/cosign-linux-amd64-kms.sigstore.json",
        "cosign-bootstrap/openssl-verification.txt",
        "cosign-bootstrap/version.json",
        "cosign-bootstrap/verification.json",
        "syft-bootstrap/pins.json",
        f"syft-bootstrap/syft_{version}_checksums.txt",
        f"syft-bootstrap/syft_{version}_checksums.txt.sigstore.json",
        "syft-bootstrap/checksum-verification.txt",
        "syft-bootstrap/version.json",
        "syft-bootstrap/verification.json",
    }
    require(isinstance(document, dict) and set(document) == {
        "schema", "kind", "files",
    } and document.get("schema") == 1
            and document.get("kind") == "candidate-tool-authentication-archive"
            and isinstance(document.get("files"), list),
            "exact candidate tool authentication archive required")
    decoded = {}
    total = 0
    for row in document["files"]:
        require(isinstance(row, dict) and set(row) == {
            "path", "bytes", "sha256", "content_base64",
        } and row.get("path") in expected_paths
                and row["path"] not in decoded
                and type(row.get("bytes")) is int
                and 0 <= row["bytes"] <= 4 * 1024**2,
                "candidate tool authentication archive member is malformed")
        try:
            raw = base64.b64decode(row.get("content_base64", ""), validate=True)
        except (ValueError, TypeError) as error:
            raise ValueError(
                "candidate tool authentication archive is not base64"
            ) from error
        total += len(raw)
        require(total <= 16 * 1024**2
                and len(raw) == row["bytes"]
                and hashlib.sha256(raw).hexdigest() ==
                sha256_value(row.get("sha256"), "candidate tool evidence"),
                "candidate tool authentication archive member digest mismatch")
        decoded[row["path"]] = raw
    require(set(decoded) == expected_paths,
            "candidate tool authentication archive is incomplete")
    require(unique_json_bytes(decoded["cosign-bootstrap/pins.json"],
                              "candidate Cosign pins") == cosign_pins
            and unique_json_bytes(decoded["syft-bootstrap/pins.json"],
                                  "candidate Syft pins") == syft_pins,
            "candidate tool archive differs from reviewed pins")

    cosign_assets = {
        row.get("name"): row for row in cosign_pins.get("assets", [])
        if isinstance(row, dict)
    }
    syft_assets = {
        row.get("name"): row for row in syft_pins.get("assets", [])
        if isinstance(row, dict)
    }
    cosign_binary = cosign_assets.get("cosign-linux-amd64") or {}
    cosign_bundle = cosign_assets.get(
        "cosign-linux-amd64-kms.sigstore.json"
    ) or {}
    checksums_name = f"syft_{version}_checksums.txt"
    syft_bundle_name = checksums_name + ".sigstore.json"
    syft_archive_name = f"syft_{version}_linux_amd64.tar.gz"
    require(set(cosign_assets) == {
        "cosign-linux-amd64", "cosign-linux-amd64-kms.sigstore.json",
    } and set(syft_assets) == {
        checksums_name, syft_bundle_name, syft_archive_name,
    }, "candidate tool pins have an unexpected asset set")
    require(hashlib.sha256(decoded[
                "cosign-bootstrap/release-cosign.pub"
            ]).hexdigest() == cosign_pins.get("public_key_sha256")
            and hashlib.sha256(decoded[
                "cosign-bootstrap/cosign-linux-amd64-kms.sigstore.json"
            ]).hexdigest() == cosign_bundle.get("sha256")
            and hashlib.sha256(decoded[
                "syft-bootstrap/" + checksums_name
            ]).hexdigest() == syft_assets[checksums_name].get("sha256")
            and hashlib.sha256(decoded[
                "syft-bootstrap/" + syft_bundle_name
            ]).hexdigest() == syft_assets[syft_bundle_name].get("sha256")
            and decoded["cosign-bootstrap/release-kms.sig"]
            and decoded["cosign-bootstrap/openssl-verification.txt"].strip()
            == b"Verified OK"
            and decoded["syft-bootstrap/checksum-verification.txt"].strip(),
            "candidate tool cryptographic authentication evidence is incomplete")
    checksum_lines = decoded["syft-bootstrap/" + checksums_name].decode(
        "utf-8", errors="strict"
    ).splitlines()
    require(checksum_lines.count(
        syft_assets[syft_archive_name]["sha256"] + "  " + syft_archive_name
    ) == 1, "signed Syft checksums do not bind the selected archive")

    cosign_version = unique_json_bytes(
        decoded["cosign-bootstrap/version.json"], "candidate Cosign version"
    )
    syft_version = unique_json_bytes(
        decoded["syft-bootstrap/version.json"], "candidate Syft version"
    )
    cosign_auth = unique_json_bytes(
        decoded["cosign-bootstrap/verification.json"],
        "candidate Cosign authentication",
    )
    syft_auth = unique_json_bytes(
        decoded["syft-bootstrap/verification.json"],
        "candidate Syft authentication",
    )
    require(cosign_version.get("gitVersion") == cosign_pins.get("version")
            and cosign_version.get("gitCommit") ==
            cosign_pins.get("source_revision")
            and (syft_version.get("version") or syft_version.get("Version"))
            in (version, syft_pins.get("version"))
            and (syft_version.get("gitCommit") or syft_version.get("GitCommit"))
            == syft_pins.get("source_revision"),
            "candidate tool build identity differs from reviewed pins")
    require(cosign_auth == {
        "binary_sha256": cosign_binary.get("sha256"),
        "source_revision": cosign_pins.get("source_revision"),
        "public_key_sha256": cosign_pins.get("public_key_sha256"),
        "signature_verified_before_execution": True,
        "authentication": (
            "Pinned publisher public key and OpenSSL SHA-256 verification of "
            "release KMS signature"
        ),
        "trust_origin": cosign_pins.get("public_key_source"),
        "scope": (
            "Authenticate Syft release checksums; no image signing or publication"
        ),
    }, "candidate Cosign authentication record changed")
    require(syft_auth == {
        "schema": 1,
        "binary_sha256": (syft_pins.get("binary") or {}).get("sha256"),
        "source_revision": syft_pins.get("source_revision"),
        "release_checksum_signature_verified": True,
        "release_identity": syft_pins.get("release_identity"),
        "scope": (
            "SPDX generation for exact candidate OCI layouts; no release credentials"
        ),
    }, "candidate Syft authentication record changed")


def _validate_image_origin(origin, *, variant, source_commit, source_ref,
                           subject):
    required = {
        "producer_run_id", "producer_workflow", "source_commit", "source_ref",
        "artifact_id", "artifact_name", "artifact_digest", "artifact_size",
        "manifest_sha256", "archive",
    }
    require(isinstance(origin, dict) and set(origin) == required,
            "exact desktop image artifact origin is required")
    require(type(origin["producer_run_id"]) is int and origin["producer_run_id"] > 0
            and origin["producer_workflow"] == ".github/workflows/desktop-image.yml"
            and origin["source_commit"] == source_commit
            and origin["source_ref"] == source_ref
            and type(origin["artifact_id"]) is int and origin["artifact_id"] > 0
            and origin["artifact_name"] == f"desktop-development-image-{variant}"
            and isinstance(origin["artifact_digest"], str)
            and origin["artifact_digest"].startswith("sha256:")
            and SHA256.fullmatch(origin["artifact_digest"][7:])
            and type(origin["artifact_size"]) is int
            and 0 < origin["artifact_size"] <= 13 * 1024**3,
            "desktop image artifact origin is not the exact tagged producer")
    sha256_value(origin["manifest_sha256"], "desktop image manifest")
    archive = origin["archive"]
    require(isinstance(archive, dict)
            and set(archive) == {"name", "bytes", "sha256", "config_digest",
                                 "manifest_digest"}
            and archive["name"] == f"symbiont-os-{variant}.oci.tar.gz"
            and type(archive["bytes"]) is int
            and 0 < archive["bytes"] <= 12 * 1024**3,
            "desktop image archive origin is malformed")
    sha256_value(archive["sha256"], "desktop image archive")
    image_reference(subject)
    require(archive["manifest_digest"] == subject.split("@", 1)[1],
            "desktop image archive does not bind the release subject")
    require(archive["config_digest"].startswith("sha256:"),
            "desktop image config digest is missing")
    sha256_value(archive["config_digest"][7:], "desktop image configuration")
    return origin


def _validate_qualification_origins(origins, *, variant, source_commit,
                                    source_ref):
    profiles = {
        "p0_03": (".github/workflows/atomic-boot.yml",
                   f"release-p0-03-{variant}"),
        "p0_04": (".github/workflows/landlock-qualification.yml",
                   f"release-p0-04-{variant}"),
        "p0_05": (".github/workflows/landlock-qualification.yml",
                   f"release-p0-05-{variant}"),
    }
    required = {
        "producer_run_id", "producer_workflow", "artifact_id", "artifact_name",
        "artifact_digest", "artifact_size", "source_commit", "source_ref",
    }
    require(isinstance(origins, dict) and set(origins) == set(profiles),
            "all three qualification artifact origins are required")
    for name, (workflow, artifact_name) in profiles.items():
        origin = origins[name]
        require(isinstance(origin, dict) and set(origin) == required
                and type(origin["producer_run_id"]) is int
                and origin["producer_run_id"] > 0
                and origin["producer_workflow"] == workflow
                and type(origin["artifact_id"]) is int and origin["artifact_id"] > 0
                and origin["artifact_name"] == artifact_name
                and isinstance(origin["artifact_digest"], str)
                and origin["artifact_digest"].startswith("sha256:")
                and SHA256.fullmatch(origin["artifact_digest"][7:])
                and type(origin["artifact_size"]) is int
                and 0 < origin["artifact_size"] <= 8 * 1024**2
                and origin["source_commit"] == source_commit
                and origin["source_ref"] == source_ref,
                "qualification artifact origin is not the exact tagged producer")
    return origins


def validate_bundle(manifest_path, evidence_root, *, release_trust=None,
                    base_images=None, runtime_lock=None, crane_pins=None,
                    syft_pins=None,
                    expected_purpose=None,
                    expected_source_commit=None, expected_tag=None,
                    expected_workflow_ref=None,
                    expected_gate_workflow_ref=None,
                    expected_producer_run_id=None, cosign_pins=None,
                    candidate_only=False):
    require(type(candidate_only) is bool, "invalid candidate validation mode")
    evidence_root = Path(evidence_root)
    root = evidence_root.resolve(strict=True)
    require(root.is_dir(), "release evidence root must be a directory")
    supplied_manifest = Path(manifest_path)
    try:
        manifest_info = supplied_manifest.lstat()
    except OSError as error:
        raise ValueError("missing release evidence manifest") from error
    require(stat.S_ISREG(manifest_info.st_mode) and not supplied_manifest.is_symlink(),
            "release evidence manifest must be a regular unlinked file")
    manifest_path = supplied_manifest.resolve(strict=True)
    require(manifest_path.is_relative_to(root), "release manifest must be inside the evidence root")
    manifest = read_json(manifest_path, maximum=1024 * 1024,
                         description="release evidence manifest")
    trust = _configuration(release_trust, ROOT / "image/release-trust.json",
                           "release trust configuration")
    bases = _configuration(base_images, ROOT / "image/base-images.json",
                           "base image configuration")
    runtime_pin = _configuration(
        runtime_lock, ROOT / "image/assembly/runtime-development.lock.json",
        "runtime lock configuration",
    )
    pins = _configuration(cosign_pins, ROOT / "image/toolchain/cosign.json",
                          "Cosign pin configuration")
    crane_pins = _configuration(
        crane_pins, ROOT / "image/toolchain/crane.json",
        "Crane pin configuration",
    )
    syft_pins = _configuration(
        syft_pins, ROOT / "image/toolchain/syft.json",
        "Syft pin configuration",
    )
    require(manifest.get("schema") == 1 and trust.get("schema") == 1
            and bases.get("schema") == 1 and pins.get("schema") == 1
            and crane_pins.get("schema") == 1
            and syft_pins.get("schema") == 1
            and type(runtime_pin.get("schema")) is int
            and runtime_pin["schema"] in (1, 2),
            "unsupported release evidence or configuration schema")
    require(runtime_pin["schema"] != 2 or runtime_pin.get("patch_sha256", False) is None,
            "Unmodified runtime must not claim a downstream patch")
    purpose = manifest.get("purpose")
    require(purpose in ("release", "upstream-candidate")
            and (expected_purpose is None or purpose == expected_purpose),
            "unexpected release evidence purpose")
    manifest_fields = {
        "schema", "purpose", "release_tag", "source", "workflow_ref",
        "gate_workflow_ref", "public_key_sha256", "variants",
    }
    if purpose == "release":
        manifest_fields.add("candidate_tool_authentication")
    require(set(manifest) == manifest_fields,
            "exact release evidence manifest schema required")
    release_tag = manifest.get("release_tag")
    if purpose == "release":
        require(isinstance(release_tag, str)
                and re.fullmatch(r"v[0-9][0-9A-Za-z._-]{0,63}", release_tag),
                "protected v* release tag required")
    else:
        require(isinstance(release_tag, str)
                and re.fullmatch(r"upstream-check-[1-9][0-9]*", release_tag),
                "bounded upstream candidate identifier required")
    require(expected_tag is None or release_tag == expected_tag,
            "release evidence tag differs from the workflow ref")
    if expected_producer_run_id is not None:
        require(type(expected_producer_run_id) is int
                and expected_producer_run_id > 0,
                "positive authenticated producer run ID required")
        if purpose == "upstream-candidate":
            require(release_tag == f"upstream-check-{expected_producer_run_id}",
                    "upstream candidate identifier differs from the authenticated run")
    source = manifest.get("source") or {}
    source_commit = commit_value(source.get("commit"))
    require(source.get("repository") == SOURCE_REPOSITORY
            and (expected_source_commit is None or source_commit == expected_source_commit),
            "release evidence source repository or commit mismatch")
    workflow_ref = manifest.get("workflow_ref")
    require(isinstance(workflow_ref, str)
            and (expected_workflow_ref is None or workflow_ref == expected_workflow_ref),
            "candidate builder workflow identity mismatch")
    gate_workflow_ref = manifest.get("gate_workflow_ref")
    require(isinstance(gate_workflow_ref, str)
            and (expected_gate_workflow_ref is None
                 or gate_workflow_ref == expected_gate_workflow_ref),
            "release gate workflow identity mismatch")
    if purpose == "release":
        require(workflow_ref == SOURCE_REPOSITORY +
                "/.github/workflows/release-candidate.yml@refs/tags/" + release_tag,
                "release evidence is not from the exact candidate builder tag")
        require(gate_workflow_ref == SOURCE_REPOSITORY +
                "/.github/workflows/release-images.yml@refs/tags/" + release_tag,
                "release gate workflow is not the protected tag identity")
    else:
        require(workflow_ref == SOURCE_REPOSITORY +
                "/.github/workflows/release-candidate.yml@refs/heads/main",
                "upstream evidence must come from the reviewed candidate builder")
        require(gate_workflow_ref == SOURCE_REPOSITORY +
                "/.github/workflows/upstream-check.yml@refs/heads/main",
                "upstream gate workflow identity mismatch")
    public_key_sha256 = sha256_value(manifest.get("public_key_sha256"),
                                     "release public key")
    require(public_key_sha256 == trust.get("public_key_sha256"),
            "release public key differs from the configured trust root")
    repositories = trust.get("repositories")
    variants = manifest.get("variants")
    require(isinstance(repositories, dict) and set(repositories) == VARIANTS
            and isinstance(variants, dict) and set(variants) == VARIANTS
            and isinstance(bases.get("variants"), dict)
            and set(bases["variants"]) == VARIANTS,
            "generic and NVIDIA variants are both required")
    seen = {manifest_path}
    candidate_tool_sha256 = None
    if purpose == "release":
        candidate_tools, _ = _evidence_path(
            root, manifest["candidate_tool_authentication"],
            "candidate_tool_authentication", seen,
        )
        _validate_candidate_tool_archive(
            candidate_tools, cosign_pins=pins, syft_pins=syft_pins,
        )
        candidate_tool_sha256 = manifest[
            "candidate_tool_authentication"
        ]["sha256"]
    subjects = {}
    release_stage_records = {}
    for variant in sorted(VARIANTS):
        entry = variants[variant]
        require(isinstance(entry, dict), "variant release entry must be an object")
        repository = repository_value(repositories[variant])
        require(entry.get("repository") == repository, "release repository changed")
        subject = entry.get("subject")
        subject_repository, image_digest = image_reference(subject)
        require(subject_repository == repository, "release subject repository mismatch")
        base = bases["variants"][variant].get("image")
        image_reference(base)
        require(entry.get("base") == base, "release evidence uses another base image")
        if purpose == "release":
            if candidate_only:
                require(purpose == "release", "only release evidence has a candidate phase")
            _validate_image_origin(
                entry.get("image_origin"), variant=variant,
                source_commit=source_commit,
                source_ref="refs/tags/" + release_tag, subject=subject,
            )
            _validate_qualification_origins(
                entry.get("qualification_origins"), variant=variant,
                source_commit=source_commit,
                source_ref="refs/tags/" + release_tag,
            )
            qualification_repository, qualification_digest = image_reference(
                entry.get("qualification_subject")
            )
            require(qualification_repository == QUALIFICATION_REPOSITORIES[variant]
                    and qualification_digest == image_digest,
                    "release entry lacks its isolated qualification subject")
        evidence = entry.get("evidence")
        if purpose == "release":
            required_evidence = CANDIDATE_EVIDENCE if candidate_only else EVIDENCE
        else:
            required_evidence = (BASE_CANDIDATE_EVIDENCE if candidate_only
                                 else BASE_EVIDENCE)
        require(isinstance(evidence, dict) and set(evidence) == required_evidence,
                "complete release evidence records are required")
        documents = {}
        paths = {}
        for name in sorted(required_evidence):
            documents[name], paths[name] = _evidence_path(
                root, evidence[name], f"{variant}/{name}", seen
            )
        validate_spdx(
            documents["spdx"], repository, image_digest, subject,
            syft_version=syft_pins["version"],
        )
        validate_provenance(
            documents["provenance"], variant=variant, repository=repository,
            image_digest=image_digest, base=base, source_commit=source_commit,
            release_tag=release_tag, workflow_ref=workflow_ref,
            image_origin=entry.get("image_origin"),
            spdx_sha256=evidence["spdx"]["sha256"],
            release_evidence_sha256=(
                {name: evidence[name]["sha256"] for name in sorted(
                    (BASE_CANDIDATE_EVIDENCE | RELEASE_SUPPLEMENTAL_EVIDENCE)
                    - {"spdx", "provenance"}
                )} if purpose == "release" else None
            ),
            producer_run_id=expected_producer_run_id,
            tool_authentication_sha256=candidate_tool_sha256,
        )
        if not candidate_only:
            require(
                evidence["cosign_signature_bundle"]["sha256"] ==
                documents["cosign_signature"].get("bundle_sha256"),
                "retained Cosign signature bundle differs from its verification",
            )
            require(
                evidence["cosign_attestation_bundle"]["sha256"] ==
                documents["cosign_attestation"].get("bundle_sha256"),
                "retained Cosign attestation bundle differs from its verification",
            )
            validate_signature(
                documents["cosign_signature"], subject=subject, repository=repository,
                image_digest=image_digest, public_key_sha256=public_key_sha256,
                p0_03_sha256=evidence["p0_03"]["sha256"], cosign_pins=pins,
            )
            validate_attestation(
                documents["cosign_attestation"], subject=subject,
                repository=repository, image_digest=image_digest,
                public_key_sha256=public_key_sha256,
                provenance_sha256=digest_path(paths["provenance"]), cosign_pins=pins,
            )
        for card, name in (("P0-03", "p0_03"), ("P0-04", "p0_04"),
                           ("P0-05", "p0_05")):
            validate_qualification(documents[name], card=card, variant=variant,
                                   subject=subject, source_commit=source_commit,
                                   release_supplements=(purpose == "release"))
        if purpose == "release":
            validate_oq_05(
                documents["oq_05"], documents["oq_05_cargo_lock"],
                documents["oq_05_cargo_metadata"],
                documents["oq_05_cargo_deny"],
                documents["oq_05_cve_bz_request"],
                documents["oq_05_cve_bz_response"],
                documents["oq_05_tool_authentication"], descriptors=evidence,
                report=documents["p0_04"], source_commit=source_commit,
                runtime_pin=runtime_pin,
            )
            validate_stage_chain(
                documents["stage_chain"], documents["staging_receipt"],
                documents["qualification_signature_bundle"],
                documents["stage_cosign_authentication"],
                documents["stage_crane_authentication"],
                tool_archive=documents["stage_tool_authentication"],
                descriptors=evidence, report=documents["p0_03"], entry=entry,
                variant=variant, source_commit=source_commit,
                release_tag=release_tag, cosign_pins=pins,
                crane_pins=crane_pins,
            )
            release_stage_records[variant] = {
                "receipt_sha256": evidence["staging_receipt"]["sha256"],
                "cosign_auth_sha256":
                    evidence["stage_cosign_authentication"]["sha256"],
                "crane_auth_sha256":
                    evidence["stage_crane_authentication"]["sha256"],
                "tool_archive_sha256":
                    evidence["stage_tool_authentication"]["sha256"],
                "staging_artifact": documents["stage_chain"]["staging_artifact"],
            }
        subjects[variant] = subject
    if purpose == "release":
        for name in release_stage_records["generic"]:
            values = {
                json.dumps(row[name], sort_keys=True, separators=(",", ":"))
                for row in release_stage_records.values()
            }
            require(len(values) == 1,
                    "both variants must share one authenticated staging run, "
                    "receipt and tool chain")
    require(len(set(subjects.values())) == len(VARIANTS),
            "variants must have distinct image subjects")
    return {
        "schema": 1,
        "purpose": purpose,
        "release_tag": release_tag,
        "source_commit": source_commit,
        "workflow_ref": workflow_ref,
        "gate_workflow_ref": gate_workflow_ref,
        "producer_run_id": expected_producer_run_id,
        "subjects": subjects,
        "evidence_files": len(seen) - 1,
        "evidence_contract_satisfied": True,
        "candidate_only": candidate_only,
        "release_qualified": False,
        "scope": (
            "Structural reconciliation only; authentic producer binding and "
            "cryptographic execution remain required"
        ),
    }


def validate_candidate_bundle(manifest_path, evidence_root, **kwargs):
    """Validate unsigned candidate inputs before a protected publisher runs."""
    return validate_bundle(
        manifest_path, evidence_root, candidate_only=True, **kwargs)


def validate_candidate_bases(candidate, current):
    require(isinstance(candidate, dict) and isinstance(current, dict)
            and candidate.get("schema") == 1 and current.get("schema") == 1,
            "unsupported candidate base schema")
    candidate_variants = candidate.get("variants")
    current_variants = current.get("variants")
    require(set(candidate) == set(current)
            and {key: value for key, value in candidate.items() if key != "variants"}
            == {key: value for key, value in current.items() if key != "variants"},
            "scheduled base updates cannot change top-level configuration")
    require(isinstance(candidate_variants, dict) and set(candidate_variants) == VARIANTS
            and isinstance(current_variants, dict) and set(current_variants) == VARIANTS,
            "candidate must contain both base variants")
    changed = []
    digests = set()
    for variant in sorted(VARIANTS):
        proposed = candidate_variants[variant]
        selected = current_variants[variant]
        require(isinstance(proposed, dict) and isinstance(selected, dict),
                "base variant must be an object")
        require(set(proposed) == set(selected),
                "scheduled base updates cannot add or remove trust fields")
        require(proposed.get("public_key") == selected.get("public_key")
                and proposed.get("public_key_sha256") == selected.get("public_key_sha256"),
                "scheduled base updates cannot change the trust root")
        selected_repository, _ = image_reference(selected.get("image"))
        proposed_repository, proposed_digest = image_reference(proposed.get("image"))
        require(proposed_repository == selected_repository,
                "scheduled base updates cannot change repositories")
        require(proposed_digest not in digests, "base variants cannot share one digest")
        digests.add(proposed_digest)
        if proposed["image"] != selected["image"]:
            changed.append(variant)
    require(changed, "candidate base document contains no digest update")
    return {"schema": 1, "changed_variants": changed,
            "candidate_images": {name: candidate_variants[name]["image"]
                                 for name in sorted(VARIANTS)}}


def validate_artifact_metadata(run, listing, *, run_id, artifact_name,
                               source_commit, source_ref,
                               producer_workflow=PRODUCER_WORKFLOW):
    """Bind one artifact to the reviewed successful producer workflow run."""
    require(type(run_id) is int and run_id > 0, "positive producer run ID required")
    require(isinstance(artifact_name, str)
            and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", artifact_name),
            "bounded literal artifact name required")
    source_commit = commit_value(source_commit)
    require(isinstance(source_ref, str)
            and re.fullmatch(r"refs/(?:heads|tags)/[A-Za-z0-9][A-Za-z0-9._/-]{0,199}",
                             source_ref)
            and ".." not in source_ref and "//" not in source_ref,
            "bounded branch or tag source ref required")
    source_name = source_ref.split("/", 2)[2]
    repository = run.get("head_repository") or {}
    repository_id = repository.get("id")
    require(run.get("id") == run_id and run.get("status") == "completed"
            and run.get("conclusion") == "success"
            and run.get("event") == "workflow_dispatch"
            and run.get("head_sha") == source_commit
            and run.get("head_branch") == source_name
            and run.get("path") == producer_workflow
            and repository.get("full_name") == "ThirdKeyAI/symbi-os"
            and type(repository_id) is int and repository_id > 0,
            "artifact producer is not the exact successful candidate workflow/source")
    count = listing.get("total_count")
    artifacts = listing.get("artifacts")
    require(type(count) is int and 0 < count <= 100
            and isinstance(artifacts, list) and len(artifacts) == count,
            "complete bounded artifact listing required")
    matches = [row for row in artifacts if isinstance(row, dict)
               and row.get("name") == artifact_name]
    require(len(matches) == 1, "one exact candidate evidence artifact required")
    artifact = matches[0]
    artifact_id = artifact.get("id")
    workflow_run = artifact.get("workflow_run") or {}
    artifact_digest = artifact.get("digest")
    require(type(artifact_id) is int and artifact_id > 0
            and type(artifact.get("size_in_bytes")) is int
            and 0 < artifact["size_in_bytes"] <= 20 * 1024**3
            and artifact.get("expired") is False
            and isinstance(artifact_digest, str)
            and artifact_digest.startswith("sha256:")
            and SHA256.fullmatch(artifact_digest[7:])
            and artifact_digest[7:] != "0" * 64
            and artifact.get("archive_download_url") ==
            f"https://api.github.com/repos/ThirdKeyAI/symbi-os/actions/artifacts/{artifact_id}/zip",
            "candidate artifact identity, digest, size, or lifetime is invalid")
    require(workflow_run.get("id") == run_id
            and workflow_run.get("head_sha") == source_commit
            and workflow_run.get("head_branch") == source_name
            and workflow_run.get("repository_id") == repository_id
            and workflow_run.get("head_repository_id") == repository_id,
            "candidate artifact is not bound to the expected producer run")
    return {"producer_run_id": run_id, "producer_workflow": producer_workflow,
            "artifact_id": artifact_id, "artifact_name": artifact_name,
            "artifact_digest": artifact_digest,
            "artifact_size": artifact["size_in_bytes"],
            "source_commit": source_commit,
            "source_ref": source_ref}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--evidence-root", type=Path, required=True)
    parser.add_argument("--expected-purpose", choices=("release", "upstream-candidate"), required=True)
    parser.add_argument("--expected-source-commit", required=True)
    parser.add_argument("--expected-tag")
    parser.add_argument("--expected-workflow-ref", required=True)
    parser.add_argument("--expected-gate-workflow-ref", required=True)
    parser.add_argument("--release-trust", type=Path, default=ROOT / "image/release-trust.json")
    parser.add_argument("--base-images", type=Path, default=ROOT / "image/base-images.json")
    parser.add_argument("--artifact-metadata", nargs=2, type=Path,
                        metavar=("RUN_JSON", "ARTIFACTS_JSON"))
    parser.add_argument("--artifact-run-id", type=int)
    parser.add_argument("--artifact-name")
    parser.add_argument("--artifact-source-ref")
    parser.add_argument("--producer-workflow", default=PRODUCER_WORKFLOW)
    parser.add_argument("--candidate-only", action="store_true")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    try:
        origin = None
        if args.artifact_metadata:
            require(args.artifact_run_id and args.artifact_name
                    and args.artifact_source_ref,
                    "artifact run ID, name and source ref are required with metadata")
            origin = validate_artifact_metadata(
                read_json(args.artifact_metadata[0], maximum=1024 * 1024,
                          description="producer run metadata"),
                read_json(args.artifact_metadata[1], maximum=4 * 1024 * 1024,
                          description="producer artifact metadata"),
                run_id=args.artifact_run_id,
                artifact_name=args.artifact_name,
                source_commit=args.expected_source_commit,
                source_ref=args.artifact_source_ref,
                producer_workflow=args.producer_workflow,
            )
        else:
            require(args.artifact_run_id is None and args.artifact_name is None
                    and args.artifact_source_ref is None,
                    "artifact metadata must accompany artifact selectors")
        validator = validate_candidate_bundle if args.candidate_only else validate_bundle
        result = validator(
            args.manifest,
            args.evidence_root,
            release_trust=read_json(args.release_trust, maximum=1024 * 1024,
                                    description="release trust configuration"),
            base_images=read_json(args.base_images, maximum=1024 * 1024,
                                  description="base image configuration"),
            expected_purpose=args.expected_purpose,
            expected_source_commit=args.expected_source_commit,
            expected_tag=args.expected_tag,
            expected_workflow_ref=args.expected_workflow_ref,
            expected_gate_workflow_ref=args.expected_gate_workflow_ref,
            expected_producer_run_id=(origin or {}).get("producer_run_id"),
        )
        if origin:
            result["artifact_origin"] = origin
        rendered = json.dumps(result, indent=2) + "\n"
        if args.output:
            args.output.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
            descriptor = os.open(args.output, flags, 0o644)
            with os.fdopen(descriptor, "w") as stream:
                stream.write(rendered)
        print(rendered, end="")
    except (ValueError, OSError) as error:
        parser.exit(1, f"Release evidence refused: {error}\n")


if __name__ == "__main__":
    main()
