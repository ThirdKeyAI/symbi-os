#!/usr/bin/env python3
"""Prepare and sign complete evidence before immutable tag promotion."""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess

from image.release.contract import (
    PROVENANCE_TYPE,
    SOURCE_REPOSITORY,
    _validate_stage_tool_archive,
    digest_path,
    read_json,
    validate_bundle,
    validate_candidate_bundle,
)
from image.release.producer import CARDS, VARIANTS, extract_qualification
from image.toolchain.reuse import unique_json


ROOT = Path(__file__).resolve().parents[2]
LEGACY_FLAGS = [
    "--new-bundle-format=false", "--use-signing-config=false",
    "--registry-referrers-mode=legacy",
]
LEGACY_VERIFY_FLAGS = ["--registry-referrers-mode=legacy"]
LEGACY_BLOB_FLAGS = ["--new-bundle-format=false", "--use-signing-config=false"]


def _regular_tool(path, name, expected_sha256, maximum, *, expected_size=None):
    supplied = Path(path)
    try:
        info = supplied.lstat()
        path = supplied.resolve(strict=True)
    except OSError as error:
        raise ValueError(f"authenticated {name} binary is missing") from error
    if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
            or supplied.is_symlink() or path != supplied.absolute()
            or not 0 < info.st_size <= maximum
            or (expected_size is not None and info.st_size != expected_size)
            or digest_path(path) != expected_sha256):
        raise ValueError(f"authenticated {name} binary is unsafe")
    return path


def _cosign_binary_pin(pins):
    rows = [row for row in pins.get("assets", [])
            if isinstance(row, dict) and row.get("name") == "cosign-linux-amd64"]
    if (len(rows) != 1 or not isinstance(rows[0].get("bytes"), int)
            or not re.fullmatch(r"[a-f0-9]{64}", rows[0].get("sha256", ""))):
        raise ValueError("exact Cosign binary pin required")
    return rows[0]


def _retain_publisher_tool_evidence(source, destination, *, cosign_pins,
                                    crane_pins):
    supplied = Path(source)
    source = supplied.resolve(strict=True)
    if (source != supplied.absolute() or supplied.is_symlink()
            or not source.is_dir()):
        raise ValueError("publisher tool evidence directory must be canonical")
    _safe_copy_tree(source, destination)
    expected = {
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
    observed = {
        path.relative_to(destination).as_posix()
        for path in destination.rglob("*") if path.is_file()
    }
    if observed != expected:
        raise ValueError("complete publisher tool authentication is required")
    cosign_auth = read_json(
        destination / "cosign-bootstrap/verification.json", maximum=1024**2,
        description="publisher Cosign authentication",
    )
    crane_auth = read_json(
        destination / "crane-bootstrap/verification.json", maximum=1024**2,
        description="publisher Crane authentication",
    )
    cosign_binary = _cosign_binary_pin(cosign_pins)
    expected_cosign_auth = {
        "binary_sha256": cosign_binary["sha256"],
        "source_revision": cosign_pins["source_revision"],
        "public_key_sha256": cosign_pins["public_key_sha256"],
        "signature_verified_before_execution": True,
        "authentication": (
            "Pinned publisher public key and OpenSSL SHA-256 verification of "
            "release KMS signature"
        ),
        "trust_origin": cosign_pins["public_key_source"],
        "scope": "Protected image signing, attestation and verification",
    }
    expected_crane_auth = {
        "schema": 1,
        "binary_sha256": crane_pins["binary"]["sha256"],
        "source_revision": crane_pins["source_revision"],
        "slsa_provenance_verified_before_execution": True,
        "scope": "Exact OCI layout publication and immutable tag promotion",
    }
    if cosign_auth != expected_cosign_auth or crane_auth != expected_crane_auth:
        raise ValueError("publisher tool authentication record changed")
    files = []
    for name in sorted(expected):
        raw = (destination / name).read_bytes()
        files.append({
            "path": name, "bytes": len(raw),
            "sha256": hashlib.sha256(raw).hexdigest(),
            "content_base64": base64.b64encode(raw).decode(),
        })
    _validate_stage_tool_archive(
        {"schema": 1, "kind": "stage-tool-authentication-archive",
         "files": files},
        cosign_auth=cosign_auth, crane_auth=crane_auth,
        cosign_pins=cosign_pins, crane_pins=crane_pins,
    )


def _trusted_public_key(trust):
    supplied = ROOT / trust["public_key"]
    try:
        info = supplied.lstat()
        public_key = supplied.resolve(strict=True)
    except OSError as error:
        raise ValueError("release public key is missing") from error
    keys_root = (ROOT / "image/keys").resolve(strict=True)
    if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
            or supplied.is_symlink() or public_key != supplied.absolute()
            or not public_key.is_relative_to(keys_root)
            or digest_path(public_key) != trust["public_key_sha256"]
            or b"PRIVATE KEY" in public_key.read_bytes()):
        raise ValueError("release public key differs from the configured trust root")
    return public_key


def _run(command, *, timeout=600, input_bytes=None, maximum=8 * 1024**2,
         signing_secret=False):
    environment = os.environ.copy()
    for name in (
        "GH_TOKEN", "GITHUB_TOKEN", "ACTIONS_ID_TOKEN_REQUEST_TOKEN",
        "ACTIONS_ID_TOKEN_REQUEST_URL", "SIGSTORE_ID_TOKEN", "COSIGN_KEY",
    ):
        environment.pop(name, None)
    if not signing_secret:
        environment.pop("COSIGN_PRIVATE_KEY", None)
        environment.pop("COSIGN_PASSWORD", None)
    result = subprocess.run(
        [str(value) for value in command], input=input_bytes,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False,
        timeout=timeout, env=environment,
    )
    if result.returncode != 0:
        raise ValueError(f"release command failed: {Path(str(command[0])).name}")
    if len(result.stdout) > maximum or len(result.stderr) > maximum:
        raise ValueError("release command output exceeded its bound")
    return result.stdout


def _probe(command, *, timeout=120):
    environment = os.environ.copy()
    for name in (
        "GH_TOKEN", "GITHUB_TOKEN", "COSIGN_PRIVATE_KEY", "COSIGN_PASSWORD",
        "ACTIONS_ID_TOKEN_REQUEST_TOKEN", "ACTIONS_ID_TOKEN_REQUEST_URL",
        "SIGSTORE_ID_TOKEN", "COSIGN_KEY",
    ):
        environment.pop(name, None)
    result = subprocess.run(
        [str(value) for value in command], stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False,
        timeout=timeout, env=environment,
    )
    if len(result.stdout) > 1024**2 or len(result.stderr) > 1024**2:
        raise ValueError("registry probe output exceeded its bound")
    return (result.returncode,
            result.stdout.decode(errors="replace").strip(),
            result.stderr.decode(errors="replace").strip())


def _json_rows(raw, description):
    try:
        value = json.loads(raw)
    except json.JSONDecodeError:
        try:
            value = [json.loads(line) for line in raw.splitlines() if line.strip()]
        except json.JSONDecodeError as error:
            raise ValueError(f"malformed {description}") from error
    rows = value if isinstance(value, list) else [value]
    if not rows or not all(isinstance(row, dict) for row in rows):
        raise ValueError(f"empty or malformed {description}")
    return rows


def _safe_copy_tree(source, destination):
    source = Path(source).resolve(strict=True)
    destination = Path(destination)
    if destination.exists() or destination.is_symlink():
        raise ValueError("release evidence output must be new")
    destination.mkdir(mode=0o700, parents=True)
    total = 0
    try:
        for path in sorted(source.rglob("*")):
            info = path.lstat()
            relative = path.relative_to(source)
            target = destination / relative
            if stat.S_ISDIR(info.st_mode):
                target.mkdir(mode=0o700)
            elif stat.S_ISREG(info.st_mode) and info.st_nlink == 1:
                total += info.st_size
                if total > 256 * 1024**2:
                    raise ValueError("candidate evidence exceeds its copy bound")
                shutil.copyfile(path, target, follow_symlinks=False)
                target.chmod(0o600)
            else:
                raise ValueError("candidate evidence contains a link or special file")
    except BaseException:
        shutil.rmtree(destination, ignore_errors=True)
        raise


def _write_json(path, value, *, replace=False):
    raw = (json.dumps(value, indent=2) + "\n").encode()
    if replace:
        temporary = path.with_name(path.name + ".new")
    else:
        temporary = path
    descriptor = os.open(
        temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL
        | getattr(os, "O_NOFOLLOW", 0), 0o600,
    )
    with os.fdopen(descriptor, "wb") as output:
        output.write(raw)
        output.flush()
        os.fsync(output.fileno())
    if replace:
        os.replace(temporary, path)
    return hashlib.sha256(raw).hexdigest()


def _sign_evidence_manifest(cosign, public_key, root, *, source_commit,
                            release_tag, subjects, cosign_pins):
    root = Path(root).resolve(strict=True)
    manifest_path = root / "evidence-manifest.json"
    bundle_path = root / "evidence-manifest.bundle.json"
    files = []
    for path in sorted(root.rglob("*")):
        info = path.lstat()
        if stat.S_ISDIR(info.st_mode):
            continue
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                or path.is_symlink()):
            raise ValueError("release evidence contains a link or special file")
        if path in (manifest_path, bundle_path):
            continue
        files.append({
            "path": path.relative_to(root).as_posix(),
            "bytes": info.st_size,
            "sha256": digest_path(path),
        })
    document = {
        "schema": 1, "kind": "signed-release-evidence-manifest",
        "source_commit": source_commit, "release_tag": release_tag,
        "subjects": subjects, "files": files,
    }
    _write_json(manifest_path, document)
    binary_pin = _cosign_binary_pin(cosign_pins)
    _regular_tool(
        cosign, "Cosign", binary_pin["sha256"], binary_pin["bytes"],
        expected_size=binary_pin["bytes"],
    )
    _run([
        cosign, "sign-blob", "--yes", "--key", "env://COSIGN_PRIVATE_KEY",
        "--bundle", bundle_path, manifest_path, *LEGACY_BLOB_FLAGS,
    ], timeout=900, signing_secret=True)
    _run([
        cosign, "verify-blob", "--key", public_key,
        "--bundle", bundle_path, manifest_path,
    ], timeout=300)
    info = bundle_path.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
            or not 0 < info.st_size <= 8 * 1024**2):
        raise ValueError("Cosign did not produce a bounded evidence bundle")
    return document


def _require_hosted_environment(source_commit, release_tag):
    expected = {
        "GITHUB_ACTIONS": "true",
        "RUNNER_ENVIRONMENT": "github-hosted",
        "GITHUB_REPOSITORY": "ThirdKeyAI/symbi-os",
        "GITHUB_SHA": source_commit,
        "GITHUB_REF": "refs/tags/" + release_tag,
        "GITHUB_REF_NAME": release_tag,
    }
    if any(os.environ.get(name) != value for name, value in expected.items()):
        raise ValueError("publisher requires the exact hosted protected-tag context")
    if (not re.fullmatch(r"[1-9][0-9]*", os.environ.get("GITHUB_RUN_ID", ""))
            or not re.fullmatch(
                r"[1-9][0-9]*", os.environ.get("GITHUB_RUN_ATTEMPT", ""),
            )
            or not os.environ.get("GITHUB_ACTOR")
            or not os.environ.get("GH_TOKEN")
            or not os.environ.get("COSIGN_PRIVATE_KEY")
            or not os.environ.get("COSIGN_PASSWORD")):
        raise ValueError("protected publisher credentials or run identity are absent")


def _registry_digest(crane, reference):
    code, value, error = _probe([crane, "digest", reference])
    if code != 0:
        # `crane digest` uses a nonzero status for both an absent manifest and
        # transport/authentication failures.  Only the registry's explicit OCI
        # missing-manifest error proves that a tag is unused.  Treat every
        # other failure as indeterminate so an outage can never authorize an
        # overwrite of an immutable or staging tag.
        if (re.search(r"(?i)(?:MANIFEST_UNKNOWN|manifest unknown)", error)
                and not re.search(
                    r"(?i)(?:unauthorized|forbidden|denied|timeout|timed out|"
                    r"connection|TLS|certificate|rate.?limit|too many requests)",
                    error,
                )):
            return None
        raise ValueError("registry digest probe failed without proving absence")
    if not re.fullmatch(r"sha256:[a-f0-9]{64}", value):
        raise ValueError("registry returned a malformed image digest")
    return value


def _upload_layout(crane, layout, repository, expected_digest, run_id):
    staging = f"{repository}:release-candidate-{run_id}"
    current = _registry_digest(crane, staging)
    if current is None:
        _run([crane, "push", layout, staging], timeout=1800)
        current = _registry_digest(crane, staging)
    if current != expected_digest:
        raise ValueError("staging tag differs from the authenticated OCI subject")
    return staging


def _upload_subject(crane, source, repository, expected_digest, run_id):
    if _registry_digest(crane, source) != expected_digest:
        raise ValueError("qualification registry subject changed")
    staging = f"{repository}:release-candidate-{run_id}"
    current = _registry_digest(crane, staging)
    if current is None:
        _run([crane, "copy", source, staging], timeout=1800)
        current = _registry_digest(crane, staging)
    if current != expected_digest:
        raise ValueError("staging tag differs from the qualified subject")
    return staging


def _copy_then_sign_variants(cosign, crane, public_key, manifest, output_root,
                             pins, public_key_sha256, run_id):
    """Copy and verify every variant before the signing key is used once."""
    staging = {}
    for variant in VARIANTS:
        entry = manifest["variants"][variant]
        expected_digest = entry["subject"].split("@", 1)[1]
        staging[variant] = _upload_subject(
            crane, entry["qualification_subject"], entry["repository"],
            expected_digest, run_id,
        )
    for variant in VARIANTS:
        entry = manifest["variants"][variant]
        expected_digest = entry["subject"].split("@", 1)[1]
        if _registry_digest(crane, staging[variant]) != expected_digest:
            raise ValueError("copied production staging subject changed")
    signed = {}
    for variant in VARIANTS:
        entry = manifest["variants"][variant]
        signature, attestation = _sign_variant(
            cosign, public_key, entry["subject"], output_root / variant,
            entry["evidence"]["p0_03"], pins, public_key_sha256,
        )
        signed[variant] = (signature, attestation)
    return staging, signed


def _verify_signature(cosign, public_key, subject):
    raw = _run([
        cosign, "verify", "--key", public_key, "--output", "json", subject,
        *LEGACY_VERIFY_FLAGS,
    ])
    rows = _json_rows(raw, "Cosign signature verification output")
    return rows, hashlib.sha256(json.dumps(
        [row.get("critical") for row in rows], sort_keys=True,
        separators=(",", ":"),
    ).encode()).hexdigest()


def _require_verified_subject(rows, repository, image_digest):
    expected = {
        "type": "cosign container image signature",
        "identity": {"docker-reference": repository},
        "image": {"docker-manifest-digest": image_digest},
    }
    if (not isinstance(rows, list) or not rows
            or not all(isinstance(row, dict)
                       and row.get("critical") == expected for row in rows)):
        raise ValueError("verified signature does not bind the exact registry subject")


def _verified_attestation(cosign, public_key, subject, provenance):
    raw = _run([
        cosign, "verify-attestation", "--key", public_key,
        "--type", "slsaprovenance1", "--output", "json", subject,
        *LEGACY_VERIFY_FLAGS,
    ])
    envelopes = _json_rows(raw, "Cosign attestation verification output")
    statements = []
    for envelope in envelopes:
        payload = envelope.get("payload")
        if not isinstance(payload, str):
            raise ValueError("verified attestation lacks a DSSE payload")
        try:
            statement = json.loads(base64.b64decode(payload, validate=True))
        except (ValueError, json.JSONDecodeError) as error:
            raise ValueError("verified attestation payload is malformed") from error
        if (statement.get("predicateType") == PROVENANCE_TYPE
                and statement.get("predicate") == provenance.get("predicate")):
            statements.append(statement)
    unique = {json.dumps(row, sort_keys=True, separators=(",", ":"))
              for row in statements}
    if len(unique) != 1:
        raise ValueError("one unique verified provenance attestation is required")
    return statements[0]


def _sign_variant(cosign, public_key, subject, variant_root, p0_descriptor,
                  pins, public_key_sha256):
    signature_bundle = variant_root / "cosign-signature.bundle.json"
    attestation_bundle = variant_root / "cosign-attestation.bundle.json"
    provenance_path = variant_root / "provenance.json"
    provenance = read_json(provenance_path, maximum=4 * 1024**2,
                           description="release provenance")
    predicate_path = variant_root / ".provenance-predicate.json"
    _write_json(predicate_path, provenance["predicate"])
    try:
        binary_pin = _cosign_binary_pin(pins)
        _regular_tool(
            cosign, "Cosign", binary_pin["sha256"], binary_pin["bytes"],
            expected_size=binary_pin["bytes"],
        )
        _run([
            cosign, "sign", "--yes", "--key", "env://COSIGN_PRIVATE_KEY",
            "--bundle", signature_bundle, subject, *LEGACY_FLAGS,
        ], timeout=900, signing_secret=True)
        signatures, payload_sha = _verify_signature(cosign, public_key, subject)
        _regular_tool(
            cosign, "Cosign", binary_pin["sha256"], binary_pin["bytes"],
            expected_size=binary_pin["bytes"],
        )
        _run([
            cosign, "attest", "--yes", "--key", "env://COSIGN_PRIVATE_KEY",
            "--type", "slsaprovenance1", "--predicate", predicate_path,
            "--bundle", attestation_bundle, subject, *LEGACY_FLAGS,
        ], timeout=900, signing_secret=True)
        statement = _verified_attestation(
            cosign, public_key, subject, provenance,
        )
    finally:
        predicate_path.unlink(missing_ok=True)
    for bundle in (signature_bundle, attestation_bundle):
        info = bundle.lstat()
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                or not 0 < info.st_size <= 8 * 1024**2):
            raise ValueError("Cosign did not produce a bounded verification bundle")
    checks = read_json(
        variant_root / "p0-03.json", maximum=4 * 1024**2,
        description="P0-03 release qualification",
    )["checks"]
    signature = {
        "schema": 1, "kind": "cosign-signature-verification",
        "verified": True, "subject": subject,
        "public_key_sha256": public_key_sha256,
        "tool": {"name": "cosign", "version": pins["version"],
                 "source_revision": pins["source_revision"]},
        "bundle_sha256": digest_path(signature_bundle),
        "signature_payload_sha256": payload_sha,
        "negative_controls": {
            "unsigned": checks["unsigned_rebase_rejected"],
            "wrong_key": checks["wrong_key_rejected"],
            "wrong_repository": checks["wrong_repository_rejected"],
            "altered_manifest": checks["altered_manifest_rejected"],
        },
        "negative_control_evidence": {
            "card": "P0-03", "sha256": p0_descriptor["sha256"],
        },
        "verified_signatures": signatures,
    }
    attestation = {
        "schema": 1, "kind": "cosign-attestation-verification",
        "verified": True, "subject": subject,
        "public_key_sha256": public_key_sha256,
        "tool": {"name": "cosign", "version": pins["version"],
                 "source_revision": pins["source_revision"]},
        "bundle_sha256": digest_path(attestation_bundle),
        "predicate_type": PROVENANCE_TYPE,
        "predicate_sha256": digest_path(provenance_path),
        "statement_subjects": statement["subject"],
    }
    return signature, attestation


def publish(candidate_root, inputs_root, output_root, *, source_commit,
            release_tag, candidate_run_id, cosign, crane, tool_evidence):
    if (not re.fullmatch(r"[a-f0-9]{40}", source_commit)
            or not re.fullmatch(r"v[0-9][0-9A-Za-z._-]{0,63}", release_tag)
            or type(candidate_run_id) is not int or candidate_run_id <= 0):
        raise ValueError("exact release source, tag and candidate run are required")
    _require_hosted_environment(source_commit, release_tag)
    pins = read_json(ROOT / "image/toolchain/cosign.json", maximum=1024**2,
                     description="Cosign pins")
    crane_pins = read_json(ROOT / "image/toolchain/crane.json", maximum=1024**2,
                           description="Crane pins")
    cosign_pin = _cosign_binary_pin(pins)
    cosign = _regular_tool(
        cosign, "Cosign", cosign_pin["sha256"], cosign_pin["bytes"],
        expected_size=cosign_pin["bytes"],
    )
    crane = _regular_tool(
        crane, "Crane", crane_pins["binary"]["sha256"],
        crane_pins["binary"]["bytes_maximum"],
    )
    candidate_root = Path(candidate_root)
    workflow_ref = (SOURCE_REPOSITORY
                    + "/.github/workflows/release-candidate.yml@refs/tags/"
                    + release_tag)
    gate_ref = (SOURCE_REPOSITORY
                + "/.github/workflows/release-images.yml@refs/tags/"
                + release_tag)
    validate_candidate_bundle(
        candidate_root / "manifest.json", candidate_root,
        expected_purpose="release", expected_source_commit=source_commit,
        expected_tag=release_tag, expected_workflow_ref=workflow_ref,
        expected_gate_workflow_ref=gate_ref,
        expected_producer_run_id=candidate_run_id,
    )
    manifest = read_json(candidate_root / "manifest.json", maximum=1024**2,
                         description="candidate manifest")
    trust = read_json(ROOT / "image/release-trust.json", maximum=1024**2,
                      description="release trust")
    public_key = _trusted_public_key(trust)
    _safe_copy_tree(candidate_root, output_root)
    output_root = Path(output_root)
    try:
        _retain_publisher_tool_evidence(
            tool_evidence, output_root / "publisher-tool-authentication",
            cosign_pins=pins, crane_pins=crane_pins,
        )
    except BaseException:
        shutil.rmtree(output_root, ignore_errors=True)
        raise
    state = output_root.parent / ".publish-state"
    if state.exists() or state.is_symlink():
        shutil.rmtree(output_root, ignore_errors=True)
        raise ValueError("publisher state directory must be new")
    state.mkdir(mode=0o700)
    os.environ["HOME"] = str(state / "home")
    Path(os.environ["HOME"]).mkdir(mode=0o700)
    run_id = int(os.environ["GITHUB_RUN_ID"])
    token = os.environ["GH_TOKEN"].encode()
    staging = {}
    try:
        _run([crane, "auth", "login", "ghcr.io", "-u", os.environ["GITHUB_ACTOR"],
              "--password-stdin"], input_bytes=token, maximum=1024**2)
        del token
        qualification_verifications = {}
        targets = {}
        # Complete every non-secret native, registry and signature gate for both
        # variants before the production repository or signing key is touched.
        for variant in VARIANTS:
            entry = manifest["variants"][variant]
            expected_digest = entry["subject"].split("@", 1)[1]
            for card in CARDS:
                raw, qualification_origin, supplemental = extract_qualification(
                    Path(inputs_root) / variant / card, variant=variant,
                    card=card, subject=entry["subject"],
                    source_commit=source_commit,
                    source_ref="refs/tags/" + release_tag,
                )
                descriptor = entry["evidence"][card]
                retained = read_json(
                    output_root / descriptor["path"], maximum=4 * 1024**2,
                    description=f"retained {card} qualification",
                )
                if (qualification_origin != entry["qualification_origins"][card]
                        or unique_json(raw) != retained):
                    raise ValueError(
                        "publisher qualification origin differs from the candidate"
                    )
                for name, content in supplemental.items():
                    supplemental_descriptor = entry["evidence"][name]
                    retained_path = output_root / supplemental_descriptor["path"]
                    if (digest_path(retained_path) !=
                            supplemental_descriptor["sha256"]
                            or content != retained_path.read_bytes()):
                        raise ValueError(
                            "publisher supplemental evidence differs from the candidate"
                        )
            if _registry_digest(crane, entry["qualification_subject"]) != expected_digest:
                raise ValueError("qualification registry subject changed")
            rows, payload_sha = _verify_signature(
                cosign, public_key, entry["qualification_subject"],
            )
            qualification_repository = entry["qualification_subject"].split("@", 1)[0]
            _require_verified_subject(rows, qualification_repository, expected_digest)
            qualification_verifications[variant] = {
                "subject": entry["qualification_subject"],
                "signature_payload_sha256": payload_sha,
                "verified_signatures": rows,
            }
            tag = entry["repository"] + ":" + release_tag
            current = _registry_digest(crane, tag)
            if current is not None and current != expected_digest:
                raise ValueError("release tag exists with another digest")
            targets[variant] = (entry, tag, expected_digest, current)
        staging, signed = _copy_then_sign_variants(
            cosign, crane, public_key, manifest, output_root, pins,
            trust["public_key_sha256"], run_id,
        )
        for variant in VARIANTS:
            entry = manifest["variants"][variant]
            signature, attestation = signed[variant]
            for name, filename, document in (
                ("cosign_signature", "cosign-signature.json", signature),
                ("cosign_attestation", "cosign-attestation.json", attestation),
            ):
                path = output_root / variant / filename
                sha = _write_json(path, document)
                entry["evidence"][name] = {
                    "path": f"{variant}/{filename}", "sha256": sha,
                }
            for name, filename in (
                ("cosign_signature_bundle", "cosign-signature.bundle.json"),
                ("cosign_attestation_bundle", "cosign-attestation.bundle.json"),
            ):
                path = output_root / variant / filename
                entry["evidence"][name] = {
                    "path": f"{variant}/{filename}",
                    "sha256": digest_path(path),
                }
            (output_root / variant / "entry.json").unlink(missing_ok=True)
        _write_json(output_root / "manifest.json", manifest, replace=True)
        result = validate_bundle(
            output_root / "manifest.json", output_root,
            expected_purpose="release", expected_source_commit=source_commit,
            expected_tag=release_tag, expected_workflow_ref=workflow_ref,
            expected_gate_workflow_ref=gate_ref,
            expected_producer_run_id=candidate_run_id,
        )
        publication_targets = {
            variant: {
                "tag": targets[variant][1],
                "subject": targets[variant][0]["subject"],
                "expected_digest": targets[variant][2],
                "production_staging_tag": staging[variant],
            }
            for variant in sorted(VARIANTS)
        }
        _write_json(output_root / "publication-plan.json", {
            "schema": 1, "kind": "signed-prepublication-plan",
            "release_tag": release_tag,
            "source_commit": source_commit, "publisher_run_id": run_id,
            "publisher_run_attempt": int(os.environ["GITHUB_RUN_ATTEMPT"]),
            "candidate_run_id": candidate_run_id,
            "publication_targets": publication_targets,
            "qualification_verifications": qualification_verifications,
            "foundation_image_qualified": True,
            "os_controls_qualified": False,
            "release_qualified": False,
            "qualification_scope": (
                "Experimental P0 foundation image; OQ-06 OS-wide control "
                "qualification is explicitly deferred"
            ),
        })
        # This signed bundle is persisted and independently downloaded by the
        # workflow before either public release tag is created.  Promotion and
        # its small observed receipt are deliberately a separate step.
        _sign_evidence_manifest(
            cosign, public_key, output_root, source_commit=source_commit,
            release_tag=release_tag,
            subjects={variant: manifest["variants"][variant]["subject"]
                      for variant in sorted(VARIANTS)},
            cosign_pins=pins,
        )
        return result
    except BaseException:
        shutil.rmtree(output_root, ignore_errors=True)
        raise
    finally:
        shutil.rmtree(state, ignore_errors=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate-root", type=Path, required=True)
    parser.add_argument("--inputs-root", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--source-commit", required=True)
    parser.add_argument("--release-tag", required=True)
    parser.add_argument("--candidate-run-id", type=int, required=True)
    parser.add_argument("--cosign", type=Path, required=True)
    parser.add_argument("--crane", type=Path, required=True)
    parser.add_argument("--tool-evidence", type=Path, required=True)
    args = parser.parse_args()
    result = publish(
        args.candidate_root, args.inputs_root, args.output,
        source_commit=args.source_commit, release_tag=args.release_tag,
        candidate_run_id=args.candidate_run_id,
        cosign=args.cosign, crane=args.crane, tool_evidence=args.tool_evidence,
    )
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
