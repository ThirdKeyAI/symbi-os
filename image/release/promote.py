#!/usr/bin/env python3
"""Verify durable signed evidence, promote immutable tags, and sign a receipt."""
import argparse
import json
import os
from pathlib import Path
import re
import shutil
import stat
import tarfile

from image.release.contract import (
    SOURCE_REPOSITORY,
    digest_path,
    read_json,
    validate_bundle,
)
from image.release.producer import VARIANTS
from image.release.publish import (
    LEGACY_BLOB_FLAGS,
    _cosign_binary_pin,
    _registry_digest,
    _regular_tool,
    _require_hosted_environment,
    _require_verified_subject,
    _run,
    _trusted_public_key,
    _verified_attestation,
    _verify_signature,
    _write_json,
)


ROOT = Path(__file__).resolve().parents[2]
PROMOTION_ORDER = ("nvidia", "generic")
QUALIFICATION_SCOPE = (
    "Experimental P0 foundation image; OQ-06 OS-wide control qualification "
    "is explicitly deferred"
)


def _canonical_root(root):
    supplied = Path(root)
    try:
        info = supplied.lstat()
        root = supplied.resolve(strict=True)
    except OSError as error:
        raise ValueError("prepublication evidence is missing") from error
    if (not stat.S_ISDIR(info.st_mode) or supplied.is_symlink()
            or root != supplied.absolute()):
        raise ValueError("prepublication evidence root must be canonical")
    return root


def _extract_prepublication(archive, output, expected_sha256):
    supplied = Path(archive)
    try:
        info = supplied.lstat()
        archive = supplied.resolve(strict=True)
    except OSError as error:
        raise ValueError("durable prepublication archive is missing") from error
    if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
            or supplied.is_symlink() or archive != supplied.absolute()
            or not 0 < info.st_size <= 256 * 1024**2
            or digest_path(archive) != expected_sha256):
        raise ValueError("durable prepublication archive changed")
    output = Path(output)
    if output.exists() or output.is_symlink():
        raise ValueError("promotion evidence output must be new")
    output.mkdir(mode=0o700, parents=True)
    seen = set()
    total = 0
    try:
        with tarfile.open(archive, "r|gz") as bundle:
            count = 0
            for member in bundle:
                count += 1
                if count > 4096:
                    raise ValueError("prepublication archive has too many members")
                name = member.name.removeprefix("./")
                if name in ("", ".") and member.isdir():
                    continue
                relative = Path(name)
                if (not name or "\\" in name or relative.is_absolute()
                        or ".." in relative.parts or relative.parts[0] in ("", ".")
                        or name in seen):
                    raise ValueError("unsafe prepublication archive member")
                seen.add(name)
                target = output / relative
                if member.isdir():
                    target.mkdir(mode=0o700, parents=True, exist_ok=True)
                    continue
                if not member.isreg() or member.size < 0:
                    raise ValueError("prepublication archive contains a special member")
                total += member.size
                if total > 256 * 1024**2:
                    raise ValueError("prepublication archive exceeds its size bound")
                target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                source = bundle.extractfile(member)
                if source is None:
                    raise ValueError("prepublication archive member is unreadable")
                descriptor = os.open(
                    target, os.O_WRONLY | os.O_CREAT | os.O_EXCL
                    | getattr(os, "O_NOFOLLOW", 0), 0o600,
                )
                with source, os.fdopen(descriptor, "wb") as destination:
                    shutil.copyfileobj(source, destination, length=1024 * 1024)
                    destination.flush()
                    os.fsync(destination.fileno())
                if target.stat().st_size != member.size:
                    raise ValueError("prepublication archive member was truncated")
            if count == 0:
                raise ValueError("prepublication archive is empty")
        return output.resolve(strict=True)
    except BaseException:
        shutil.rmtree(output, ignore_errors=True)
        raise


def _manifested_files(root):
    excluded = {
        root / "evidence-manifest.json",
        root / "evidence-manifest.bundle.json",
    }
    files = []
    total = 0
    for path in sorted(root.rglob("*")):
        info = path.lstat()
        if stat.S_ISDIR(info.st_mode):
            continue
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                or path.is_symlink()):
            raise ValueError("prepublication evidence contains a link or special file")
        if path in excluded:
            continue
        total += info.st_size
        if total > 256 * 1024**2:
            raise ValueError("prepublication evidence exceeds its size bound")
        files.append({
            "path": path.relative_to(root).as_posix(),
            "bytes": info.st_size,
            "sha256": digest_path(path),
        })
    return files


def _validate_evidence_manifest(cosign, public_key, root, *, source_commit,
                                release_tag, subjects):
    document = read_json(
        root / "evidence-manifest.json", maximum=4 * 1024**2,
        description="signed prepublication evidence manifest",
    )
    expected_fields = {
        "schema", "kind", "source_commit", "release_tag", "subjects", "files",
    }
    if (set(document) != expected_fields or document.get("schema") != 1
            or document.get("kind") != "signed-release-evidence-manifest"
            or document.get("source_commit") != source_commit
            or document.get("release_tag") != release_tag
            or document.get("subjects") != subjects
            or document.get("files") != _manifested_files(root)):
        raise ValueError("signed prepublication evidence manifest changed")
    bundle = root / "evidence-manifest.bundle.json"
    try:
        info = bundle.lstat()
    except OSError as error:
        raise ValueError("signed prepublication evidence bundle is missing") from error
    if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
            or bundle.is_symlink() or not 0 < info.st_size <= 8 * 1024**2):
        raise ValueError("signed prepublication evidence bundle is unsafe")
    _run([
        cosign, "verify-blob", "--key", public_key,
        "--bundle", bundle, root / "evidence-manifest.json",
    ], timeout=300)
    return document


def _validate_plan(root, manifest, *, source_commit, release_tag,
                   candidate_run_id, publisher_run_id, publisher_run_attempt):
    plan = read_json(
        root / "publication-plan.json", maximum=4 * 1024**2,
        description="signed prepublication plan",
    )
    expected_fields = {
        "schema", "kind", "release_tag", "source_commit", "publisher_run_id",
        "publisher_run_attempt", "candidate_run_id", "publication_targets",
        "qualification_verifications",
        "foundation_image_qualified", "os_controls_qualified",
        "release_qualified", "qualification_scope",
    }
    if (set(plan) != expected_fields or plan.get("schema") != 1
            or plan.get("kind") != "signed-prepublication-plan"
            or plan.get("release_tag") != release_tag
            or plan.get("source_commit") != source_commit
            or plan.get("publisher_run_id") != publisher_run_id
            or plan.get("publisher_run_attempt") != publisher_run_attempt
            or plan.get("candidate_run_id") != candidate_run_id
            or plan.get("foundation_image_qualified") is not True
            or plan.get("os_controls_qualified") is not False
            or plan.get("release_qualified") is not False
            or plan.get("qualification_scope") != QUALIFICATION_SCOPE):
        raise ValueError("signed prepublication plan identity changed")
    targets = plan.get("publication_targets")
    verifications = plan.get("qualification_verifications")
    if (not isinstance(targets, dict) or set(targets) != set(VARIANTS)
            or not isinstance(verifications, dict)
            or set(verifications) != set(VARIANTS)):
        raise ValueError("signed prepublication plan must cover both variants")
    for variant in VARIANTS:
        entry = manifest["variants"][variant]
        repository, expected_digest = entry["subject"].split("@", 1)
        expected_target = {
            "tag": f"{repository}:{release_tag}",
            "subject": entry["subject"],
            "expected_digest": expected_digest,
            "production_staging_tag": (
                f"{repository}:release-candidate-{publisher_run_id}"
            ),
        }
        if targets[variant] != expected_target:
            raise ValueError("signed publication target changed")
        verification = verifications[variant]
        if (not isinstance(verification, dict)
                or set(verification) != {
                    "subject", "signature_payload_sha256", "verified_signatures",
                }
                or verification.get("subject") != entry["qualification_subject"]
                or not re.fullmatch(
                    r"[a-f0-9]{64}",
                    verification.get("signature_payload_sha256", ""),
                )
                or verification.get("signature_payload_sha256") == "0" * 64):
            raise ValueError("qualification verification record changed")
        qualification_repository, qualification_digest = (
            entry["qualification_subject"].split("@", 1)
        )
        _require_verified_subject(
            verification["verified_signatures"], qualification_repository,
            qualification_digest,
        )
    return plan


def validate_prepublication(root, *, source_commit, release_tag,
                            candidate_run_id, publisher_run_id,
                            publisher_run_attempt, cosign, public_key):
    root = _canonical_root(root)
    if ((root / "publication.json").exists()
            or (root / "publication.bundle.json").exists()):
        raise ValueError("prepublication evidence already contains a publication receipt")
    workflow_ref = (
        SOURCE_REPOSITORY
        + "/.github/workflows/release-candidate.yml@refs/tags/"
        + release_tag
    )
    gate_ref = (
        SOURCE_REPOSITORY
        + "/.github/workflows/release-images.yml@refs/tags/"
        + release_tag
    )
    validate_bundle(
        root / "manifest.json", root,
        expected_purpose="release", expected_source_commit=source_commit,
        expected_tag=release_tag, expected_workflow_ref=workflow_ref,
        expected_gate_workflow_ref=gate_ref,
        expected_producer_run_id=candidate_run_id,
    )
    manifest = read_json(
        root / "manifest.json", maximum=1024**2,
        description="release manifest",
    )
    subjects = {
        variant: manifest["variants"][variant]["subject"]
        for variant in sorted(VARIANTS)
    }
    evidence_manifest = _validate_evidence_manifest(
        cosign, public_key, root, source_commit=source_commit,
        release_tag=release_tag, subjects=subjects,
    )
    plan = _validate_plan(
        root, manifest, source_commit=source_commit, release_tag=release_tag,
        candidate_run_id=candidate_run_id, publisher_run_id=publisher_run_id,
        publisher_run_attempt=publisher_run_attempt,
    )
    return root, manifest, plan, evidence_manifest


def _verify_live_subjects(cosign, crane, public_key, root, manifest, plan):
    for variant in VARIANTS:
        entry = manifest["variants"][variant]
        target = plan["publication_targets"][variant]
        expected_digest = target["expected_digest"]
        if (_registry_digest(crane, entry["subject"]) != expected_digest
                or _registry_digest(
                    crane, target["production_staging_tag"],
                ) != expected_digest):
            raise ValueError("signed production subject changed before promotion")
        rows, _payload_sha = _verify_signature(cosign, public_key, entry["subject"])
        _require_verified_subject(rows, entry["repository"], expected_digest)
        provenance = read_json(
            root / entry["evidence"]["provenance"]["path"],
            maximum=4 * 1024**2, description="release provenance",
        )
        statement = _verified_attestation(
            cosign, public_key, entry["subject"], provenance,
        )
        if statement.get("subject") != provenance.get("subject"):
            raise ValueError("live provenance attestation subject changed")


def _promote_tags(crane, plan):
    # Check all destinations before creating either tag.  A partial network
    # failure can still leave the first tag behind; reruns accept only the same
    # digest and finish the remaining copy.
    for variant in VARIANTS:
        target = plan["publication_targets"][variant]
        current = _registry_digest(crane, target["tag"])
        if current is not None and current != target["expected_digest"]:
            raise ValueError("release tag exists with another digest")
    observed = {}
    for variant in PROMOTION_ORDER:
        target = plan["publication_targets"][variant]
        current = _registry_digest(crane, target["tag"])
        if current is None:
            _run([
                # Copy from the immutable digest subject.  The run-scoped
                # staging tag is validated above, but it is still a mutable
                # name and must never be the source of the final publication.
                crane, "copy", target["subject"], target["tag"],
            ], timeout=1800)
            current = _registry_digest(crane, target["tag"])
        if current != target["expected_digest"]:
            raise ValueError("promoted release tag differs from the signed plan")
        observed[variant] = {
            "tag": target["tag"], "subject": target["subject"],
            "digest": current,
        }
    return {variant: observed[variant] for variant in sorted(observed)}


def promote(prepublication_archive, output_root, *, source_commit, release_tag,
            candidate_run_id,
            prepublication_asset, prepublication_sha256, cosign, crane):
    if (not re.fullmatch(r"[a-f0-9]{40}", source_commit)
            or not re.fullmatch(r"v[0-9][0-9A-Za-z._-]{0,63}", release_tag)
            or type(candidate_run_id) is not int or candidate_run_id <= 0
            or not re.fullmatch(r"[a-f0-9]{64}", prepublication_sha256)
            or prepublication_sha256 == "0" * 64):
        raise ValueError("exact promotion identity and durable asset digest required")
    _require_hosted_environment(source_commit, release_tag)
    publisher_run_id = int(os.environ["GITHUB_RUN_ID"])
    publisher_run_attempt = int(os.environ["GITHUB_RUN_ATTEMPT"])
    expected_asset = (
        "symbi-os-prepublication-evidence-"
        f"{publisher_run_id}-{publisher_run_attempt}.tar.gz"
    )
    if prepublication_asset != expected_asset:
        raise ValueError("prepublication asset does not bind the current run attempt")
    cosign_pins = read_json(
        ROOT / "image/toolchain/cosign.json", maximum=1024**2,
        description="Cosign pins",
    )
    crane_pins = read_json(
        ROOT / "image/toolchain/crane.json", maximum=1024**2,
        description="Crane pins",
    )
    cosign_pin = _cosign_binary_pin(cosign_pins)
    cosign = _regular_tool(
        cosign, "Cosign", cosign_pin["sha256"], cosign_pin["bytes"],
        expected_size=cosign_pin["bytes"],
    )
    crane = _regular_tool(
        crane, "Crane", crane_pins["binary"]["sha256"],
        crane_pins["binary"]["bytes_maximum"],
    )
    trust = read_json(
        ROOT / "image/release-trust.json", maximum=1024**2,
        description="release trust",
    )
    public_key = _trusted_public_key(trust)
    root = _extract_prepublication(
        prepublication_archive, output_root, prepublication_sha256,
    )
    try:
        root, manifest, plan, evidence_manifest = validate_prepublication(
            root, source_commit=source_commit, release_tag=release_tag,
            candidate_run_id=candidate_run_id, publisher_run_id=publisher_run_id,
            publisher_run_attempt=publisher_run_attempt,
            cosign=cosign, public_key=public_key,
        )
    except BaseException:
        shutil.rmtree(root, ignore_errors=True)
        raise
    state = root.parent / ".promotion-state"
    if state.exists() or state.is_symlink():
        raise ValueError("promotion state directory must be new")
    state.mkdir(mode=0o700)
    previous_home = os.environ.get("HOME")
    os.environ["HOME"] = str(state / "home")
    Path(os.environ["HOME"]).mkdir(mode=0o700)
    token = os.environ["GH_TOKEN"].encode()
    try:
        _run([
            crane, "auth", "login", "ghcr.io", "-u", os.environ["GITHUB_ACTOR"],
            "--password-stdin",
        ], input_bytes=token, maximum=1024**2)
        token = b""
        _verify_live_subjects(cosign, crane, public_key, root, manifest, plan)
        observed = _promote_tags(crane, plan)
        receipt = {
            "schema": 1, "kind": "immutable-image-publication",
            "release_tag": release_tag, "source_commit": source_commit,
            "publisher_run_id": publisher_run_id,
            "publisher_run_attempt": publisher_run_attempt,
            "candidate_run_id": candidate_run_id,
            "prepublication_asset": prepublication_asset,
            "prepublication_checksum_asset": prepublication_asset + ".sha256",
            "publication_receipt_asset": (
                f"publication-{publisher_run_id}-{publisher_run_attempt}.json"
            ),
            "publication_bundle_asset": (
                f"publication-{publisher_run_id}-{publisher_run_attempt}.bundle.json"
            ),
            "prepublication_sha256": prepublication_sha256,
            "prepublication_manifest_sha256": digest_path(
                root / "evidence-manifest.json"
            ),
            "publication_plan_sha256": digest_path(root / "publication-plan.json"),
            "observed_tags": observed,
            "foundation_image_qualified": True,
            "os_controls_qualified": False,
            "release_qualified": False,
            "qualification_scope": QUALIFICATION_SCOPE,
        }
        receipt_path = root / "publication.json"
        bundle_path = root / "publication.bundle.json"
        _write_json(receipt_path, receipt)
        # Rehash immediately before the second and final secret-bearing action.
        _regular_tool(
            cosign, "Cosign", cosign_pin["sha256"], cosign_pin["bytes"],
            expected_size=cosign_pin["bytes"],
        )
        _run([
            cosign, "sign-blob", "--yes", "--key", "env://COSIGN_PRIVATE_KEY",
            "--bundle", bundle_path, receipt_path, *LEGACY_BLOB_FLAGS,
        ], timeout=900, signing_secret=True)
        _run([
            cosign, "verify-blob", "--key", public_key,
            "--bundle", bundle_path, receipt_path,
        ], timeout=300)
        info = bundle_path.lstat()
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                or bundle_path.is_symlink()
                or not 0 < info.st_size <= 8 * 1024**2):
            raise ValueError("Cosign did not produce a bounded publication bundle")
        # Keep this binding explicit in the returned result as well as the file.
        if evidence_manifest["subjects"] != {
                variant: manifest["variants"][variant]["subject"]
                for variant in sorted(VARIANTS)}:
            raise ValueError("prepublication subject binding changed")
        return receipt
    finally:
        token = b""
        if previous_home is None:
            os.environ.pop("HOME", None)
        else:
            os.environ["HOME"] = previous_home
        shutil.rmtree(state, ignore_errors=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--prepublication-archive", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--source-commit", required=True)
    parser.add_argument("--release-tag", required=True)
    parser.add_argument("--candidate-run-id", type=int, required=True)
    parser.add_argument("--prepublication-asset", required=True)
    parser.add_argument("--prepublication-sha256", required=True)
    parser.add_argument("--cosign", type=Path, required=True)
    parser.add_argument("--crane", type=Path, required=True)
    args = parser.parse_args()
    result = promote(
        args.prepublication_archive, args.output, source_commit=args.source_commit,
        release_tag=args.release_tag, candidate_run_id=args.candidate_run_id,
        prepublication_asset=args.prepublication_asset,
        prepublication_sha256=args.prepublication_sha256,
        cosign=args.cosign, crane=args.crane,
    )
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
