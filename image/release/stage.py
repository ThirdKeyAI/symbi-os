#!/usr/bin/env python3
"""Protected pre-qualification signing for exact tagged image subjects."""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat

from image.release.contract import (
    QUALIFICATION_REPOSITORIES,
    digest_path,
    read_json,
    validate_cosign_signature_bundle,
)
from image.release.producer import VARIANTS, extract_image
from image.release.publish import (_regular_tool, _require_hosted_environment,
                                   _require_verified_subject,
                                   _cosign_binary_pin, _run,
                                   _trusted_public_key, _upload_layout,
                                   _verify_signature, _write_json, LEGACY_FLAGS)


ROOT = Path(__file__).resolve().parents[2]
TOOL_EVIDENCE_FILES = {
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


def _archive_tool_evidence(directory):
    supplied = Path(directory)
    root = supplied.resolve(strict=True)
    if root != supplied.absolute() or not root.is_dir():
        raise ValueError("tool evidence directory must be canonical")
    files = []
    total = 0
    observed = set()
    for path in sorted(root.rglob("*")):
        info = path.lstat()
        if stat.S_ISDIR(info.st_mode):
            continue
        relative = path.relative_to(root).as_posix()
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                or path.is_symlink() or relative not in TOOL_EVIDENCE_FILES
                or not 0 < info.st_size <= 1024**2):
            raise ValueError("stage tool evidence contains an unexpected file")
        raw = path.read_bytes()
        total += len(raw)
        if total > 4 * 1024**2:
            raise ValueError("stage tool evidence exceeds its bound")
        observed.add(relative)
        files.append({
            "path": relative, "bytes": len(raw),
            "sha256": hashlib.sha256(raw).hexdigest(),
            "content_base64": base64.b64encode(raw).decode(),
        })
    if observed != TOOL_EVIDENCE_FILES:
        raise ValueError("complete stage tool authentication evidence is required")
    return {"schema": 1, "kind": "stage-tool-authentication-archive",
            "files": files}


def stage(inputs_root, output, *, source_commit, release_tag, cosign, crane,
          tool_evidence):
    if (not re.fullmatch(r"[a-f0-9]{40}", source_commit)
            or not re.fullmatch(r"v[0-9][0-9A-Za-z._-]{0,63}", release_tag)):
        raise ValueError("exact tagged source required for protected staging")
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
    output = Path(output)
    if output.exists() or output.is_symlink():
        raise ValueError("staging evidence output must be new")
    output.mkdir(mode=0o700, parents=True)
    state = output.parent / ".stage-state"
    if state.exists() or state.is_symlink():
        output.rmdir()
        raise ValueError("staging state must be new")
    state.mkdir(mode=0o700)
    os.environ["HOME"] = str(state / "home")
    Path(os.environ["HOME"]).mkdir(mode=0o700)
    trust = read_json(ROOT / "image/release-trust.json", maximum=1024**2,
                      description="release trust")
    bases = read_json(ROOT / "image/base-images.json", maximum=1024**2,
                      description="base image pins")
    public_key = _trusted_public_key(trust)
    tool_evidence = Path(tool_evidence)
    cosign_auth = read_json(
        tool_evidence / "cosign-bootstrap/verification.json",
        maximum=1024**2, description="Cosign authentication evidence",
    )
    crane_auth = read_json(
        tool_evidence / "crane-bootstrap/verification.json",
        maximum=1024**2, description="Crane authentication evidence",
    )
    cosign_auth_sha = _write_json(
        output / "stage-cosign-authentication.json", cosign_auth,
    )
    crane_auth_sha = _write_json(
        output / "stage-crane-authentication.json", crane_auth,
    )
    tool_archive_sha = _write_json(
        output / "stage-tool-authentication.json",
        _archive_tool_evidence(tool_evidence),
    )
    run_id = int(os.environ["GITHUB_RUN_ID"])
    token = os.environ["GH_TOKEN"].encode()
    records = {}
    try:
        _run([crane, "auth", "login", "ghcr.io", "-u",
              os.environ["GITHUB_ACTOR"], "--password-stdin"],
             input_bytes=token, maximum=1024**2)
        del token
        for variant in VARIANTS:
            _, origin, layout, _ = extract_image(
                Path(inputs_root) / variant / "image", state / variant,
                variant=variant, source_commit=source_commit,
                source_ref="refs/tags/" + release_tag,
                base=bases["variants"][variant]["image"],
            )
            repository = QUALIFICATION_REPOSITORIES[variant]
            subject = repository + "@" + origin["archive"]["manifest_digest"]
            staging_tag = _upload_layout(
                crane, layout, repository, origin["archive"]["manifest_digest"],
                run_id,
            )
            bundle = output / f"{variant}-signature.bundle.json"
            _regular_tool(
                cosign, "Cosign", cosign_pin["sha256"], cosign_pin["bytes"],
                expected_size=cosign_pin["bytes"],
            )
            _run([
                cosign, "sign", "--yes", "--key", "env://COSIGN_PRIVATE_KEY",
                "--bundle", bundle, subject, *LEGACY_FLAGS,
            ], timeout=900, signing_secret=True)
            validate_cosign_signature_bundle(read_json(
                bundle, maximum=4 * 1024**2,
                description="qualification signature bundle",
            ))
            signatures, _ = _verify_signature(
                cosign, public_key, subject,
            )
            _require_verified_subject(
                signatures, repository, origin["archive"]["manifest_digest"],
            )
            records[variant] = {
                "qualification_subject": subject,
                "staging_tag": staging_tag, "image_origin": origin,
                "signature_bundle_sha256": digest_path(bundle),
            }
            shutil.rmtree(state / variant)
        receipt = {
            "schema": 1, "purpose": "native-release-qualification",
            "release_tag": release_tag, "source_commit": source_commit,
            "workflow_ref": (
                "https://github.com/ThirdKeyAI/symbi-os/.github/workflows/"
                f"release-stage.yml@refs/tags/{release_tag}"
            ),
            "producer_run_id": run_id,
            "tool": {"name": "cosign", "version": pins["version"],
                     "source_revision": pins["source_revision"]},
            "tool_authentication": {
                "cosign_sha256": cosign_auth_sha,
                "crane_sha256": crane_auth_sha,
                "archive_sha256": tool_archive_sha,
            },
            "variants": records,
        }
        _write_json(output / "staging-receipt.json", receipt)
        return receipt
    except BaseException:
        shutil.rmtree(output, ignore_errors=True)
        raise
    finally:
        shutil.rmtree(state, ignore_errors=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inputs-root", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--source-commit", required=True)
    parser.add_argument("--release-tag", required=True)
    parser.add_argument("--cosign", type=Path, required=True)
    parser.add_argument("--crane", type=Path, required=True)
    parser.add_argument("--tool-evidence", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(stage(
        args.inputs_root, args.output, source_commit=args.source_commit,
        release_tag=args.release_tag, cosign=args.cosign, crane=args.crane,
        tool_evidence=args.tool_evidence,
    ), indent=2))


if __name__ == "__main__":
    main()
