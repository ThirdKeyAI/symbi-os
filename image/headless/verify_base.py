#!/usr/bin/env python3
"""Verify the discovered securecore tag and exact digest on a bounded hosted runner."""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys


EXPECTED_TAG = "ghcr.io/secureblue/securecore-main-hardened:latest"
IMAGE = re.compile(r"ghcr\.io/secureblue/securecore-main-hardened@(sha256:[a-f0-9]{64})")
DISCOVERED = "discovered-awaiting-hosted-signature-verification"
AUTHENTICATED = "signature-verified-awaiting-hosted-compatibility"


def require_candidate_state(config):
    discovery = (config.get("status") == DISCOVERED
                 and config.get("signature_verified") is False
                 and config.get("compatibility_verified") is False
                 and config.get("os_qualified") is False)
    authenticated = (config.get("status") == AUTHENTICATED
                     and config.get("signature_verified") is True
                     and config.get("compatibility_verified") is False
                     and config.get("os_qualified") is False)
    if not (discovery or authenticated):
        raise ValueError("headless base candidate state is incoherent")
    return config["status"]


def load_candidate(root):
    path = root / "image/headless/base-images.json"
    if path.is_symlink() or not path.is_file() or not 0 < path.stat().st_size <= 16384:
        raise ValueError("expected one bounded regular headless base candidate")
    sys.path.insert(0, str(root / "image/toolchain"))
    from reuse import unique_json
    config = unique_json(path.read_bytes())
    variants = config.get("variants")
    if (config.get("schema") != 1 or config.get("profile") != "headless"
            or not isinstance(variants, dict) or set(variants) != {"generic"}):
        raise ValueError("unexpected headless base candidate schema or variants")
    require_candidate_state(config)
    pin = variants["generic"]
    match = IMAGE.fullmatch(pin.get("image", ""))
    if (not match or match[1] == "sha256:" + "0" * 64
            or pin.get("discovery_reference") != EXPECTED_TAG):
        raise ValueError("unexpected securecore candidate")
    key = Path(pin.get("public_key", ""))
    if key.is_absolute() or ".." in key.parts or key.parts[:2] != ("image", "keys"):
        raise ValueError("unexpected securecore verification key path")
    resolved = (root / key).resolve(strict=True)
    if not resolved.is_relative_to(root.resolve() / "image/keys"):
        raise ValueError("securecore verification key escapes image/keys")
    digest = hashlib.sha256(resolved.read_bytes()).hexdigest()
    if digest != pin.get("public_key_sha256"):
        raise ValueError("securecore verification key hash mismatch")
    return config, pin, resolved


def require_signatures(signatures, exact_image):
    repository, digest = exact_image.split("@")
    if not isinstance(signatures, list) or not signatures:
        raise ValueError("no verified securecore signatures")
    for signature in signatures:
        try:
            critical = signature["critical"]
            valid = (critical["type"] == "cosign container image signature"
                     and critical["identity"]["docker-reference"] == repository
                     and critical["image"]["docker-manifest-digest"] == digest)
        except (KeyError, TypeError):
            raise ValueError("malformed verified securecore subject") from None
        if not valid:
            raise ValueError("verified securecore subject differs from the candidate")


def main():
    if (os.geteuid() != 0 or os.environ.get("GITHUB_ACTIONS") != "true"
            or os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted"):
        raise SystemExit("Use the bounded hosted headless-base verifier")
    root = Path.cwd()
    evidence = root / ".cache/headless-base-evidence"
    evidence.mkdir(parents=True, exist_ok=True)
    process = Path("/sys/fs/cgroup") / Path(
        Path("/proc/self/cgroup").read_text().strip().split("::", 1)[1]).relative_to("/")
    group = process.parent
    if process.name != "supervisor" or not group.name.startswith("symbi-headless-base-"):
        raise ValueError("unexpected hosted verifier cgroup")
    limits = {name: (group / name).read_text().strip()
              for name in ("memory.max", "memory.swap.max", "cpu.max", "pids.max")}
    if limits != {"memory.max": "1073741824", "memory.swap.max": "0",
                  "cpu.max": "100000 100000", "pids.max": "128"}:
        raise ValueError("unexpected hosted verifier resource limits")
    result = {"schema": 1, "passed": False, "source_commit": os.environ["GITHUB_SHA"],
              "limits": limits, "signature_verified": False, "os_qualified": False,
              "scope": "Base signature and tag-to-digest binding only; no pull, build, boot or release qualification"}
    try:
        config, pin, key = load_candidate(root)
        result["input_status"] = config["status"]
        sys.path.insert(0, str(root / "image/toolchain"))
        from bootstrap_cosign import bootstrap
        cosign = bootstrap(root, evidence)
        outputs = {}
        for name, reference in (("tag", EXPECTED_TAG), ("digest", pin["image"])):
            completed = subprocess.run(
                [str(cosign), "verify", "--key", str(key), "--output", "json", reference],
                capture_output=True, text=True, check=True, timeout=180)
            if (len(completed.stdout.encode()) > 1024 * 1024
                    or len(completed.stderr.encode()) > 64 * 1024):
                raise ValueError("unexpected securecore verification output")
            signatures = json.loads(completed.stdout)
            require_signatures(signatures, pin["image"])
            path = evidence / f"{name}-signature.json"
            path.write_text(json.dumps(signatures, indent=2) + "\n")
            diagnostic = evidence / f"{name}-verification-stderr.log"
            diagnostic.write_text(completed.stderr)
            outputs[name] = {"reference": reference, "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
                             "signatures": len(signatures),
                             "stderr_sha256": hashlib.sha256(diagnostic.read_bytes()).hexdigest()}
        result.update(passed=True, signature_verified=True, exact_image=pin["image"],
                      discovery_reference=EXPECTED_TAG, verified_outputs=outputs,
                      compatibility_verified=False,
                      promotion_status="signature-verified-awaiting-hosted-compatibility")
    finally:
        final = {name: (group / name).read_text().strip()
                 for name in (*limits, "memory.peak", "memory.events")}
        result["resource_final"] = final
        events = dict(line.split() for line in final["memory.events"].splitlines())
        if any(events.get(name) != "0" for name in ("oom", "oom_kill", "oom_group_kill")):
            result["passed"] = False
            result["signature_verified"] = False
        (evidence / "result.json").write_text(json.dumps(result, indent=2) + "\n")
    if any(final[name] != value for name, value in limits.items()):
        raise ValueError("hosted verifier resource limits changed")
    if result["passed"] is not True:
        raise ValueError("hosted verifier did not complete within its resource contract")


if __name__ == "__main__":
    main()
