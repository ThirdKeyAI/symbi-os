#!/usr/bin/env python3
"""Build an exact upstream CLI in the hosted resource unit, then run its tests."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

from bootstrap_cosign import bootstrap
from artifact import retain_compiled_tool


EXPECTED_CGROUP_LIMITS = {
    "memory.max": "4294967296",
    "memory.swap.max": "0",
    "cpu.max": "200000 100000",
    "pids.max": "256",
}


def require_build_profile(config):
    if config.get("schema") != 1 or config.get("profile") != "dev":
        raise RuntimeError("BlueBuild configuration must use schema 1 and profile dev")


def require_cgroup_limits(limits):
    if limits != EXPECTED_CGROUP_LIMITS:
        raise RuntimeError(
            f"Hosted cgroup limits do not match the reviewed limits: {limits!r}"
        )


def require_source_state(actual_revision, expected_revision, status):
    if actual_revision != expected_revision:
        raise RuntimeError(
            f"BlueBuild source revision mismatch: expected {expected_revision}, "
            f"found {actual_revision}"
        )
    if status:
        raise RuntimeError("BlueBuild source checkout is dirty")


def require_patch_path(root, value):
    relative = Path(value)
    if relative.is_absolute() or ".." in relative.parts:
        raise RuntimeError("Downstream patch must use a repository-relative path")
    repository = Path(root).resolve(strict=True)
    patch_root = repository / "image/toolchain/patches"
    artifact_path = repository / relative
    artifact = artifact_path.resolve(strict=True)
    if (patch_root.resolve(strict=True) != patch_root
            or artifact != artifact_path
            or not artifact.is_relative_to(patch_root)):
        raise RuntimeError("Downstream patch must be inside the reviewed patch directory")
    return artifact


def require_digest(actual, expected, label):
    if actual != expected:
        raise RuntimeError(f"{label} hash mismatch")


def require_unchanged_lock(original, current, phase):
    if current != original:
        raise RuntimeError(f"Cargo.lock changed during {phase}")


def main():
    if os.environ.get("GITHUB_ACTIONS") != "true" or os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted":
        raise SystemExit("Refusing local compilation")
    root = Path.cwd()
    evidence = root / ".cache/image-tool-evidence"
    evidence.mkdir(parents=True, exist_ok=True)
    config = json.loads((root / "image/toolchain/bluebuild.json").read_text())
    require_build_profile(config)
    cgroup = Path("/sys/fs/cgroup") / Path(Path("/proc/self/cgroup").read_text().strip().split("::", 1)[1]).relative_to("/")
    limits = {name: (cgroup / name).read_text().strip() for name in
              ("memory.max", "memory.swap.max", "cpu.max", "pids.max")}
    (evidence / "cgroup-limits.json").write_text(json.dumps(limits, indent=2) + "\n")
    require_cgroup_limits(limits)
    try:
        run_build(root, evidence)
    finally:
        final = {name: (cgroup / name).read_text().strip() for name in
                 ("memory.max", "memory.swap.max", "cpu.max", "pids.max", "memory.peak",
                  "memory.events", "cpu.stat")}
        (evidence / "cgroup-final.json").write_text(json.dumps(final, indent=2) + "\n")
        if any(final[name] != value for name, value in limits.items()):
            raise RuntimeError("Hosted cgroup limits changed during the run")


def run_build(root, evidence):
    config = json.loads((root / "image/toolchain/bluebuild.json").read_text())
    require_build_profile(config)
    cosign = bootstrap(root, evidence)
    os.environ["PATH"] = str(cosign.parent) + os.pathsep + os.environ["PATH"]
    source = root / ".cache/bluebuild-source"

    def output(*command):
        return subprocess.check_output(command, cwd=source, text=True).strip()

    require_source_state(
        output("git", "rev-parse", "HEAD"),
        config["revision"],
        output("git", "status", "--porcelain", "--untracked-files=all"),
    )
    lock = (source / "Cargo.lock").read_bytes()
    record = {"source_revision": config["revision"], "source_clean_before_build": True,
              "cargo_lock_sha256": hashlib.sha256(lock).hexdigest(), "rust": config["rust"],
              "features": config["features"], "profile": config["profile"], "build_passed": False,
              "cli_acceptance_passed": False, "upstream_unit_tests_passed": False}
    record["license_sha256"] = hashlib.sha256((source / "LICENSE").read_bytes()).hexdigest()
    path = evidence / "source-build.json"
    record["patches"] = []
    for patch in config.get("patches", []):
        artifact = require_patch_path(root, patch["path"])
        digest = hashlib.sha256(artifact.read_bytes()).hexdigest()
        require_digest(digest, patch["sha256"], "Downstream patch")
        subprocess.run(["git", "apply", "--check", str(artifact)], cwd=source, check=True)
        subprocess.run(["git", "apply", str(artifact)], cwd=source, check=True)
        record["patches"].append({"path": patch["path"], "sha256": digest})
    subprocess.run(["git", "add", "--intent-to-add", "src/commands/validate"], cwd=source, check=True)
    subprocess.run(["git", "diff", "--check"], cwd=source, check=True)
    diff = subprocess.check_output(["git", "diff", "--binary", "--no-ext-diff"], cwd=source)
    (evidence / "applied-source.patch").write_bytes(diff)
    record["applied_diff_sha256"] = hashlib.sha256(diff).hexdigest()
    path.write_text(json.dumps(record, indent=2) + "\n")
    subprocess.run(["rustup", "toolchain", "install", config["rust"], "--profile", "minimal", "--no-self-update"], check=True)
    record["rustc"] = output("rustc", "+" + config["rust"], "--version", "--verbose")
    command = ["cargo", "+" + config["rust"], "build", "--locked", "--bin", "bluebuild",
               "--no-default-features", "--features", ",".join(config["features"])]
    record["command"] = command
    path.write_text(json.dumps(record, indent=2) + "\n")
    subprocess.run(command, cwd=source, check=True)
    require_unchanged_lock(lock, (source / "Cargo.lock").read_bytes(), "build")
    record["build_passed"] = True
    path.write_text(json.dumps(record, indent=2) + "\n")
    binary = root / ".cache/bluebuild-target/debug/bluebuild"
    # Preserve the compiled executable before later acceptance. Its immutable
    # manifest deliberately carries no CLI, upstream-suite or OS qualification.
    payload = root / ".cache/image-tool-payload"
    manifest = retain_compiled_tool(binary, source / "LICENSE", root / "image/toolchain/bluebuild.json",
                                    record, os.environ["GITHUB_SHA"], payload)
    (evidence / "compiled-manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    record["compiled_manifest_sha256"] = hashlib.sha256((payload / "manifest.json").read_bytes()).hexdigest()
    path.write_text(json.dumps(record, indent=2) + "\n")
    env = dict(os.environ, BLUEBUILD_REVISION=config["revision"])
    subprocess.run([sys.executable, "image/toolchain/qualify.py", "--binary", str(binary),
                    "--root", str(root), "--evidence", str(evidence)], env=env, check=True)
    record["cli_acceptance_passed"] = True
    path.write_text(json.dumps(record, indent=2) + "\n")
    test_command = ["cargo", "+" + config["rust"], "test", "--workspace", "--locked",
                    "--no-default-features", "--features", ",".join(config["features"])]
    record["test_command"] = test_command
    path.write_text(json.dumps(record, indent=2) + "\n")
    test_env = dict(os.environ, CARGO_PROFILE_TEST_DEBUG="0", CARGO_PROFILE_TEST_INCREMENTAL="false",
                    CARGO_PROFILE_TEST_CODEGEN_UNITS="1")
    subprocess.run(test_command, cwd=source, env=test_env, check=True)
    require_unchanged_lock(lock, (source / "Cargo.lock").read_bytes(), "tests")
    record["upstream_unit_tests_passed"] = True
    path.write_text(json.dumps(record, indent=2) + "\n")


if __name__ == "__main__":
    main()
