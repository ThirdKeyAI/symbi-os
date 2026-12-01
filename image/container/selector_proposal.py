"""Prepare reviewable container selectors on a bounded hosted runner.

The producer artifacts are too large for a maintainer workstation.  This
module authenticates one successful same-repository producer, streams its
exact artifact on a hosted runner, and emits only a small selector proposal.
It never updates a committed selector and never asserts qualification.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat

from image.container import native_fixture_inputs, native_image_inputs
from image.variants import (
    require_variant,
    runtime_artifact_name,
    runtime_image_lock_path,
)


REPOSITORY = {"id": 1472078858, "full_name": "ThirdKeyAI/symbi-os"}
KINDS = {
    "native-fixture": {
        "artifact": native_fixture_inputs.ARTIFACT_NAME,
        "maximum": native_fixture_inputs.MAX_ARTIFACT_BYTES,
        "workflow": native_fixture_inputs.PRODUCER_WORKFLOW,
        "lock": "image/container/native-fixture-image.lock.json",
    },
    "runtime-image": {
        "artifact": native_image_inputs.ARTIFACT_NAME,
        "maximum": native_image_inputs.MAX_ARTIFACT_BYTES,
        "workflow": native_image_inputs.PRODUCER_WORKFLOW,
        "lock": "image/container/fedora-runtime-image.lock.json",
    },
}
RECEIPT_SCOPE = (
    "Hosted review proposal for exact producer bytes; no containment, OS, "
    "signature or release qualification"
)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def exact_hash(value, length=64):
    return (isinstance(value, str)
            and re.fullmatch(r"[a-f0-9]{" + str(length) + r"}", value) is not None)


def unique_json_bytes(raw):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            require(key not in result, "duplicate hosted JSON key")
            result[key] = value
        return result

    value = json.loads(
        raw, object_pairs_hook=unique,
        parse_constant=lambda value: (_ for _ in ()).throw(
            ValueError("noncanonical hosted JSON number")),
    )
    require(isinstance(value, dict), "hosted JSON must be an object")
    return value


def unique_json(path):
    return unique_json_bytes(Path(path).read_bytes())


def _spec(kind, variant):
    require(kind in KINDS, "unknown container selector kind")
    variant = require_variant(variant)
    require(kind != "native-fixture" or variant == "generic",
            "native fixture selector does not support the NVIDIA route")
    spec = dict(KINDS[kind])
    if kind == "runtime-image":
        spec["artifact"] = runtime_artifact_name(variant)
        spec["lock"] = str(runtime_image_lock_path(Path("."), variant))
    return spec


def validate_pending(root, kind, variant):
    root = Path(root).resolve()
    variant = require_variant(variant)
    spec = _spec(kind, variant)
    selection = unique_json(root / spec["lock"])
    if kind == "runtime-image":
        require(selection.get("variant") == variant,
                "runtime-image selector belongs to another variant")
        status = native_image_inputs.validate_candidate_selection(
            selection,
            native_image_inputs.current_source_image_binding(root, variant))
        require(status == {
            "ready": False, "blocker": "pending-container-runtime-image"},
                "runtime-image selector is not the reviewed pending slot")
    else:
        status = native_fixture_inputs.validate_selection(
            selection, native_fixture_inputs.load_fixture_pin(root))
        require(selection.get("state") == "pending" and status["ready"] is False,
                "native-fixture selector is not the reviewed pending slot")
    return selection


def validate_run(run, kind, run_id, expected_branch, variant):
    spec = _spec(kind, variant)
    repository = run.get("repository") if isinstance(run, dict) else None
    head_repository = run.get("head_repository") if isinstance(run, dict) else None
    require(type(run_id) is int and run_id > 0
            and isinstance(expected_branch, str) and expected_branch
            and not any(character.isspace() for character in expected_branch),
            "selector producer request is malformed")
    require(isinstance(repository, dict) and isinstance(head_repository, dict)
            and run.get("id") == run_id
            and type(run.get("run_attempt")) is int and run["run_attempt"] > 0
            and run.get("event") == "workflow_dispatch"
            and run.get("path") == spec["workflow"]
            and type(run.get("workflow_id")) is int and run["workflow_id"] > 0
            and exact_hash(run.get("head_sha"), 40)
            and run.get("head_branch") == expected_branch
            and run.get("status") == "completed"
            and run.get("conclusion") == "success"
            and repository.get("id") == REPOSITORY["id"]
            and repository.get("full_name") == REPOSITORY["full_name"]
            and head_repository.get("id") == REPOSITORY["id"]
            and head_repository.get("full_name") == REPOSITORY["full_name"],
            "selector producer is not an exact same-branch success")
    return run


def select_artifact(artifacts_record, run, kind, variant):
    spec = _spec(kind, variant)
    artifacts = (artifacts_record.get("artifacts")
                 if isinstance(artifacts_record, dict) else None)
    total_count = (artifacts_record.get("total_count")
                   if isinstance(artifacts_record, dict) else None)
    require(isinstance(artifacts, list)
            and type(total_count) is int
            and 0 <= total_count <= 100
            and total_count == len(artifacts),
            "producer artifact inventory is incomplete or malformed")
    matches = [row for row in artifacts
               if isinstance(row, dict) and row.get("name") == spec["artifact"]
               and row.get("expired") is False]
    require(len(matches) == 1, "producer must expose one unexpired selected artifact")
    selected = matches[0]
    workflow = selected.get("workflow_run")
    digest = selected.get("digest")
    require(isinstance(workflow, dict)
            and type(selected.get("id")) is int and selected["id"] > 0
            and type(selected.get("size_in_bytes")) is int
            and 0 < selected["size_in_bytes"] <= spec["maximum"]
            and isinstance(digest, str) and digest.startswith("sha256:")
            and exact_hash(digest.removeprefix("sha256:"))
            and workflow.get("id") == run["id"]
            and workflow.get("head_sha") == run["head_sha"]
            and workflow.get("repository_id") == REPOSITORY["id"]
            and workflow.get("head_repository_id") == REPOSITORY["id"],
            "selected artifact metadata differs from its producer")
    return selected


def _write_new_json(path, value):
    path = Path(path)
    require(path.is_absolute() and path.parent.is_dir()
            and not path.parent.is_symlink() and path.parent.resolve() == path.parent
            and not path.exists() and not path.is_symlink(),
            "selector proposal output path is unsafe")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    descriptor = os.open(path, flags, 0o600)
    try:
        raw = (json.dumps(value, indent=2) + "\n").encode()
        with os.fdopen(descriptor, "wb", closefd=False) as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
    finally:
        os.close(descriptor)
    return hashlib.sha256(raw).hexdigest()


def write_artifact_metadata(root, kind, run_path, inventory_path, output_path,
                            run_id, expected_branch, variant):
    variant = require_variant(variant)
    validate_pending(root, kind, variant)
    run = validate_run(
        unique_json(run_path), kind, run_id, expected_branch, variant)
    selected = select_artifact(
        unique_json(inventory_path), run, kind, variant)
    _write_new_json(Path(os.path.abspath(os.fspath(output_path))), selected)
    return selected, run


def record_proposal(root, kind, run_path, artifact_path, bundle_path,
                    proposal_path, receipt_path, expected_branch,
                    variant):
    root = Path(root).resolve()
    variant = require_variant(variant)
    pending = validate_pending(root, kind, variant)
    run = unique_json(run_path)
    validate_run(run, kind, run.get("id"), expected_branch, variant)
    metadata = unique_json(artifact_path)
    select_artifact(
        {"total_count": 1, "artifacts": [metadata]}, run, kind, variant)
    bundle = Path(os.path.abspath(os.fspath(bundle_path)))
    info = bundle.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1
            and not bundle.is_symlink() and bundle.is_file()
            and info.st_size == metadata["size_in_bytes"],
            "selector proposal bundle is not the authenticated regular file")
    if kind == "runtime-image":
        proposal = native_image_inputs.propose_candidate_selection(
            pending, run, metadata, bundle,
            native_image_inputs.current_source_image_binding(root, variant),
            native_image_inputs._real_contract_validator(root, variant),
        )
    else:
        proposal = native_fixture_inputs.propose_fixture_selection(
            pending, run, metadata, bundle,
            native_fixture_inputs.load_fixture_pin(root),
        )
    proposal_sha256 = _write_new_json(
        Path(os.path.abspath(os.fspath(proposal_path))), proposal)
    receipt = {
        "schema": 1,
        "passed": True,
        "selected": False,
        "qualified": False,
        "container_qualified": False,
        "os_qualified": False,
        "release_qualified": False,
        "signature_qualified": False,
        "kind": kind,
        "variant": variant,
        "producer": {
            "run_id": run["id"],
            "run_attempt": run["run_attempt"],
            "head_sha": run["head_sha"],
            "head_branch": run["head_branch"],
        },
        "artifact": {
            "id": metadata["id"],
            "name": metadata["name"],
            "bytes": metadata["size_in_bytes"],
            "sha256": metadata["digest"].removeprefix("sha256:"),
        },
        "proposal_sha256": proposal_sha256,
        "scope": RECEIPT_SCOPE,
    }
    _write_new_json(Path(os.path.abspath(os.fspath(receipt_path))), receipt)
    return proposal, receipt


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=Path, default=Path.cwd())
    parser.add_argument("--variant", choices=("generic", "nvidia"),
                        required=True)
    subparsers = parser.add_subparsers(dest="command", required=True)
    preflight = subparsers.add_parser("preflight")
    preflight.add_argument("--kind", choices=sorted(KINDS), required=True)
    metadata = subparsers.add_parser("select-artifact")
    metadata.add_argument("--kind", choices=sorted(KINDS), required=True)
    metadata.add_argument("--run-id", type=int, required=True)
    metadata.add_argument("--expected-branch", required=True)
    metadata.add_argument("--run-metadata", type=Path, required=True)
    metadata.add_argument("--artifact-inventory", type=Path, required=True)
    metadata.add_argument("--output", type=Path, required=True)
    record = subparsers.add_parser("record")
    record.add_argument("--kind", choices=sorted(KINDS), required=True)
    record.add_argument("--expected-branch", required=True)
    record.add_argument("--run-metadata", type=Path, required=True)
    record.add_argument("--artifact-metadata", type=Path, required=True)
    record.add_argument("--bundle", type=Path, required=True)
    record.add_argument("--proposal", type=Path, required=True)
    record.add_argument("--receipt", type=Path, required=True)
    arguments = parser.parse_args()
    root = arguments.root.resolve()
    variant = require_variant(arguments.variant)
    if arguments.command == "preflight":
        validate_pending(root, arguments.kind, variant)
        spec = _spec(arguments.kind, variant)
        print(spec["artifact"])
        print(spec["maximum"])
        return
    if arguments.command == "select-artifact":
        selected, run = write_artifact_metadata(
            root, arguments.kind, arguments.run_metadata,
            arguments.artifact_inventory, arguments.output,
            arguments.run_id, arguments.expected_branch, variant)
        print(selected["id"])
        print(selected["size_in_bytes"])
        print(selected["digest"].removeprefix("sha256:"))
        print(run["head_sha"])
        return
    record_proposal(
        root, arguments.kind, arguments.run_metadata,
        arguments.artifact_metadata, arguments.bundle,
        arguments.proposal, arguments.receipt, arguments.expected_branch,
        variant)


if __name__ == "__main__":
    main()
