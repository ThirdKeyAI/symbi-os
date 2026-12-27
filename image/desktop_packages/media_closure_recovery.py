"""Promote one exact retained media closure after its post-upload binder failed."""
import copy
import hashlib
import json
import os
from pathlib import Path
import stat
import zipfile

from image.desktop_packages.media_closure_contract import (
    require_candidate_manifest,
    require_candidate_request,
)
from image.desktop_packages.media_contract import (
    MEDIA_ARTIFACT_NAME,
    MEDIA_ARTIFACT_REPOSITORY,
    MEDIA_ARTIFACT_WORKFLOW,
    MEDIA_RECOVERY_SOURCE,
    MAX_MEDIA_MANIFEST_BYTES,
    require_media_lock,
)
from image.desktop_packages.media_inputs import unpack_media_bundle
from image.toolchain.reuse import unique_json


EXPECTED_STEPS = [
    (1, "Set up job", "success"),
    (2, "Check out proposed OS revision", "success"),
    (3, "Produce the authenticated media-only closure without installation", "success"),
    (4, "Retain the authenticated binary closure and exact source RPMs", "success"),
    (5, "Bind the retained artifact identity into the small evidence set", "failure"),
    (6, "Retain public producer evidence including failures", "success"),
    (12, "Post Check out proposed OS revision", "success"),
    (13, "Complete job", "success"),
]


def _digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def _require_archive(path, expected_bytes, expected_sha256):
    path = Path(path)
    if (not path.is_absolute() or path.is_symlink() or not path.is_file()
            or path.resolve() != path or path.stat().st_size != expected_bytes
            or _digest(path) != expected_sha256):
        raise ValueError("Recovered artifact archive differs from its exact API binding")
    return path


def _require_artifact_metadata(value, *, evidence=False):
    selected = MEDIA_RECOVERY_SOURCE
    prefix = "evidence_" if evidence else "artifact_"
    expected_id = selected[prefix + "artifact_id"] if evidence else selected["artifact_id"]
    expected_bytes = selected[prefix + "artifact_bytes"] if evidence else selected["artifact_bytes"]
    expected_sha256 = selected[prefix + "artifact_sha256"] if evidence else selected["artifact_sha256"]
    expected_created = selected[prefix + "artifact_created_at"] if evidence else selected["artifact_created_at"]
    expected_expires = selected[prefix + "artifact_expires_at"] if evidence else selected["artifact_expires_at"]
    expected_name = ("media-closure-evidence" if evidence else selected["artifact_name"])
    run = value.get("workflow_run") if isinstance(value, dict) else None
    if (not isinstance(run, dict)
            or value.get("id") != expected_id
            or value.get("name") != expected_name
            or value.get("size_in_bytes") != expected_bytes
            or value.get("digest") != "sha256:" + expected_sha256
            or value.get("expired") is not False
            or value.get("created_at") != expected_created
            or value.get("expires_at") != expected_expires
            or run.get("id") != selected["run_id"]
            or run.get("head_sha") != selected["head_sha"]
            or run.get("repository_id") != 1472078858
            or run.get("head_repository_id") != 1472078858
            or run.get("head_branch") != "card/P0-integration-next"):
        raise ValueError("Recovered artifact API metadata changed")


def require_recovery_producer_metadata(artifact, evidence_artifact, run, jobs):
    """Accept only the exact run whose closure/upload passed before binding failed."""
    selected = MEDIA_RECOVERY_SOURCE
    _require_artifact_metadata(artifact)
    _require_artifact_metadata(evidence_artifact, evidence=True)
    repository = run.get("repository") if isinstance(run, dict) else None
    if (not isinstance(repository, dict)
            or run.get("id") != selected["run_id"]
            or run.get("run_attempt") != 1
            or run.get("event") != "workflow_dispatch"
            or run.get("status") != "completed"
            or run.get("conclusion") != "failure"
            or run.get("head_sha") != selected["head_sha"]
            or run.get("head_branch") != "card/P0-integration-next"
            or run.get("path") != MEDIA_ARTIFACT_WORKFLOW
            or run.get("workflow_id") != 433486442
            or repository.get("id") != 1472078858
            or repository.get("full_name") != MEDIA_ARTIFACT_REPOSITORY):
        raise ValueError("Recovered media workflow-run metadata changed")
    if not isinstance(jobs, dict):
        raise ValueError("Recovered media job set changed")
    rows = jobs.get("jobs")
    if jobs.get("total_count") != 1 or not isinstance(rows, list) or len(rows) != 1:
        raise ValueError("Recovered media job set changed")
    job = rows[0]
    steps = job.get("steps") if isinstance(job, dict) else None
    projected = ([(row.get("number"), row.get("name"), row.get("conclusion"))
                  for row in steps] if isinstance(steps, list) else None)
    if (job.get("id") != selected["job_id"]
            or job.get("run_id") != selected["run_id"]
            or job.get("run_attempt") != 1
            or job.get("head_sha") != selected["head_sha"]
            or job.get("name") != "produce"
            or job.get("status") != "completed"
            or job.get("conclusion") != "failure"
            or projected != EXPECTED_STEPS
            or any(row.get("status") != "completed" for row in steps)):
        raise ValueError("Recovered media job-step metadata changed")
    return True


def _read_zip_member(archive, name, maximum):
    with zipfile.ZipFile(archive) as bundle:
        members = [row for row in bundle.infolist() if row.filename == name]
        if len(members) != 1:
            raise ValueError("Recovered evidence member is missing or duplicated")
        row = members[0]
        mode = row.external_attr >> 16
        if (row.is_dir() or row.flag_bits & 1
                or stat.S_IFMT(mode) not in (0, stat.S_IFREG)
                or not 0 < row.file_size <= maximum):
            raise ValueError("Recovered evidence member is unsafe or oversized")
        raw = bundle.read(row)
    if len(raw) != row.file_size:
        raise ValueError("Recovered evidence member length changed")
    return raw


def _candidate_request(root, lock):
    lock_path = root / "image/desktop_packages/media-rpms.lock.json"
    if _digest(lock_path) != MEDIA_RECOVERY_SOURCE["source_lock_sha256"]:
        raise ValueError("Pending media lock differs from the exact producer input")
    request = {
        "schema": 1,
        "release": lock["release"],
        "architecture": lock["architecture"],
        "resolution_base": lock["resolution_base"],
        "requirements": ["mplayer", "mpv"],
        "root_packages": lock["root_packages"],
        "trusted_keys": lock["trusted_keys"],
        "source_lock_sha256": MEDIA_RECOVERY_SOURCE["source_lock_sha256"],
    }
    require_candidate_request(request)
    return request


def _ready_lock(lock, manifest):
    ready = copy.deepcopy(lock)
    ready["status"] = "ready-for-offline-image-install"
    ready["install_ready"] = True
    ready["image_source_commit"] = None
    ready["closure"] = {
        "complete": True,
        "packages": copy.deepcopy(manifest["packages"]),
        "artifact": {
            "id": MEDIA_RECOVERY_SOURCE["artifact_id"],
            "name": MEDIA_ARTIFACT_NAME,
            "producer": {
                "repository": MEDIA_ARTIFACT_REPOSITORY,
                "workflow": MEDIA_ARTIFACT_WORKFLOW,
                "run_id": MEDIA_RECOVERY_SOURCE["run_id"],
                "head_sha": MEDIA_RECOVERY_SOURCE["head_sha"],
            },
            "resolution_base": ready["resolution_base"],
            "bytes": MEDIA_RECOVERY_SOURCE["artifact_bytes"],
            "sha256": MEDIA_RECOVERY_SOURCE["artifact_sha256"],
            "manifest_sha256": MEDIA_RECOVERY_SOURCE["manifest_sha256"],
            "expires_at": MEDIA_RECOVERY_SOURCE["artifact_expires_at"],
        },
        "reason": None,
    }
    by_name = {row["filename"]: row for row in manifest["source_packages"]}
    sources = []
    for slot in ready["source_inputs"]:
        source = by_name[slot["source_rpm"]]
        sources.append({
            "source_rpm": slot["source_rpm"],
            "expected_key_fingerprint": slot["expected_key_fingerprint"],
            "status": "authenticated",
            **copy.deepcopy(source),
        })
    ready["source_inputs"] = sources
    return ready


def _require_original_evidence(evidence_archive, manifest_raw, manifest):
    selected = MEDIA_RECOVERY_SOURCE
    result = unique_json(_read_zip_member(evidence_archive, "result.json", 1024 * 1024))
    guest = unique_json(_read_zip_member(evidence_archive, "guest/result.json", 1024 * 1024))
    retained_manifest = _read_zip_member(
        evidence_archive, "manifest.json", MAX_MEDIA_MANIFEST_BYTES)
    if retained_manifest != manifest_raw:
        raise ValueError("Retained producer evidence has a different manifest")
    events = result.get("cgroup_final", {}).get("memory.events", "")
    if (result.get("schema") != 1 or result.get("passed") is not True
            or any(result.get(name) is not False for name in (
                "packages_selected", "security_qualified", "os_qualified"))
            or result.get("source_commit") != selected["head_sha"]
            or result.get("packages") != len(manifest["packages"])
            or result.get("source_packages") != len(manifest["source_packages"])
            or result.get("manifest_sha256") != selected["manifest_sha256"]
            or result.get("expanded_payload_bytes") != selected["expanded_payload_bytes"]
            or result.get("container_absent") is not True
            or result.get("image_removed") is not True
            or result.get("private_storage_removed") is not True
            or result.get("staged_inputs_removed") is not True
            or "oom 0\n" not in events or "oom_kill 0\n" not in events):
        raise ValueError("Retained host producer evidence is incomplete")
    if (guest.get("schema") != 1 or guest.get("passed") is not True
            or guest.get("package_transaction_attempted") is not False
            or guest.get("installed_packages_unchanged") is not True
            or any(guest.get(name) is not False for name in (
                "packages_selected", "security_qualified", "os_qualified"))
            or guest.get("packages") != len(manifest["packages"])
            or guest.get("source_packages") != len(manifest["source_packages"])
            or guest.get("manifest_sha256") != selected["manifest_sha256"]):
        raise ValueError("Retained guest producer evidence is incomplete")


def recover(root, archive, evidence_archive, artifact_metadata, evidence_metadata,
            run_metadata, jobs_metadata, destination, evidence):
    """Validate and unpack the one pinned source artifact for re-upload."""
    root = Path(root).resolve()
    require_recovery_producer_metadata(
        artifact_metadata, evidence_metadata, run_metadata, jobs_metadata)
    archive = Path(archive)
    evidence_archive = Path(evidence_archive)
    if not archive.is_absolute():
        archive = Path.cwd() / archive
    if not evidence_archive.is_absolute():
        evidence_archive = Path.cwd() / evidence_archive
    archive = _require_archive(
        archive, MEDIA_RECOVERY_SOURCE["artifact_bytes"],
        MEDIA_RECOVERY_SOURCE["artifact_sha256"])
    evidence_archive = _require_archive(
        evidence_archive, MEDIA_RECOVERY_SOURCE["evidence_artifact_bytes"],
        MEDIA_RECOVERY_SOURCE["evidence_artifact_sha256"])
    lock = unique_json((root / "image/desktop_packages/media-rpms.lock.json").read_bytes())
    pins = unique_json((root / "image/base-images.json").read_bytes())
    trust = unique_json((root / "image/desktop_packages/trust.json").read_bytes())
    if require_media_lock(lock, root, pins, trust):
        raise ValueError("Recovery accepts only the exact closed pending media lock")
    request = _candidate_request(root, lock)
    manifest_raw = _read_zip_member(archive, "manifest.json", MAX_MEDIA_MANIFEST_BYTES)
    if hashlib.sha256(manifest_raw).hexdigest() != MEDIA_RECOVERY_SOURCE["manifest_sha256"]:
        raise ValueError("Recovered media manifest changed")
    manifest = unique_json(manifest_raw)
    require_candidate_manifest(manifest, request)
    ready = _ready_lock(lock, manifest)
    require_media_lock(ready, root, pins, trust, require_ready=True)
    _require_original_evidence(evidence_archive, manifest_raw, manifest)
    unpack_media_bundle(archive, ready, root, pins, trust, Path(destination).resolve())
    evidence = Path(evidence).resolve()
    evidence.mkdir(parents=True, exist_ok=True)
    result = {
        "schema": 1,
        "passed": True,
        "source_run_id": MEDIA_RECOVERY_SOURCE["run_id"],
        "source_head_sha": MEDIA_RECOVERY_SOURCE["head_sha"],
        "source_artifact_id": MEDIA_RECOVERY_SOURCE["artifact_id"],
        "source_artifact_sha256": MEDIA_RECOVERY_SOURCE["artifact_sha256"],
        "manifest_sha256": MEDIA_RECOVERY_SOURCE["manifest_sha256"],
        "packages": len(manifest["packages"]),
        "source_packages": len(manifest["source_packages"]),
        "packages_selected": False,
        "security_qualified": False,
        "os_qualified": False,
        "release_qualified": False,
        "scope": "Byte-exact promotion of a previously authenticated closure; no new qualification",
    }
    (evidence / "result.json").write_text(json.dumps(result, indent=2) + "\n")
    return ready


def main():
    if (os.environ.get("GITHUB_ACTIONS") != "true"
            or os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted"):
        raise SystemExit("Use the pinned hosted media recovery job")
    root = Path.cwd().resolve()
    inputs = root / ".cache/media-closure-recovery-input"
    evidence = root / ".cache/media-closure-recovery-evidence"
    try:
        recover(
            root,
            inputs / "media.zip",
            inputs / "evidence.zip",
            unique_json((inputs / "artifact.json").read_bytes()),
            unique_json((inputs / "evidence-artifact.json").read_bytes()),
            unique_json((inputs / "run.json").read_bytes()),
            unique_json((inputs / "jobs.json").read_bytes()),
            root / ".cache/media-closure-recovery-output",
            evidence,
        )
    except Exception as error:
        evidence.mkdir(parents=True, exist_ok=True)
        failure = {"schema": 1, "passed": False,
                   "failure": type(error).__name__ + ": " + str(error)}
        (evidence / "result.json").write_text(json.dumps(failure, indent=2) + "\n")
        raise


if __name__ == "__main__":
    main()
