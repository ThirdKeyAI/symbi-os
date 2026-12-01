"""Freeze one predecessor and propose only an ancestry-bound successor pair."""
import argparse
import copy
import hashlib
import json
import os
from pathlib import Path
import re
import stat

from image.atomic.hosted import validate_retained_preflight
from image.atomic.git_ancestry import proposal_binding
from image.atomic.update_contract import (
    load_retained_preflight_evidence,
    require_update_base,
    validate_controller_identity,
)
from image.atomic.update_hosted import (
    load_retained_predecessor_controller,
    require_matching_update_controllers,
)
from image.boot.inputs import require_desktop_image
from image.boot.preflight import expected_inputs
from image.desktop.controller_inputs import (
    load_controller_inputs,
    validate_current_context,
)
from image.toolchain.reuse import exact_hash, unique_json
from image.variants import (
    preflight_lock_path,
    require_variant,
    successor_plan_path,
    update_base_lock_path,
)


PLAN = Path("image/desktop/update-successor.json")
MARKER = Path("usr/share/symbi-os/update-successor.json")
MAX_PLAN_BYTES = 128 * 1024
MAX_MARKER_BYTES = 16 * 1024
SCOPE = (
    "Frozen schema-2 predecessor for one disposable signed-update and booted "
    "rollback proposal; no update, rollback, OS or release qualification"
)
UPDATE_BASE_SCOPE = (
    "Exact retained predecessor used only for disposable signed update and "
    "booted rollback qualification"
)
CLAIMS = {
    "boot_qualified": False,
    "update_qualified": False,
    "rollback_qualified": False,
    "signature_qualified": False,
    "os_qualified": False,
    "release_qualified": False,
}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def _digest(raw):
    return hashlib.sha256(raw).hexdigest()


def _canonical_digest(value):
    return _digest(json.dumps(
        value, sort_keys=True, separators=(",", ":")).encode())


def _direct_bytes(path, maximum, description):
    """Read one stable, owner-independent regular file without following links."""
    path = Path(path)
    try:
        before_path = path.lstat()
        require(path.resolve(strict=True) == path
                and stat.S_ISREG(before_path.st_mode)
                and before_path.st_nlink == 1
                and 0 < before_path.st_size <= maximum,
                description + " is not a bounded direct file")
        descriptor = os.open(
            path, os.O_RDONLY | os.O_CLOEXEC | os.O_NONBLOCK | os.O_NOFOLLOW)
    except (OSError, RuntimeError) as error:
        raise ValueError(description + " is unavailable") from error
    try:
        before = os.fstat(descriptor)
        require((before.st_dev, before.st_ino, before.st_mode, before.st_nlink,
                 before.st_size)
                == (before_path.st_dev, before_path.st_ino,
                    before_path.st_mode, before_path.st_nlink,
                    before_path.st_size),
                description + " changed while opening")
        chunks = []
        remaining = maximum + 1
        while remaining:
            chunk = os.read(descriptor, min(64 * 1024, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        raw = b"".join(chunks)
        after = os.fstat(descriptor)
        identity = lambda item: (
            item.st_dev, item.st_ino, item.st_mode, item.st_nlink,
            item.st_size, item.st_mtime_ns, item.st_ctime_ns,
        )
        require(0 < len(raw) <= maximum and identity(before) == identity(after),
                description + " changed while reading")
        return raw
    finally:
        os.close(descriptor)


def _update_base_from_plan(plan):
    predecessor = plan["predecessor"]
    return {
        "schema": 2,
        "variant": plan["variant"],
        "manifest_digest": predecessor["manifest_digest"],
        "preflight": copy.deepcopy(predecessor["preflight"]),
        "image": copy.deepcopy(predecessor["image"]),
        "scope": UPDATE_BASE_SCOPE,
    }


def _schema_three_update_base(candidate, ancestry_binding):
    """Add S only after a selected pair has an independently checked receipt."""
    require(isinstance(candidate, dict)
            and type(candidate.get("schema")) is int
            and candidate["schema"] == 2
            and "git_ancestry" not in candidate,
            "invalid unbound update-base predecessor")
    result = copy.deepcopy(candidate)
    result["schema"] = 3
    result["git_ancestry"] = copy.deepcopy(ancestry_binding)
    return result


def _validate_frozen_predecessor(root, plan, pins):
    variant = require_variant(plan.get("variant"))
    predecessor = plan["predecessor"]
    require(isinstance(predecessor, dict) and set(predecessor) == {
                "desktop_lock_sha256", "preflight_lock_sha256",
                "manifest_digest", "controller_identity_sha256",
                "image", "preflight",
            }
            and exact_hash(predecessor["desktop_lock_sha256"])
            and exact_hash(predecessor["preflight_lock_sha256"])
            and exact_hash(predecessor["controller_identity_sha256"])
            and isinstance(predecessor["manifest_digest"], str)
            and re.fullmatch(r"sha256:[0-9a-f]{64}",
                             predecessor["manifest_digest"]) is not None,
            "invalid frozen update predecessor binding")
    image = predecessor["image"]
    wrapper = {
        "schema": 1,
        "os_qualified": False,
        "signature_qualified": False,
        "images": {variant: image},
    }
    require_desktop_image(wrapper, pins, variant)
    require(image.get("evidence")
            == "docs/security/reports/P0-03-desktop/"
            + str(image.get("run_id")) + "/summary.json",
            "frozen predecessor image evidence path changed")
    candidate = _update_base_from_plan(plan)
    review = load_retained_preflight_evidence(root, candidate, image)
    controller, reports = load_retained_predecessor_controller(
        root, candidate, image)
    controller = validate_controller_identity(controller)
    require(controller == predecessor["preflight"].get("controller")
            and _canonical_digest(controller)
                == predecessor["controller_identity_sha256"],
            "frozen predecessor controller identity changed")
    require(reports["inspect"]["loaded_image"]["Digest"]
            == predecessor["manifest_digest"],
            "frozen predecessor manifest digest changed")
    require(review["manifest_digest"] == predecessor["manifest_digest"],
            "frozen predecessor review describes another manifest")
    return candidate, controller


def validate_plan(root, variant, *, require_current=False):
    """Validate the frozen predecessor and, while building, its selected origin."""
    require(type(require_current) is bool,
            "invalid current-selection validation option")
    variant = require_variant(variant)
    root = Path(root).resolve(strict=True)
    raw = _direct_bytes(successor_plan_path(root, variant), MAX_PLAN_BYTES,
                        "update successor plan")
    plan = unique_json(raw)
    require(isinstance(plan, dict) and set(plan) == {
                "schema", "variant", "state", "predecessor", "successor", "claims",
                "scope",
            }
            and type(plan.get("schema")) is int and plan["schema"] == 1
            and plan.get("variant") == variant
            and plan.get("state") == "awaiting-hosted-successor"
            and plan.get("successor") == {
                "image": None,
                "preflight": None,
                "selected": False,
            }
            and plan.get("claims") == CLAIMS
            and plan.get("scope") == SCOPE,
            "unexpected update successor plan")
    pins = unique_json(_direct_bytes(
        root / "image/base-images.json", MAX_PLAN_BYTES,
        "base-image lock"))
    candidate, controller = _validate_frozen_predecessor(root, plan, pins)
    if require_current:
        lock_raw = _direct_bytes(
            root / "image/desktop-images.lock.json", MAX_PLAN_BYTES,
            "selected desktop-image lock")
        readiness_raw = _direct_bytes(
            preflight_lock_path(root, variant), MAX_PLAN_BYTES,
            "selected Atomic preflight lock")
        lock, readiness = unique_json(lock_raw), unique_json(readiness_raw)
        selected = lock.get("images", {}).get(variant)
        require(selected == plan["predecessor"]["image"]
                and _digest(lock_raw)
                    == plan["predecessor"]["desktop_lock_sha256"]
                and _digest(readiness_raw)
                    == plan["predecessor"]["preflight_lock_sha256"],
                "selected predecessor changed after the successor plan froze")
        manifest = require_desktop_image(lock, pins, variant)
        retained = load_controller_inputs(root, lock, manifest, variant)
        validate_current_context(root, retained)
        reports = validate_retained_preflight(
            root, readiness, selected, manifest,
            expected_inputs(root, lock, pins, variant))
        observed = validate_controller_identity(
            reports["inspect"]["installed_files"][
                "atomic_update_controller"])
        require(observed == controller
                and readiness.get("preflight_run")
                    == candidate["preflight"]["run_id"]
                and readiness.get("source_commit")
                    == candidate["preflight"]["source_commit"]
                and readiness.get("manifest_digest")
                    == candidate["manifest_digest"],
                "selected predecessor preflight changed after the plan froze")
    return copy.deepcopy(plan)


def _successor_marker(plan, source_commit, variant):
    variant = require_variant(variant)
    require(plan.get("variant") == variant,
            "update successor plan belongs to another variant")
    require(isinstance(source_commit, str)
            and exact_hash(source_commit, 40),
            "invalid update successor source commit")
    predecessor = plan["predecessor"]
    image = predecessor["image"]
    require(source_commit != image["tested_commit"],
            "update successor must be built from a distinct source commit")
    return {
        "schema": 1,
        "variant": variant,
        "state": "unqualified-successor-candidate",
        "source_commit": source_commit,
        "predecessor": {
            "source_commit": image["tested_commit"],
            "run_id": image["run_id"],
            "artifact_id": image["artifact"]["id"],
            "image_id": image["manifest"]["archive"]["image_id"],
            "manifest_digest": predecessor["manifest_digest"],
            "controller_identity_sha256":
                predecessor["controller_identity_sha256"],
        },
        "claims": copy.deepcopy(CLAIMS),
    }


def successor_marker(root, source_commit, variant):
    """Render the marker only while its frozen predecessor remains selected."""
    return _successor_marker(
        validate_plan(root, variant, require_current=True), source_commit, variant)


def _render_successor_marker(plan, source_commit, variant):
    marker = _successor_marker(plan, source_commit, variant)
    raw = (json.dumps(marker, indent=2) + "\n").encode()
    require(0 < len(raw) <= MAX_MARKER_BYTES,
            "update successor marker exceeds its bound")
    return raw


def render_successor_marker(root, source_commit, variant):
    return _render_successor_marker(
        validate_plan(root, variant, require_current=True), source_commit, variant)


def stage_successor_marker(root, payload, source_commit, variant):
    """Create one exact lineage marker when that variant has a frozen plan."""
    variant = require_variant(variant)
    root = Path(root).resolve(strict=True)
    plan_path = successor_plan_path(root, variant)
    if not plan_path.exists() and not plan_path.is_symlink():
        return None
    payload = Path(payload).resolve(strict=True)
    raw = render_successor_marker(root, source_commit, variant)
    target = payload / MARKER
    target.parent.mkdir(parents=True, exist_ok=True)
    require(not target.exists() and not target.is_symlink(),
            "update successor marker target already exists")
    with target.open("xb") as output:
        output.write(raw)
        output.flush()
        os.fsync(output.fileno())
    target.chmod(0o644)
    return {
        "path": "/" + MARKER.as_posix(),
        "bytes": len(raw),
        "sha256": _digest(raw),
        "mode": 0o644,
        "selected": False,
        "update_qualified": False,
        "rollback_qualified": False,
    }


def _expected_marker_identity(root, source_commit, variant):
    raw = _render_successor_marker(
        validate_plan(root, variant), source_commit, variant)
    return {"sha256": _digest(raw), "bytes": len(raw), "mode": 0o644}


def require_pair_contract(candidate, current, pins, predecessor_controller,
                          successor_controller, marker, expected_marker,
                          successor_manifest_digest, variant):
    """Require distinct image identities, exact lineage and one controller."""
    require_update_base(candidate, pins, current, variant)
    require(marker == expected_marker,
            "selected successor lacks its exact image-owned lineage marker")
    controller = require_matching_update_controllers(
        predecessor_controller, successor_controller)
    require(isinstance(successor_manifest_digest, str)
            and re.fullmatch(r"sha256:[0-9a-f]{64}",
                             successor_manifest_digest) is not None
            and successor_manifest_digest != candidate["manifest_digest"],
            "successor preflight retained the predecessor manifest digest")
    return controller


def require_successor_pair(root, ancestry_receipt, variant):
    """Build an update-base candidate only from a selected, preflighted successor."""
    root = Path(root).resolve(strict=True)
    variant = require_variant(variant)
    plan = validate_plan(root, variant)
    pins = unique_json(_direct_bytes(
        root / "image/base-images.json", MAX_PLAN_BYTES,
        "base-image lock"))
    candidate, predecessor_controller = _validate_frozen_predecessor(
        root, plan, pins)
    current = unique_json(_direct_bytes(
        root / "image/desktop-images.lock.json", MAX_PLAN_BYTES,
        "selected successor desktop-image lock"))
    selected = current.get("images", {}).get(variant)
    require(isinstance(selected, dict)
            and selected.get("tested_commit")
                != candidate["image"]["tested_commit"],
            "selected successor must be distinct from the frozen predecessor")
    manifest = require_desktop_image(current, pins, variant)
    retained = load_controller_inputs(root, current, manifest, variant)
    validate_current_context(root, retained)
    marker = retained["payload"].get(MARKER.as_posix())
    readiness = unique_json(_direct_bytes(
        preflight_lock_path(root, variant), MAX_PLAN_BYTES,
        "selected successor Atomic preflight lock"))
    reports = validate_retained_preflight(
        root, readiness, selected, manifest,
        expected_inputs(root, current, pins, variant))
    successor_controller = validate_controller_identity(
        reports["inspect"]["installed_files"]["atomic_update_controller"])
    ancestry = proposal_binding(
        root, ancestry_receipt, variant,
        candidate["image"]["tested_commit"], selected["tested_commit"],
        selected["run_id"])
    candidate = _schema_three_update_base(candidate, ancestry)
    controller = require_pair_contract(
        candidate, current, pins, predecessor_controller,
        successor_controller, marker,
        _expected_marker_identity(root, selected["tested_commit"], variant),
        readiness.get("manifest_digest"), variant)
    return candidate, {
        "schema": 2,
        "variant": variant,
        "proposal_validated": True,
        "repository_selected": False,
        "predecessor": {
            "image_run": candidate["image"]["run_id"],
            "preflight_run": candidate["preflight"]["run_id"],
            "image_id": candidate["image"]["manifest"]["archive"]["image_id"],
            "manifest_digest": candidate["manifest_digest"],
        },
        "successor": {
            "image_run": selected["run_id"],
            "preflight_run": readiness["preflight_run"],
            "image_id": manifest["archive"]["image_id"],
            "manifest_digest": readiness["manifest_digest"],
        },
        "controller": {
            "schema": controller["schema"],
            "identity_sha256": _canonical_digest(controller),
            "exact_match": True,
        },
        "git_ancestry": copy.deepcopy(ancestry),
        "claims": copy.deepcopy(CLAIMS),
        "scope": ("Review proposal for one exact predecessor/successor pair; "
                  "no repository selection, update, rollback, OS or release "
                  "qualification"),
    }


def _write_proposal(output, candidate, receipt, variant):
    variant = require_variant(variant)
    output = Path(output)
    rendered = []
    for name, value in ((update_base_lock_path(Path("."), variant).name, candidate),
                        ("proposal-receipt.json", receipt)):
        raw = (json.dumps(value, indent=2) + "\n").encode()
        require(0 < len(raw) <= MAX_PLAN_BYTES,
                "update successor proposal exceeds its bound")
        rendered.append((name, raw))
    require(output.is_absolute()
            and output.resolve(strict=False) == output
            and not output.exists() and not output.is_symlink()
            and output.parent.is_dir()
            and output.parent.resolve(strict=True) == output.parent,
            "proposal output must be a fresh absolute direct path")
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW
    try:
        parent_descriptor = os.open(output.parent, flags)
    except OSError as error:
        raise ValueError("proposal output parent is unavailable") from error
    directory_descriptor = None
    directory_identity = None
    try:
        parent = os.fstat(parent_descriptor)
        parent_path = output.parent.lstat()
        identity = lambda item: (
            item.st_dev, item.st_ino, item.st_mode, item.st_nlink,
            item.st_uid, item.st_gid,
        )
        require(identity(parent) == identity(parent_path)
                and stat.S_ISDIR(parent.st_mode)
                and parent.st_uid == os.geteuid()
                and not parent.st_mode & 0o022,
                "proposal output parent is not owner-controlled")
        try:
            os.lstat(output.name, dir_fd=parent_descriptor)
        except FileNotFoundError:
            pass
        else:
            raise ValueError("proposal output must remain fresh")
        os.mkdir(output.name, mode=0o700, dir_fd=parent_descriptor)
        directory_descriptor = os.open(
            output.name, flags, dir_fd=parent_descriptor)
        directory = os.fstat(directory_descriptor)
        directory_identity = identity(directory)
        require(stat.S_ISDIR(directory.st_mode)
                and directory.st_uid == os.geteuid()
                and stat.S_IMODE(directory.st_mode) == 0o700
                and identity(os.stat(
                    output.name, dir_fd=parent_descriptor,
                    follow_symlinks=False)) == directory_identity,
                "proposal output changed while creating it")
        for name, raw in rendered:
            descriptor = os.open(
                name,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL
                | os.O_CLOEXEC | os.O_NOFOLLOW,
                0o600, dir_fd=directory_descriptor)
            try:
                pending = memoryview(raw)
                while pending:
                    written = os.write(descriptor, pending)
                    require(written > 0,
                            "proposal output write made no progress")
                    pending = pending[written:]
                os.fsync(descriptor)
                result = os.fstat(descriptor)
                require(stat.S_ISREG(result.st_mode)
                        and result.st_nlink == 1
                        and result.st_uid == os.geteuid()
                        and stat.S_IMODE(result.st_mode) == 0o600
                        and result.st_size == len(raw),
                        "proposal output file identity changed")
            finally:
                os.close(descriptor)
        os.fsync(directory_descriptor)
        require(identity(os.stat(
                    output.name, dir_fd=parent_descriptor,
                    follow_symlinks=False)) == directory_identity,
                "proposal output changed while writing it")
        os.fsync(parent_descriptor)
    except BaseException:
        if directory_descriptor is not None:
            for name, _raw in rendered:
                try:
                    os.unlink(name, dir_fd=directory_descriptor)
                except FileNotFoundError:
                    pass
            try:
                current = os.stat(
                    output.name, dir_fd=parent_descriptor,
                    follow_symlinks=False)
                if identity(current) == directory_identity:
                    os.rmdir(output.name, dir_fd=parent_descriptor)
            except (FileNotFoundError, OSError):
                pass
        raise
    finally:
        if directory_descriptor is not None:
            os.close(directory_descriptor)
        os.close(parent_descriptor)
    return output


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Validate or propose one exact ancestry-bound update successor")
    parser.add_argument("--root", type=Path, default=Path.cwd())
    subparsers = parser.add_subparsers(dest="command", required=True)
    subparsers.add_parser("validate-build")
    proposal = subparsers.add_parser("propose")
    proposal.add_argument("--output", type=Path, required=True)
    proposal.add_argument("--ancestry-receipt", type=Path, required=True)
    parser.add_argument("--variant", choices=("generic", "nvidia"),
                        required=True)
    args = parser.parse_args(argv)
    try:
        if args.command == "validate-build":
            plan = validate_plan(args.root, args.variant, require_current=True)
            result = {
                "schema": plan["schema"],
                "state": plan["state"],
                "predecessor_image_run":
                    plan["predecessor"]["image"]["run_id"],
                "predecessor_preflight_run":
                    plan["predecessor"]["preflight"]["run_id"],
                "successor_selected": False,
            }
        else:
            candidate, receipt = require_successor_pair(
                args.root, args.ancestry_receipt, args.variant)
            destination = _write_proposal(
                args.output, candidate, receipt, args.variant)
            result = {
                "proposal": str(destination),
                "repository_selected": False,
                "update_qualified": False,
                "rollback_qualified": False,
            }
        print(json.dumps(result, sort_keys=True))
    except (OSError, ValueError, KeyError, TypeError) as error:
        parser.exit(1, "Update successor refused: " + str(error) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
