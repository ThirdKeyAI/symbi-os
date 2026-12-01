"""Authenticate the retained container-runtime inputs before offline image assembly."""
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import zipfile

from image.container.package_inventory import inventory_digest, parse_inventory
from image.variants import (
    require_variant,
    runtime_candidate_artifact_name,
    runtime_candidate_evidence_name,
)


PACKAGE_FIELDS = {
    "filename", "bytes", "sha256", "nevra", "vendor", "license",
    "signature_verified", "key_fingerprint",
}
EXPECTED_LIMITS = {
    "memory.max": "2147483648", "memory.swap.max": "0",
    "cpu.max": "100000 100000", "pids.max": "128",
}
# The Buildah RUN leaf-local value is ``max``. Acceptance also requires the exact
# canonical descendant path and the separate 128-task parent record; this leaf
# record alone never establishes the effective PID ceiling.
INSTALL_DIRECT_LIMITS = {
    "memory.max": "2147483648", "memory.swap.max": "0",
    "cpu.max": "100000 100000", "pids.max": "max",
}
MAX_CGROUP_PATH_BYTES = 4096
MAX_CGROUP_IDENTITY_BYTES = MAX_CGROUP_PATH_BYTES + len("0::\n".encode())
EXPECTED_PACKAGE_COUNT = 108
EXPECTED_PACKAGE_BYTES = 116891715
MEMORY_EVENTS_BASELINE = {
    "low", "high", "max", "oom", "oom_kill", "oom_group_kill",
}
SUMMARY_SCOPE = "Candidate signed package closure; not installed, compiled or qualified"
GUEST_SCOPE = "Candidate RPM download and signature verification; no package install or build"
EXPECTED_SOURCE_PACKAGE_PLAN = {
    "inventory": {
        "run_id": 46728112092,
        "retained_from_run_id": 46107995231,
        "path": "docs/security/reports/P0-03-desktop/46107995231/install/installed-after-stdout.log",
        "bytes": 88016,
        "sha256": "4142fa70cff7227a164225f6ebff5bbbaf7816c5d5d864a4a47c454969445387",
        "canonical_sha256": "7af38020fc34399648c491a007e089982395582ad2f79448fb853a57c93effc4",
        "package_count": 2184,
    },
    "controller_inputs": {
        "path": "docs/security/reports/P0-03-desktop/46728112092/controller-inputs.json",
        "bytes": 56134,
        "sha256": "f47a9fbd850106194970080300e17d82e2712736df789b7ff81a67b49e122d2c",
    },
    "requested_root_nevras": {
        "container-selinux": "container-selinux-4:2.251.0-1.fc45.noarch",
        "docker-cli": "docker-cli-29.9.3-1.fc45.x86_64",
        "moby-engine": "moby-engine-29.9.3-1.fc45.x86_64",
    },
    "additive_nevras": [],
    "replacements_allowed": False,
}
EXPECTED_SOURCE_PACKAGE_PLANS = {
    "generic": EXPECTED_SOURCE_PACKAGE_PLAN,
    "nvidia": {
        "inventory": {
            "run_id": 46592299296,
            "retained_from_run_id": 45908299514,
            "path": ("docs/security/reports/P0-03-desktop/45908299514/"
                     "install/installed-after-stdout.log"),
            "bytes": 93661,
            "sha256": "ddaf270608ab26caf65fca438bacac3e91af7e26a3cb07364d263043fb0a1e03",
            "canonical_sha256": "6f88314a7ef0f2ef705666613f33b888e58dd0d950ee7829233939a31d2127ad",
            "package_count": 2329,
        },
        "controller_inputs": {
            "path": "docs/security/reports/P0-03-desktop/46592299296/controller-inputs.json",
            "bytes": 55030,
            "sha256": "419444c362913cbffaba0bec42de8059b6743bb0efb312f6ff5fbefb5367fea5",
        },
        "requested_root_nevras": {
            "container-selinux": "container-selinux-4:2.251.0-1.fc45.noarch",
            "docker-cli": "docker-cli-29.9.3-1.fc45.x86_64",
            "moby-engine": "moby-engine-29.9.3-1.fc45.x86_64",
        },
        "additive_nevras": [],
        "replacements_allowed": False,
    },
}
SOURCE_IMAGE_PRODUCER = {
    "repository": {"id": 1472078858, "full_name": "ThirdKeyAI/symbi-os"},
    "head_repository": {"id": 1472078858, "full_name": "ThirdKeyAI/symbi-os"},
    "workflow": {"id": 431169773, "path": ".github/workflows/desktop-image.yml"},
    "run_id": 46728112092,
    "run_attempt": 1,
    "event": "workflow_dispatch",
    "head_sha": "81d099c4183228ebfcb39427d8a86cc9c629c41d",
    "head_branch": "card/P0-integration-next",
    "status": "completed",
    "conclusion": "success",
}
SOURCE_IMAGE_PRODUCERS = {
    "generic": SOURCE_IMAGE_PRODUCER,
    "nvidia": {
        "repository": {"id": 1472078858, "full_name": "ThirdKeyAI/symbi-os"},
        "head_repository": {"id": 1472078858, "full_name": "ThirdKeyAI/symbi-os"},
        "workflow": {"id": 431169773, "path": ".github/workflows/desktop-image.yml"},
        "run_id": 46592299296,
        "run_attempt": 1,
        "event": "workflow_dispatch",
        "head_sha": "d86e77d89669c075afab08cb6679d7f9e926d4c9",
        "head_branch": "card/P0-integration-next",
        "status": "completed",
        "conclusion": "success",
    },
}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(path):
    with Path(path).open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def unique_json_bytes(raw):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            require(key not in result, "duplicate retained JSON key")
            result[key] = value
        return result

    value = json.loads(raw, object_pairs_hook=unique,
                       parse_constant=lambda value: (_ for _ in ()).throw(
                           ValueError("noncanonical retained JSON number")))
    require(isinstance(value, dict), "retained JSON must be an object")
    return value


def unique_json(path):
    return unique_json_bytes(Path(path).read_bytes())


def exact_hash(value, length=64):
    return isinstance(value, str) and re.fullmatch(r"[a-f0-9]{" + str(length) + r"}", value) is not None


def _selected_source_image_producer(root, variant):
    """Return the exact reviewed desktop producer for one image variant."""
    variant = require_variant(variant)
    images = unique_json(Path(root) / "image/desktop-images.lock.json")
    try:
        selected = images["images"][variant]
        producer = selected["producer"]
        workflow = producer["workflow"]
        value = {
            "repository": producer["repository"],
            "head_repository": producer["head_repository"],
            "workflow": {"id": workflow["id"], "path": workflow["path"]},
            "run_id": producer["run_id"],
            "run_attempt": producer["run_attempt"],
            "event": producer["event"],
            "head_sha": producer["head_sha"],
            "head_branch": producer["head_branch"],
            "status": producer["status"],
            "conclusion": producer["conclusion"],
        }
    except (KeyError, TypeError) as error:
        raise ValueError("desktop image producer selection changed") from error
    require(value["run_id"] == selected.get("run_id")
            and value["head_sha"] == selected.get("tested_commit")
            and value["repository"]
            == {"id": 1472078858, "full_name": "ThirdKeyAI/symbi-os"}
            and value["head_repository"] == value["repository"]
            and value["workflow"]["path"] == ".github/workflows/desktop-image.yml"
            and value["event"] == "workflow_dispatch"
            and value["status"] == "completed"
            and value["conclusion"] == "success",
            "desktop image producer selection changed")
    require(value == SOURCE_IMAGE_PRODUCERS[variant],
            "desktop image producer selection changed")
    return value


def _validate_source_package_plan_shape(plan):
    require(isinstance(plan, dict) and set(plan) == {
                "inventory", "controller_inputs", "requested_root_nevras",
                "additive_nevras", "replacements_allowed",
            }, "Fedora source-image package plan changed")
    inventory = plan["inventory"]
    controller = plan["controller_inputs"]
    roots = plan["requested_root_nevras"]
    require(isinstance(inventory, dict) and set(inventory) == {
                "run_id", "retained_from_run_id", "path", "bytes", "sha256",
                "canonical_sha256", "package_count",
            }
            and type(inventory["run_id"]) is int and inventory["run_id"] > 0
            and type(inventory["retained_from_run_id"]) is int
            and inventory["retained_from_run_id"] > 0
            and isinstance(inventory["path"], str)
            and inventory["path"].startswith("docs/security/reports/P0-03-desktop/")
            and type(inventory["bytes"]) is int and inventory["bytes"] > 0
            and exact_hash(inventory["sha256"])
            and exact_hash(inventory["canonical_sha256"])
            and type(inventory["package_count"]) is int
            and inventory["package_count"] > 0,
            "Fedora source-image package inventory plan changed")
    require(isinstance(controller, dict) and set(controller) == {
                "path", "bytes", "sha256",
            }
            and isinstance(controller["path"], str)
            and controller["path"].startswith(
                "docs/security/reports/P0-03-desktop/")
            and type(controller["bytes"]) is int and controller["bytes"] > 0
            and exact_hash(controller["sha256"]),
            "Fedora source-image controller binding changed")
    require(isinstance(roots, dict)
            and list(roots) == ["container-selinux", "docker-cli", "moby-engine"]
            and all(isinstance(value, str) and value and not any(
                character.isspace() for character in value)
                    for value in roots.values())
            and plan["additive_nevras"] == []
            and plan["replacements_allowed"] is False,
            "Fedora source-image package roots changed")


def validate_selection(root, lock, variant):
    root = Path(root)
    variant = require_variant(variant)
    expected_fields = {
        "schema", "selected", "installed", "qualified", "os_qualified",
        "variant", "repository", "workflow", "profile", "run_id", "run_attempt",
        "source_commit", "package_count", "package_bytes",
        "source_package_plan", "candidate_artifact", "evidence_artifact",
        "source_image_producer", "scope",
    }
    require(isinstance(lock, dict) and set(lock) == expected_fields,
            "Fedora runtime candidate lock fields changed")
    require(lock["schema"] == 1 and lock["selected"] is True
            and lock["installed"] is False and lock["qualified"] is False
            and lock["os_qualified"] is False,
            "Fedora runtime candidates must remain selected but uninstalled and unqualified")
    require(lock.get("variant") == variant,
            "Fedora runtime candidate lock belongs to another variant")
    require(lock["repository"] == {"id": 1472078858, "full_name": "ThirdKeyAI/symbi-os"}
            and lock["workflow"] == ".github/workflows/fedora-packages.yml"
            and lock["profile"] == "container-runtime"
            and type(lock["run_id"]) is int and lock["run_id"] > 0
            and type(lock["run_attempt"]) is int and lock["run_attempt"] > 0
            and exact_hash(lock["source_commit"], 40),
            "Fedora runtime workflow identity is invalid")
    require(lock["package_count"] == EXPECTED_PACKAGE_COUNT
            and lock["package_bytes"] == EXPECTED_PACKAGE_BYTES,
            "Fedora runtime closure bound changed")
    _validate_source_package_plan_shape(lock["source_package_plan"])
    require(lock["source_package_plan"] == EXPECTED_SOURCE_PACKAGE_PLANS[variant],
            "Fedora source-image package plan changed")
    for field, name, maximum in (
        ("candidate_artifact", runtime_candidate_artifact_name(variant),
         2 * 1024**3),
        ("evidence_artifact", runtime_candidate_evidence_name(variant),
         64 * 1024**2),
    ):
        artifact = lock[field]
        require(isinstance(artifact, dict) and set(artifact) == {"id", "name", "bytes", "sha256"}
                and type(artifact["id"]) is int and artifact["id"] > 0
                and artifact["name"] == name
                and type(artifact["bytes"]) is int and 0 < artifact["bytes"] <= maximum
                and exact_hash(artifact["sha256"]),
                "Fedora runtime artifact identity is invalid")
    require(lock["source_image_producer"] == SOURCE_IMAGE_PRODUCERS[variant]
            == _selected_source_image_producer(root, variant),
            "desktop image producer selection changed")
    _validate_source_inventory_binding(root, lock, variant)
    validate_source_package_plan(
        root, lock, lock["source_package_plan"]["requested_root_nevras"], variant)
    requirements = unique_json(root / "image/container/runtime-requirements.json")
    require(requirements.get("schema") == 1 and requirements.get("profile") == lock["profile"]
            and requirements.get("packages") == ["moby-engine", "docker-cli", "container-selinux"],
            "Fedora runtime requirements changed")
    return requirements


def validate_workflow_metadata(run, lock):
    repository = run.get("repository") if isinstance(run, dict) else None
    head_repository = run.get("head_repository") if isinstance(run, dict) else None
    require(isinstance(repository, dict) and isinstance(head_repository, dict)
            and run.get("id") == lock["run_id"]
            and run.get("run_attempt") == lock["run_attempt"]
            and run.get("status") == "completed" and run.get("conclusion") == "success"
            and run.get("event") == "workflow_dispatch"
            and run.get("path") == lock["workflow"]
            and run.get("head_sha") == lock["source_commit"]
            and repository.get("id") == lock["repository"]["id"]
            and repository.get("full_name") == lock["repository"]["full_name"]
            and head_repository.get("id") == lock["repository"]["id"]
            and head_repository.get("full_name") == lock["repository"]["full_name"],
            "Hosted discovery workflow metadata differs from the selected success")


def validate_artifact_metadata(metadata, selected, lock):
    workflow = metadata.get("workflow_run") if isinstance(metadata, dict) else None
    require(isinstance(workflow, dict)
            and metadata.get("id") == selected["id"]
            and metadata.get("name") == selected["name"]
            and metadata.get("size_in_bytes") == selected["bytes"]
            and metadata.get("digest") == "sha256:" + selected["sha256"]
            and metadata.get("expired") is False
            and workflow.get("id") == lock["run_id"]
            and workflow.get("head_sha") == lock["source_commit"]
            and workflow.get("repository_id") == lock["repository"]["id"]
            and workflow.get("head_repository_id") == lock["repository"]["id"],
            "Hosted discovery artifact metadata differs from the selected bytes")


def validate_source_workflow_metadata(run, selected, lock):
    from image.boot.inputs import require_desktop_producer

    producer = require_desktop_producer(selected)
    repository = run.get("repository") if isinstance(run, dict) else None
    head_repository = run.get("head_repository") if isinstance(run, dict) else None
    workflow = producer["workflow"]
    require(isinstance(repository, dict) and isinstance(head_repository, dict)
            and selected.get("run_id") == producer["run_id"]
            and selected.get("tested_commit") == producer["head_sha"]
            and run.get("id") == producer["run_id"]
            and run.get("run_attempt") == producer["run_attempt"]
            and run.get("event") == producer["event"]
            and run.get("path") == workflow["path"]
            and run.get("workflow_id") == workflow["id"]
            and run.get("head_sha") == producer["head_sha"]
            and run.get("head_branch") == producer["head_branch"]
            and run.get("status") == producer["status"]
            and run.get("conclusion") == producer["conclusion"]
            and repository.get("id") == producer["repository"]["id"]
            and repository.get("full_name") == producer["repository"]["full_name"]
            and head_repository.get("id") == producer["head_repository"]["id"]
            and head_repository.get("full_name") == producer["head_repository"]["full_name"],
            "desktop image workflow metadata differs from the reviewed producer")


def validate_source_artifact_metadata(metadata, selected, lock):
    from image.boot.inputs import require_desktop_producer

    producer = require_desktop_producer(selected)
    artifact = selected["artifact"]
    workflow = metadata.get("workflow_run") if isinstance(metadata, dict) else None
    require(isinstance(workflow, dict)
            and metadata.get("id") == artifact["id"]
            and metadata.get("name") == artifact["name"]
            and metadata.get("size_in_bytes") == artifact["bytes"]
            and metadata.get("digest") == "sha256:" + artifact["sha256"]
            and metadata.get("expired") is False
            and workflow.get("id") == producer["run_id"]
            and workflow.get("head_sha") == producer["head_sha"]
            and workflow.get("repository_id") == producer["repository"]["id"]
            and workflow.get("head_repository_id") == producer["head_repository"]["id"],
            "desktop image artifact metadata differs from the reviewed producer")


def _safe_zip_rows(bundle, maximum_total):
    rows = bundle.infolist()
    names = [row.filename for row in rows]
    require(rows and len(names) == len(set(names)), "artifact ZIP has duplicate or no members")
    total = 0
    for row in rows:
        path = PurePosixPath(row.filename)
        mode = stat.S_IFMT(row.external_attr >> 16)
        require(not row.flag_bits & 1 and not path.is_absolute() and path.parts
                and all(part not in ("", ".", "..") for part in path.parts)
                and "\\" not in row.filename,
                "artifact ZIP has an unsafe member name")
        if row.is_dir():
            require(mode in (0, stat.S_IFDIR), "artifact ZIP directory has an unsafe type")
            continue
        require(mode in (0, stat.S_IFREG)
                and row.compress_type in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED)
                and 0 <= row.file_size <= 2 * 1024**3,
                "artifact ZIP has an unsafe member")
        total += row.file_size
        require(total <= maximum_total, "artifact ZIP expands beyond its bound")
    return {row.filename: row for row in rows if not row.is_dir()}


def _read_member(bundle, rows, name, maximum):
    row = rows.get(name)
    require(row is not None and row.file_size <= maximum, "required artifact member is missing or oversized")
    with bundle.open(row) as stream:
        raw = stream.read(maximum + 1)
    require(len(raw) == row.file_size, "artifact member length changed")
    return raw


def _require_archive(archive, selected):
    archive = Path(archive)
    require(not archive.is_symlink() and archive.is_file() and archive.resolve() == archive
            and archive.stat().st_size == selected["bytes"] and digest(archive) == selected["sha256"],
            "hosted artifact ZIP bytes differ from the selected digest")


def validate_packages(packages, fingerprint, count, total_bytes):
    require(isinstance(packages, list) and len(packages) == count,
            "Fedora closure package count changed")
    filenames, nevras, observed_bytes = set(), set(), 0
    for row in packages:
        require(isinstance(row, dict) and set(row) == PACKAGE_FIELDS,
                "Fedora closure package fields changed")
        filename, nevra, size = row.get("filename"), row.get("nevra"), row.get("bytes")
        require(isinstance(filename, str) and filename == Path(filename).name
                and filename.endswith(".rpm") and filename not in filenames
                and isinstance(nevra, str) and nevra and not any(c.isspace() for c in nevra)
                and nevra not in nevras and type(size) is int and size > 0
                and exact_hash(row.get("sha256"))
                and isinstance(row.get("vendor"), str) and row["vendor"]
                and isinstance(row.get("license"), str) and row["license"]
                and row.get("signature_verified") is True
                and row.get("key_fingerprint") == fingerprint,
                "Fedora closure has an invalid or duplicate signed package")
        filenames.add(filename)
        nevras.add(nevra)
        observed_bytes += size
    require(observed_bytes == total_bytes, "Fedora closure byte total changed")
    return filenames, nevras


def unpack_discovery_artifacts(candidate_archive, evidence_archive, lock, destination):
    """Stream only exact signed RPMs plus the two bound discovery reports."""
    destination = Path(destination)
    require(not destination.exists() and not destination.is_symlink()
            and destination.parent.is_dir() and destination.parent.resolve() == destination.parent,
            "use a new regular discovery destination")
    _require_archive(candidate_archive, lock["candidate_artifact"])
    _require_archive(evidence_archive, lock["evidence_artifact"])
    created = False
    try:
        with zipfile.ZipFile(candidate_archive) as bundle:
            rows = _safe_zip_rows(bundle, 2 * 1024**3 + 16 * 1024**2)
            guest_raw = _read_member(bundle, rows, "evidence/result.json", 8 * 1024**2)
            guest = unique_json_bytes(guest_raw)
            packages = guest.get("packages")
            fingerprint = guest.get("key", {}).get("fingerprint") if isinstance(guest.get("key"), dict) else None
            filenames, _ = validate_packages(packages, fingerprint, lock["package_count"], lock["package_bytes"])
            expected = {"evidence/result.json"} | {"rpms/" + name for name in filenames}
            require(set(rows) == expected, "candidate artifact contains unexpected or missing members")
            destination.mkdir(mode=0o700)
            created = True
            rpm_root = destination / "rpms"
            rpm_root.mkdir(mode=0o700)
            for package in packages:
                row = rows["rpms/" + package["filename"]]
                require(row.file_size == package["bytes"], "candidate RPM length changed")
                target = rpm_root / package["filename"]
                checksum, total = hashlib.sha256(), 0
                with bundle.open(row) as source, target.open("xb") as output:
                    while chunk := source.read(1024**2):
                        total += len(chunk)
                        require(total <= package["bytes"], "candidate RPM exceeded its bound")
                        checksum.update(chunk)
                        output.write(chunk)
                require(total == package["bytes"] and checksum.hexdigest() == package["sha256"],
                        "candidate RPM bytes changed")
                target.chmod(0o600)
            (destination / "guest-result.json").write_bytes(guest_raw)
        with zipfile.ZipFile(evidence_archive) as bundle:
            rows = _safe_zip_rows(bundle, 64 * 1024**2)
            require("result.json" in rows and "input-bindings.json" in rows,
                    "discovery evidence lacks its summary or input bindings")
            summary_raw = _read_member(bundle, rows, "result.json", 1024**2)
            bindings_raw = _read_member(bundle, rows, "input-bindings.json", 1024**2)
            (destination / "summary.json").write_bytes(summary_raw)
            (destination / "input-bindings.json").write_bytes(bindings_raw)
        return unique_json_bytes(summary_raw), unique_json_bytes(bindings_raw), guest
    except BaseException:
        if created:
            shutil.rmtree(destination)
        raise


def _expected_bindings(root, requirements_path, variant):
    root = Path(root)
    require_variant(variant)
    trust_path = "image/hyprland/fedora-package-trust.json"
    trust = unique_json(root / trust_path)
    paths = {
        "resolve_packages.py": "image/hyprland/resolve_packages.py",
        "guest_inventory.py": "image/hyprland/guest_inventory.py",
        "build-requirements.json": requirements_path,
        "fedora-package-trust.json": trust_path,
        "fedora-45-primary.asc": trust["key"]["path"],
        "dnf.conf": "image/hyprland/package-dnf.conf",
        "repos/fedora-build.repo": "image/hyprland/fedora-build.repo",
    }
    return {name: digest(root / relative) for name, relative in paths.items()}, trust


def validate_discovery_records(root, lock, summary, bindings, guest, guest_raw,
                               bindings_raw, variant):
    root = Path(root)
    variant = require_variant(variant)
    requirements_path = "image/container/runtime-requirements.json"
    requirements = validate_selection(root, lock, variant)
    expected_bindings, trust = _expected_bindings(
        root, requirements_path, variant)
    expected_summary = {
        "passed", "base", "source_commit", "profile", "requirements_sha256",
        "repository_configuration_sha256", "input_bindings_sha256", "packages",
        "rpm_manifest_sha256", "os_qualified", "scope", "installed_root_nevras",
        "downloaded_root_nevras", "offline_closure_verified",
    }
    require(isinstance(summary, dict) and set(summary) == expected_summary
            and summary.get("passed") is True and summary.get("os_qualified") is False
            and summary.get("source_commit") == lock["source_commit"]
            and summary.get("profile") == lock["profile"]
            and summary.get("base") == trust["source"]["image"]
            and summary.get("requirements_sha256") == digest(root / requirements_path)
            and summary.get("repository_configuration_sha256")
            == expected_bindings["repos/fedora-build.repo"]
            and summary.get("input_bindings_sha256") == hashlib.sha256(bindings_raw).hexdigest()
            and summary.get("rpm_manifest_sha256") == hashlib.sha256(guest_raw).hexdigest()
            and summary.get("packages") == lock["package_count"]
            and summary.get("offline_closure_verified") is True
            and summary.get("scope") == SUMMARY_SCOPE,
            "Fedora discovery summary differs from the selected closure")
    require(set(bindings) == {"source_commit", "profile", "requirements_source", "files"}
            and bindings.get("source_commit") == lock["source_commit"]
            and bindings.get("profile") == lock["profile"]
            and bindings.get("requirements_source") == requirements_path
            and bindings.get("files") == expected_bindings,
            "Fedora discovery input bindings changed")
    expected_guest = {
        "schema", "scope", "base", "key", "requirements", "limits", "commands",
        "packages", "passed", "os_qualified", "installed_root_nevras",
        "downloaded_root_nevras", "offline_closure_verified", "closure_package_count",
        "installed_packages_unchanged", "negative_controls",
    }
    require(isinstance(guest, dict) and set(guest) == expected_guest and guest.get("schema") == 1
            and guest.get("passed") is True and guest.get("os_qualified") is False
            and guest.get("scope") == GUEST_SCOPE and guest.get("base") == trust["source"]["image"]
            and guest.get("key") == trust["key"] and guest.get("requirements") == requirements
            and guest.get("limits") == EXPECTED_LIMITS
            and guest.get("offline_closure_verified") is True
            and guest.get("closure_package_count") == lock["package_count"]
            and guest.get("installed_packages_unchanged") is True
            and guest.get("negative_controls") == {
                "missing_key_rejected": True, "tampered_package_rejected": True},
            "Fedora discovery guest evidence is incomplete")
    _, nevras = validate_packages(guest["packages"], trust["key"]["fingerprint"],
                                  lock["package_count"], lock["package_bytes"])
    roots = guest.get("installed_root_nevras")
    require(isinstance(roots, dict) and list(roots) == requirements["packages"]
            and guest.get("downloaded_root_nevras") == sorted(roots.values())
            and summary.get("installed_root_nevras") == roots
            and summary.get("downloaded_root_nevras") == sorted(roots.values())
            and all(value in nevras for value in roots.values()),
            "Fedora discovery roots are not in the exact signed closure")
    commands = guest.get("commands")
    require(isinstance(commands, list) and commands
            and all(isinstance(row, dict) and set(row) == {"name", "command", "exit_code"}
                    and isinstance(row["name"], str) and isinstance(row["command"], list)
                    and type(row["exit_code"]) is int for row in commands)
            and len({row["name"] for row in commands}) == len(commands)
            and {row["name"] for row in commands}.issuperset({
                "installed-before", "resolve-download", "offline-closure-test",
                "missing-key-control", "tampered-package-control", "installed-after"}),
            "Fedora discovery command evidence is malformed")
    return trust


def _inventory_nevra(row):
    name, epoch, version, release, architecture = row.split("\t")
    epoch_prefix = "" if epoch == "0" else epoch + ":"
    return f"{name}-{epoch_prefix}{version}-{release}.{architecture}"


def _validate_source_inventory_binding(root, lock, variant):
    """Bind the retained inventory to the selected producer attestation."""
    root = Path(root).resolve()
    variant = require_variant(variant)
    plan = lock.get("source_package_plan")
    inventory = plan.get("inventory") if isinstance(plan, dict) else None
    controller_binding = (plan.get("controller_inputs")
                          if isinstance(plan, dict) else None)
    producer = lock.get("source_image_producer")
    require(plan == EXPECTED_SOURCE_PACKAGE_PLANS[variant]
            and isinstance(inventory, dict)
            and isinstance(controller_binding, dict)
            and producer == SOURCE_IMAGE_PRODUCERS[variant],
            "source inventory or image producer selection changed")
    controller_path = root / controller_binding["path"]
    try:
        before = controller_path.lstat()
        identity = (before.st_dev, before.st_ino, before.st_mode,
                    before.st_nlink, before.st_size, before.st_mtime_ns,
                    before.st_ctime_ns)
        require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
                and controller_path.resolve() == controller_path
                and before.st_size == controller_binding["bytes"],
                "retained source controller input bytes changed")
        raw = controller_path.read_bytes()
        after = controller_path.lstat()
        require((after.st_dev, after.st_ino, after.st_mode,
                 after.st_nlink, after.st_size, after.st_mtime_ns,
                 after.st_ctime_ns) == identity
                and len(raw) == controller_binding["bytes"]
                and hashlib.sha256(raw).hexdigest()
                == controller_binding["sha256"],
                "retained source controller input bytes changed")
    except OSError as error:
        raise ValueError(
            "retained source controller input bytes changed") from error
    controller = unique_json_bytes(raw)
    package_inventory = controller.get("package_inventory")
    require(set(controller) == {
                "schema", "passed", "os_qualified", "source_commit", "variant",
                "base", "preparation_sha256", "payload", "overlay", "fonts",
                "context", "package_inventory",
            }
            and controller.get("schema") == 1
            and controller.get("passed") is True
            and controller.get("os_qualified") is False
            and controller.get("source_commit") == producer["head_sha"]
            and controller.get("variant") == variant
            and isinstance(package_inventory, dict)
            and set(package_inventory) == {
                "entries", "unique_entries", "raw_sha256", "sorted_sha256",
                "identities",
            }
            and package_inventory.get("entries") == inventory["package_count"]
            and package_inventory.get("unique_entries") == inventory["package_count"]
            and package_inventory.get("raw_sha256") == inventory["sha256"]
            and package_inventory.get("sorted_sha256")
            == inventory["canonical_sha256"],
            "retained source image inventory attestation changed")
    return controller


def require_current_source_image(root, lock, images=None, *, variant):
    """Reject a retained runtime candidate after the shared image selector moves."""
    from image.boot.inputs import require_desktop_image
    from image.desktop.controller_inputs import load_controller_inputs

    root = Path(root).resolve()
    variant = require_variant(variant)
    validate_selection(root, lock, variant)
    if images is None:
        images = unique_json(root / "image/desktop-images.lock.json")
    pins = unique_json(root / "image/base-images.json")
    manifest = require_desktop_image(images, pins, variant)
    try:
        selected = images["images"][variant]
        producer = lock["source_image_producer"]
        inventory = lock["source_package_plan"]["inventory"]
        controller_binding = lock["source_package_plan"]["controller_inputs"]
    except (KeyError, TypeError) as error:
        raise ValueError("malformed container-runtime source image binding") from error
    if (selected.get("run_id") != producer["run_id"]
            or selected.get("tested_commit") != producer["head_sha"]
            or manifest.get("source_commit") != producer["head_sha"]
            or inventory.get("run_id") != producer["run_id"]
            or selected.get("controller_inputs") != {
                "bytes": controller_binding["bytes"],
                "sha256": controller_binding["sha256"],
                "producer_bound": True,
            }
            or manifest.get("controller_inputs_sha256")
            != controller_binding["sha256"]):
        raise ValueError("stale-container-runtime-source-image")
    controller = load_controller_inputs(root, images, manifest, variant)
    if controller != _validate_source_inventory_binding(root, lock, variant):
        raise ValueError("current source image inventory attestation changed")
    return selected


def validate_download_metadata(root, lock, images, records, variant):
    """Reject every hosted metadata mismatch before downloading ZIP bytes."""
    require(isinstance(records, dict) and set(records) == {
                "candidate_run", "candidate_artifact", "evidence_artifact",
                "source_run", "source_artifact",
            }, "hosted download metadata set changed")
    variant = require_variant(variant)
    validate_selection(root, lock, variant)
    try:
        selected = images["images"][variant]
    except (KeyError, TypeError) as error:
        raise ValueError("desktop image download selection changed") from error
    validate_workflow_metadata(records["candidate_run"], lock)
    validate_artifact_metadata(
        records["candidate_artifact"], lock["candidate_artifact"], lock)
    validate_artifact_metadata(
        records["evidence_artifact"], lock["evidence_artifact"], lock)
    validate_source_workflow_metadata(records["source_run"], selected, lock)
    validate_source_artifact_metadata(
        records["source_artifact"], selected, lock)
    return require_current_source_image(
        root, lock, images, variant=variant)


def validate_source_package_plan(root, lock, signed_roots, variant):
    """Bind the exact source inventory and accept only its reviewed empty transaction."""
    root = Path(root)
    plan = lock.get("source_package_plan")
    variant = require_variant(variant)
    require(plan == EXPECTED_SOURCE_PACKAGE_PLANS[variant]
            and isinstance(signed_roots, dict)
            and signed_roots == plan["requested_root_nevras"],
            "signed roots differ from the reviewed source package plan")
    _validate_source_inventory_binding(root, lock, variant)
    inventory = plan["inventory"]
    path = root / inventory["path"]
    require(path.is_file() and not path.is_symlink() and path.resolve().is_relative_to(root)
            and path.stat().st_size == inventory["bytes"] and digest(path) == inventory["sha256"],
            "retained source-image package inventory changed")
    raw = path.read_bytes()
    rows = parse_inventory(raw)
    require(len(rows) == inventory["package_count"]
            and inventory_digest(raw) == inventory["canonical_sha256"],
            "retained source-image package inventory is not canonicalizable as reviewed")
    requested_identities = {}
    for name, expected_nevra in plan["requested_root_nevras"].items():
        matches = [row for row in rows if row.split("\t", 1)[0] == name]
        require(len(matches) == 1 and _inventory_nevra(matches[0]) == expected_nevra,
                "selected source image lacks an exact signed runtime root")
        requested_identities[name] = matches[0]
    require(plan["additive_nevras"] == [] and plan["replacements_allowed"] is False,
            "only the reviewed empty source-aware RPM transaction is accepted")
    return {
        "source_inventory_sha256": inventory["canonical_sha256"],
        "source_package_count": inventory["package_count"],
        "requested_root_nevras": plan["requested_root_nevras"],
        "requested_root_identities": requested_identities,
        "additive_nevras": plan["additive_nevras"],
        "replacements_allowed": plan["replacements_allowed"],
    }


def validate_runsc_tree(root, inventory):
    root = Path(root)
    require(root.is_dir() and not root.is_symlink() and root.resolve() == root,
            "runsc extraction root is unsafe")
    entries = inventory.get("entries") if isinstance(inventory, dict) else None
    require(isinstance(entries, list) and entries, "runsc inventory is empty")
    expected = {row.get("path") for row in entries if isinstance(row, dict)}
    observed = {path.relative_to(root).as_posix() for path in root.rglob("*")}
    require(None not in expected and len(expected) == len(entries) and observed == expected,
            "runsc extraction differs from the authenticated inventory")
    files = {}
    for row in entries:
        relative = row["path"]
        require(not relative.startswith("/") and ".." not in Path(relative).parts,
                "runsc inventory path escapes its root")
        path = root / relative
        info = path.lstat()
        require(not path.is_symlink() and stat.S_IMODE(info.st_mode) == row["mode"],
                "runsc extracted mode or type changed")
        if row.get("type") == "5":
            require(stat.S_ISDIR(info.st_mode), "runsc directory became another type")
        else:
            require(row.get("type") == "0" and stat.S_ISREG(info.st_mode)
                    and info.st_size == row.get("bytes") and digest(path) == row.get("sha256"),
                    "runsc file bytes changed")
            files[relative] = {"sha256": row["sha256"], "mode": row["mode"],
                               "bytes": row["bytes"]}
    return files


def input_inventory(root):
    root = Path(root)
    require(root.is_dir() and not root.is_symlink() and root.resolve() == root,
            "prepared input root is unsafe")
    result = {}
    for path in sorted(root.rglob("*")):
        relative = path.relative_to(root).as_posix()
        info = path.lstat()
        require(not path.is_symlink() and (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode)),
                "prepared input contains a link or special member")
        if stat.S_ISREG(info.st_mode):
            result[relative] = {"bytes": info.st_size, "sha256": digest(path),
                                "mode": stat.S_IMODE(info.st_mode)}
    return result


def parse_cgroup_rows(raw, label, required):
    """Parse one cgroup key/value file without accepting ambiguous rows."""
    require(isinstance(raw, str) and raw.strip(), label + " are missing")
    rows = {}
    for line in raw.splitlines():
        fields = line.split()
        require(len(fields) == 2 and fields[0] not in rows and fields[1].isdigit(),
                label + " are malformed")
        rows[fields[0]] = fields[1]
    require(set(required).issubset(rows), label + " omit required fields")
    return rows


def validate_cgroup_statistics(final, label):
    """Require stable kernel fields while allowing numeric extension rows."""
    events = parse_cgroup_rows(
        final.get("memory.events") if isinstance(final, dict) else None,
        label + " memory events", MEMORY_EVENTS_BASELINE)
    cpu = parse_cgroup_rows(
        final.get("cpu.stat") if isinstance(final, dict) else None,
        label + " CPU statistics", {"usage_usec"})
    require(all(events[name] == "0"
                for name in ("oom", "oom_kill", "oom_group_kill")),
            label + " reports an out-of-memory event")
    return events, cpu


def _canonical_cgroup_path(value):
    """Accept a bounded canonical path without restricting kernel leaf punctuation."""
    if not isinstance(value, str):
        return False
    try:
        encoded = value.encode("utf-8")
    except UnicodeEncodeError:
        return False
    if (not encoded or len(encoded) > MAX_CGROUP_PATH_BYTES
            or not value.startswith("/") or value == "/" or "//" in value):
        return False
    parts = value.removeprefix("/").split("/")
    return all(part and part not in (".", "..")
               and part.isprintable()
               for part in parts)


def _cgroup_identity_path(identity):
    """Authenticate and parse one retained bounded /proc/self/cgroup value."""
    require(isinstance(identity, dict)
            and set(identity) == {"hex", "bytes", "sha256"},
            "installer cgroup identity evidence is incomplete")
    raw_hex = identity.get("hex")
    require(isinstance(raw_hex, str) and raw_hex,
            "installer cgroup identity evidence is incomplete")
    try:
        encoded = bytes.fromhex(raw_hex)
    except ValueError as error:
        raise ValueError("installer cgroup identity evidence is malformed") from error
    require(raw_hex == encoded.hex()
            and type(identity.get("bytes")) is int
            and 0 < len(encoded) <= MAX_CGROUP_IDENTITY_BYTES
            and identity.get("bytes") == len(encoded)
            and identity.get("sha256") == hashlib.sha256(encoded).hexdigest(),
            "installer cgroup identity evidence is incomplete")
    try:
        raw = encoded.decode("utf-8")
    except UnicodeDecodeError as error:
        raise ValueError("installer cgroup identity is not UTF-8") from error
    row = raw[:-1] if raw.endswith("\n") else raw
    require(row and "\n" not in row and "\r" not in row,
            "installer must report one unified cgroup")
    fields = row.split(":", 2)
    require(len(fields) == 3 and fields[:2] == ["0", ""]
            and _canonical_cgroup_path(fields[2]),
            "installer cgroup identity evidence is malformed")
    return fields[2]


def validate_install_resources(record, requested_parent=None):
    final = record.get("cgroup_final") if isinstance(record, dict) else None
    observed = record.get("observed_cgroup") if isinstance(record, dict) else None
    expected_final = set(INSTALL_DIRECT_LIMITS) | {
        "memory.peak", "memory.events", "cpu.stat",
    }
    require(isinstance(record, dict)
            and _canonical_cgroup_path(observed)
            and _cgroup_identity_path(record.get("cgroup_identity")) == observed
            and (requested_parent is None
                 or (_canonical_cgroup_path(requested_parent)
                     and (observed == requested_parent
                          or observed.startswith(requested_parent + "/"))))
            and record.get("limits") == INSTALL_DIRECT_LIMITS
            and isinstance(final, dict) and set(final) == expected_final
            and all(final.get(name) == value
                    for name, value in INSTALL_DIRECT_LIMITS.items())
            and isinstance(final.get("memory.peak"), str)
            and final["memory.peak"].isdigit()
            and int(final["memory.peak"])
            <= int(INSTALL_DIRECT_LIMITS["memory.max"]) + 4096
            and isinstance(final.get("cpu.stat"), str),
            "container-runtime installation resource evidence is incomplete")
    validate_cgroup_statistics(final, "container-runtime installation")
    return record


def validate_install_record(record, packages, package_plan, runsc_files, daemon_sha256,
                            requested_parent=None):
    validate_install_resources(record, requested_parent)
    package_nevras = sorted(row["nevra"] for row in packages)
    require(isinstance(record, dict) and record.get("passed") is True
            and record.get("installed") is True and record.get("qualified") is False
            and record.get("os_qualified") is False and record.get("release_qualified") is False
            and record.get("all_base_packages_unchanged") is True
            and record.get("rpm_transaction_empty") is True
            and record.get("source_inventory_sha256") == package_plan["source_inventory_sha256"]
            and record.get("before_inventory_sha256") == package_plan["source_inventory_sha256"]
            and record.get("after_inventory_sha256") == package_plan["source_inventory_sha256"]
            and record.get("requested_root_nevras") == package_plan["requested_root_nevras"]
            and record.get("requested_root_identities") == package_plan["requested_root_identities"]
            and record.get("additive_nevras") == package_plan["additive_nevras"] == []
            and record.get("added_nevras") == [] and record.get("added_package_names") == []
            and record.get("verified_closure_nevras") == package_nevras
            and record.get("daemon_configuration_sha256") == daemon_sha256
            and record.get("runsc_files") == runsc_files,
            "offline container-runtime installation evidence is incomplete")
    return record


def build_contract(root, lock, summary, packages, install, runsc,
                   variant):
    root = Path(root)
    images = unique_json(root / "image/desktop-images.lock.json")
    variant = require_variant(variant)
    selected = require_current_source_image(
        root, lock, images, variant=variant)
    contract = {
        "schema": 1,
        "selected": True,
        "installed": True,
        "qualified": False,
        "os_qualified": False,
        "release_qualified": False,
        "requested_packages": unique_json(
            root / "image/container/runtime-requirements.json")["packages"],
        "discovery": {
            "repository": lock["repository"],
            "workflow": lock["workflow"],
            "profile": lock["profile"],
            "run_id": lock["run_id"],
            "run_attempt": lock["run_attempt"],
            "source_commit": lock["source_commit"],
            "base": summary["base"],
            "requirements_sha256": summary["requirements_sha256"],
            "repository_configuration_sha256": summary["repository_configuration_sha256"],
            "rpm_manifest_sha256": summary["rpm_manifest_sha256"],
            "input_bindings_sha256": summary["input_bindings_sha256"],
            "package_count": len(packages),
            "artifact": {"id": lock["candidate_artifact"]["id"],
                         "name": lock["candidate_artifact"]["name"],
                         "bytes": lock["candidate_artifact"]["bytes"],
                         "sha256": lock["candidate_artifact"]["sha256"]},
        },
        "packages": packages,
        "installation": {
            "image_source_commit": selected["tested_commit"],
            "image_manifest_sha256": selected["manifest_sha256"],
            "image_producer": lock["source_image_producer"],
            "before_inventory_sha256": install["before_inventory_sha256"],
            "after_inventory_sha256": install["after_inventory_sha256"],
            "source_inventory_sha256": install["source_inventory_sha256"],
            "requested_root_nevras": install["requested_root_nevras"],
            "added_nevras": install["added_nevras"],
            "rpm_transaction_empty": install["rpm_transaction_empty"],
            "daemon_configuration_sha256": install["daemon_configuration_sha256"],
        },
        "files": {path: {"sha256": file_sha256}
                  for path, file_sha256 in sorted(runsc["package_files"].items())},
        "runsc_package_sha256": runsc["package_sha256"],
        "runsc_repository_fingerprint": runsc["signing_fingerprint"],
    }
    return contract
