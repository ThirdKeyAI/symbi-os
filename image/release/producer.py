#!/usr/bin/env python3
"""Build an unsigned, subject-bound release candidate from hosted evidence."""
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
import zipfile

from image.atomic.contract import unpack_oci
from image.release.contract import (
    BUILD_TYPE,
    PROVENANCE_TYPE,
    QUALIFICATION_REPOSITORIES,
    SOURCE_REPOSITORY,
    SOURCE_URI,
    STATEMENT_TYPE,
    digest_path,
    read_json,
    validate_artifact_metadata,
    validate_candidate_bundle,
    validate_qualification,
)
from image.toolchain.reuse import unique_json


ROOT = Path(__file__).resolve().parents[2]
VARIANTS = ("generic", "nvidia")
CARDS = ("p0_03", "p0_04", "p0_05")
CARD_NAMES = {"p0_03": "P0-03", "p0_04": "P0-04", "p0_05": "P0-05"}
QUALIFICATION_INPUTS = {
    "p0_03": (".github/workflows/atomic-boot.yml", "release-p0-03-{variant}"),
    "p0_04": (".github/workflows/landlock-qualification.yml", "release-p0-04-{variant}"),
    "p0_05": (".github/workflows/landlock-qualification.yml", "release-p0-05-{variant}"),
}
MAX_IMAGE_ARTIFACT = 13 * 1024**3
MAX_IMAGE_ARCHIVE = 12 * 1024**3
MAX_QUALIFICATION_ARTIFACT = 8 * 1024**2


def _candidate_tool_paths(cosign_pins, syft_pins):
    version = syft_pins["version"].removeprefix("v")
    return {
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


def _archive_candidate_tools(directory, *, cosign_pins, syft_pins):
    supplied = Path(directory)
    root = supplied.resolve(strict=True)
    if root != supplied.absolute() or not root.is_dir():
        raise ValueError("candidate tool evidence directory must be canonical")
    expected = _candidate_tool_paths(cosign_pins, syft_pins)
    files = []
    observed = set()
    total = 0
    for path in sorted(root.rglob("*")):
        info = path.lstat()
        if stat.S_ISDIR(info.st_mode):
            continue
        relative = path.relative_to(root).as_posix()
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                or path.is_symlink() or relative not in expected
                or info.st_size > 4 * 1024**2):
            raise ValueError("candidate tool evidence contains an unexpected file")
        raw = path.read_bytes()
        total += len(raw)
        if total > 16 * 1024**2:
            raise ValueError("candidate tool evidence exceeds its bound")
        observed.add(relative)
        files.append({
            "path": relative, "bytes": len(raw),
            "sha256": _sha256_bytes(raw),
            "content_base64": base64.b64encode(raw).decode(),
        })
    if observed != expected:
        raise ValueError("complete candidate tool authentication is required")
    return {"schema": 1, "kind": "candidate-tool-authentication-archive",
            "files": files}


def _sha256_bytes(raw):
    return hashlib.sha256(raw).hexdigest()


def _regular(path, maximum, description):
    supplied = Path(path)
    try:
        info = supplied.lstat()
        path = supplied.resolve(strict=True)
    except OSError as error:
        raise ValueError(f"missing {description}") from error
    if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
            or supplied.is_symlink() or path != supplied.absolute()
            or not 0 < info.st_size <= maximum):
        raise ValueError(f"unsafe or oversized {description}")
    return path, info


def _artifact_bytes(path, origin, maximum):
    path, info = _regular(path, maximum, "hosted artifact ZIP")
    if (info.st_size != origin["artifact_size"]
            or "sha256:" + digest_path(path) != origin["artifact_digest"]):
        raise ValueError("hosted artifact ZIP differs from authenticated metadata")
    return path


def _zip_member(row, *, maximum, name, allow_empty=False):
    mode = stat.S_IFMT(row.external_attr >> 16)
    if (row.filename != name or row.flag_bits & 1 or row.is_dir()
            or mode not in (0, stat.S_IFREG)
            or row.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED)
            or not (0 <= row.file_size <= maximum if allow_empty
                    else 0 < row.file_size <= maximum)):
        raise ValueError("unsafe or unexpected hosted artifact ZIP member")


def _write_stream(source, target, expected_size, expected_digest):
    if target.exists() or target.is_symlink():
        raise ValueError("release extraction target already exists")
    digest = hashlib.sha256()
    total = 0
    descriptor = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL
                         | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        with os.fdopen(descriptor, "wb") as output:
            while chunk := source.read(1024 * 1024):
                total += len(chunk)
                if total > expected_size:
                    raise ValueError("release input stream exceeded its bound")
                digest.update(chunk)
                output.write(chunk)
            output.flush()
            os.fsync(output.fileno())
    except BaseException:
        target.unlink(missing_ok=True)
        raise
    if total != expected_size or digest.hexdigest() != expected_digest:
        target.unlink(missing_ok=True)
        raise ValueError("release input stream differs from its authenticated identity")
    return target


def _metadata(input_directory, *, artifact_name, workflow, source_commit,
              source_ref, maximum):
    input_directory = Path(input_directory)
    run = read_json(input_directory / "run.json", maximum=1024**2,
                    description="producer run metadata")
    listing = read_json(input_directory / "artifacts.json", maximum=4 * 1024**2,
                        description="producer artifact metadata")
    run_id = run.get("id")
    origin = validate_artifact_metadata(
        run, listing, run_id=run_id, artifact_name=artifact_name,
        source_commit=source_commit, source_ref=source_ref,
        producer_workflow=workflow,
    )
    if origin["artifact_size"] > maximum:
        raise ValueError("release input artifact exceeds its profile bound")
    _artifact_bytes(input_directory / "artifact.zip", origin, maximum)
    return origin


def _image_manifest(raw, *, variant, source_commit, base):
    manifest = unique_json(raw)
    required = {"schema", "built", "os_qualified", "source_commit", "base",
                "variant", "archive", "preparation_sha256",
                "controller_inputs_sha256"}
    optional = {"media_selection_sha256"}
    if (not required <= set(manifest) or set(manifest) - required - optional
            or manifest.get("schema") != 1 or manifest.get("built") is not True
            or manifest.get("os_qualified") is not False
            or manifest.get("source_commit") != source_commit
            or manifest.get("base") != base or manifest.get("variant") != variant):
        raise ValueError("desktop image manifest is not an exact tagged candidate")
    archive = manifest.get("archive")
    expected_name = f"symbiont-os-{variant}.oci.tar.gz"
    if (not isinstance(archive, dict)
            or set(archive) != {"name", "bytes", "sha256", "image_id"}
            or archive.get("name") != expected_name
            or type(archive.get("bytes")) is not int
            or not 0 < archive["bytes"] <= MAX_IMAGE_ARCHIVE
            or not re.fullmatch(r"[a-f0-9]{64}", archive.get("sha256", ""))
            or not re.fullmatch(r"sha256:[a-f0-9]{64}", archive.get("image_id", ""))):
        raise ValueError("desktop OCI archive identity is malformed")
    for name in ("preparation_sha256", "controller_inputs_sha256"):
        if not re.fullmatch(r"[a-f0-9]{64}", manifest.get(name, "")):
            raise ValueError("desktop image manifest input binding is malformed")
    return manifest


def extract_image(input_directory, destination, *, variant, source_commit,
                  source_ref, base):
    """Authenticate one hosted image ZIP and extract a verified OCI layout."""
    supplied_input = Path(input_directory)
    supplied_destination = Path(destination)
    try:
        input_directory = supplied_input.resolve(strict=True)
        destination_parent = supplied_destination.parent.resolve(strict=True)
    except OSError as error:
        raise ValueError("release image paths require existing canonical parents") from error
    if (input_directory != supplied_input.absolute()
            or destination_parent != supplied_destination.parent.absolute()):
        raise ValueError("release image paths cannot traverse links")
    destination = destination_parent / supplied_destination.name
    if destination.exists() or destination.is_symlink():
        raise ValueError("use a new release image staging directory")
    origin = _metadata(
        input_directory,
        artifact_name=f"desktop-development-image-{variant}",
        workflow=".github/workflows/desktop-image.yml",
        source_commit=source_commit, source_ref=source_ref,
        maximum=MAX_IMAGE_ARTIFACT,
    )
    destination.mkdir(mode=0o700, parents=True)
    try:
        artifact = input_directory / "artifact.zip"
        with zipfile.ZipFile(artifact) as bundle:
            rows = bundle.infolist()
            expected_archive = f"symbiont-os-{variant}.oci.tar.gz"
            if len(rows) != 2 or {row.filename for row in rows} != {
                    "manifest.json", expected_archive}:
                raise ValueError("desktop image artifact has unexpected members")
            by_name = {row.filename: row for row in rows}
            _zip_member(by_name["manifest.json"], maximum=64 * 1024,
                        name="manifest.json")
            raw_manifest = bundle.read("manifest.json")
            manifest = _image_manifest(
                raw_manifest, variant=variant, source_commit=source_commit,
                base=base,
            )
            archive = manifest["archive"]
            _zip_member(by_name[expected_archive], maximum=MAX_IMAGE_ARCHIVE,
                        name=expected_archive)
            if by_name[expected_archive].file_size != archive["bytes"]:
                raise ValueError("desktop image archive length changed")
            archive_path = destination / expected_archive
            with bundle.open(expected_archive) as stream:
                _write_stream(stream, archive_path, archive["bytes"],
                              archive["sha256"])
        layout = destination / "oci"
        observed = unpack_oci(
            archive_path, layout, None, archive["image_id"],
            max_bytes=32 * 1024**3, discover_manifest=True,
        )
        origin.update({
            "manifest_sha256": _sha256_bytes(raw_manifest),
            "archive": {
                "name": archive["name"], "bytes": archive["bytes"],
                "sha256": archive["sha256"],
                "config_digest": archive["image_id"],
                "manifest_digest": observed["manifest_digest"],
            },
        })
        return manifest, origin, layout, archive_path
    except BaseException:
        shutil.rmtree(destination, ignore_errors=True)
        raise


def extract_qualification(input_directory, *, variant, card, subject,
                          source_commit, source_ref):
    workflow, artifact_template = QUALIFICATION_INPUTS[card]
    artifact_name = artifact_template.format(variant=variant)
    origin = _metadata(
        input_directory, artifact_name=artifact_name, workflow=workflow,
        source_commit=source_commit, source_ref=source_ref,
        maximum=MAX_QUALIFICATION_ARTIFACT,
    )
    with zipfile.ZipFile(Path(input_directory) / "artifact.zip") as bundle:
        rows = bundle.infolist()
        supplemental_names = {
            "p0_03": {
                "stage_chain": "stage-chain.json",
                "staging_receipt": "staging-receipt.json",
                "qualification_signature_bundle":
                    "qualification-signature.bundle.json",
                "stage_cosign_authentication":
                    "stage-cosign-authentication.json",
                "stage_crane_authentication":
                    "stage-crane-authentication.json",
                "stage_tool_authentication":
                    "stage-tool-authentication.json",
            },
            "p0_04": {
                "oq_05": "oq-05-review.json",
                "oq_05_cargo_lock": "Cargo.lock",
                "oq_05_cargo_metadata": "cargo-metadata.json",
                "oq_05_cargo_deny": "cargo-deny.json",
                "oq_05_cve_bz_request": "cve-bz-request.bin",
                "oq_05_cve_bz_response": "cve-bz-response.json",
                "oq_05_tool_authentication": "oq-05-tools.json",
            },
            "p0_05": {},
        }[card]
        expected = {"result.json", *supplemental_names.values()}
        if len(rows) != len(expected) or {row.filename for row in rows} != expected:
            raise ValueError("release qualification artifact has unexpected members")
        by_name = {row.filename: row for row in rows}
        for name in expected:
            _zip_member(by_name[name], maximum=4 * 1024**2, name=name,
                        allow_empty=(name == "cargo-deny.json"))
        raw = bundle.read("result.json")
        supplemental = {
            key: bundle.read(name) for key, name in supplemental_names.items()
        }
    report = unique_json(raw)
    raw_supplements = {
        "oq_05_cargo_lock", "oq_05_cargo_deny", "oq_05_cve_bz_request",
    }
    for name, content in supplemental.items():
        if name not in raw_supplements:
            unique_json(content)
    validate_qualification(
        report, card=CARD_NAMES[card], variant=variant, subject=subject,
        source_commit=source_commit,
    )
    return raw, origin, supplemental


def normalize_spdx(document, *, variant, repository, image_digest, subject):
    """Add one exact image package while retaining Syft's package inventory."""
    if (not isinstance(document, dict) or document.get("spdxVersion") != "SPDX-2.3"
            or document.get("dataLicense") != "CC0-1.0"
            or document.get("SPDXID") != "SPDXRef-DOCUMENT"):
        raise ValueError("Syft did not emit an SPDX 2.3 JSON document")
    creation = document.get("creationInfo")
    creators = creation.get("creators") if isinstance(creation, dict) else None
    if (not isinstance(creators, list)
            or not any(isinstance(row, str) and row.startswith("Tool: syft-")
                       for row in creators)
            or not isinstance(creation.get("created"), str)):
        raise ValueError("SPDX document lacks the authenticated Syft identity")
    packages = document.get("packages")
    described = document.get("documentDescribes")
    if not isinstance(packages, list) or not packages or not isinstance(described, list):
        raise ValueError("Syft SPDX package inventory is incomplete")
    package_ids = [row.get("SPDXID") for row in packages if isinstance(row, dict)]
    if (len(package_ids) != len(packages) or len(set(package_ids)) != len(package_ids)
            or any(not isinstance(value, str) for value in package_ids)):
        raise ValueError("Syft SPDX package identifiers are malformed or duplicated")
    root_id = "SPDXRef-SymbiOS-image"
    if root_id in package_ids:
        raise ValueError("Syft SPDX inventory collides with the release root package")
    original_described = list(described)
    if any(value not in package_ids for value in original_described):
        raise ValueError("Syft SPDX described package is missing")
    root_package = {
        "name": repository,
        "SPDXID": root_id,
        "versionInfo": image_digest,
        "downloadLocation": "NOASSERTION",
        "filesAnalyzed": False,
        "primaryPackagePurpose": "OPERATING-SYSTEM",
        "checksums": [{"algorithm": "SHA256", "checksumValue": image_digest[7:]}],
        "externalRefs": [{
            "referenceCategory": "OTHER",
            "referenceType": "symbi-os-image",
            "referenceLocator": subject,
        }],
    }
    result = json.loads(json.dumps(document))
    result["name"] = f"symbi-os-{variant}-{image_digest}"
    result["documentNamespace"] = (
        f"https://thirdkey.ai/symbi-os/sbom/{variant}/{image_digest}"
    )
    result["documentDescribes"] = [root_id]
    result["packages"].append(root_package)
    relationships = result.setdefault("relationships", [])
    if not isinstance(relationships, list):
        raise ValueError("Syft SPDX relationships must be a list")
    for package_id in original_described:
        relationships.append({
            "spdxElementId": root_id,
            "relationshipType": "CONTAINS",
            "relatedSpdxElement": package_id,
        })
    return result


def provenance(*, variant, repository, image_digest, base, source_commit,
               release_tag, workflow_ref, producer_run_id, image_origin,
               spdx_sha256, release_evidence_sha256):
    base_repository, base_digest = base.split("@", 1)
    return {
        "_type": STATEMENT_TYPE,
        "subject": [{"name": repository, "digest": {"sha256": image_digest[7:]}}],
        "predicateType": PROVENANCE_TYPE,
        "predicate": {
            "buildDefinition": {
                "buildType": BUILD_TYPE,
                "externalParameters": {
                    "variant": variant,
                    "releaseTag": release_tag,
                    "repository": repository,
                    "operation": "verify-existing-image",
                    "sourceImage": {
                        "producerWorkflow": image_origin["producer_workflow"],
                        "producerRunId": image_origin["producer_run_id"],
                        "artifactId": image_origin["artifact_id"],
                        "artifactSha256": image_origin["artifact_digest"][7:],
                        "manifestSha256": image_origin["manifest_sha256"],
                        "archiveSha256": image_origin["archive"]["sha256"],
                    },
                    "sbomSha256": spdx_sha256,
                    "releaseEvidenceSha256": release_evidence_sha256,
                },
                "resolvedDependencies": [
                    {"uri": SOURCE_URI, "digest": {"gitCommit": source_commit}},
                    {"uri": base_repository,
                     "digest": {"sha256": base_digest.removeprefix("sha256:")}},
                    {
                        "uri": (SOURCE_REPOSITORY + "/actions/runs/"
                                + str(image_origin["producer_run_id"])
                                + "/artifacts/"
                                + str(image_origin["artifact_id"])),
                        "digest": {
                            "sha256": image_origin["artifact_digest"][7:]
                        },
                    },
                ],
            },
            "runDetails": {
                "builder": {"id": workflow_ref},
                "metadata": {
                    "invocationId": (
                        f"{SOURCE_REPOSITORY}/actions/runs/{producer_run_id}"
                    ),
                },
            },
        },
    }


def _run_syft(binary, layout, output):
    binary, _ = _regular(binary, 128 * 1024**2, "authenticated Syft binary")
    environment = {
        "HOME": str(output.parent), "LANG": "C.UTF-8", "PATH": "/usr/bin:/bin",
        "SYFT_CHECK_FOR_APP_UPDATE": "false", "SYFT_PARALLELISM": "1",
    }
    stdout = output.parent / "syft.stdout.log"
    stderr = output.parent / "syft.stderr.log"
    with stdout.open("xb") as out, stderr.open("xb") as err:
        result = subprocess.run([
            str(binary), "scan", "oci-dir:" + str(layout),
            "--output", "spdx-json=" + str(output),
        ], stdin=subprocess.DEVNULL, stdout=out, stderr=err,
           env=environment, check=False, timeout=1800)
    if result.returncode != 0:
        raise ValueError("authenticated Syft scan failed")
    return read_json(output, maximum=32 * 1024**2,
                     description="Syft SPDX document")


def _write_json(path, document):
    raw = (json.dumps(document, indent=2) + "\n").encode()
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL
                         | getattr(os, "O_NOFOLLOW", 0), 0o644)
    with os.fdopen(descriptor, "wb") as stream:
        stream.write(raw)
    return {"path": str(path), "sha256": _sha256_bytes(raw)}


def _replace_json(path, document):
    temporary = path.with_name(path.name + ".new")
    descriptor = _write_json(temporary, document)
    os.replace(temporary, path)
    descriptor["path"] = str(path)
    return descriptor


def _write_raw(path, raw):
    if not isinstance(raw, bytes) or len(raw) > 4 * 1024**2:
        raise ValueError("bounded supplemental bytes required")
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL
                         | getattr(os, "O_NOFOLLOW", 0), 0o644)
    with os.fdopen(descriptor, "wb") as stream:
        stream.write(raw)
    return {"path": str(path), "sha256": _sha256_bytes(raw)}


def prepare_variant(inputs_root, output_root, *, variant, source_commit,
                    release_tag, producer_run_id, syft):
    if variant not in VARIANTS:
        raise ValueError("unknown release variant")
    if (not re.fullmatch(r"[a-f0-9]{40}", source_commit)
            or not re.fullmatch(r"v[0-9][0-9A-Za-z._-]{0,63}", release_tag)
            or type(producer_run_id) is not int or producer_run_id <= 0):
        raise ValueError("invalid release source or producer identity")
    source_ref = "refs/tags/" + release_tag
    trust = read_json(ROOT / "image/release-trust.json", maximum=1024**2,
                      description="release trust configuration")
    bases = read_json(ROOT / "image/base-images.json", maximum=1024**2,
                      description="base image configuration")
    repository = trust["repositories"][variant]
    base = bases["variants"][variant]["image"]
    output_root = Path(output_root)
    if output_root.exists() or output_root.is_symlink():
        raise ValueError("use a new release variant output directory")
    output_root.mkdir(mode=0o700, parents=True)
    staging = output_root / ".staging"
    staging.mkdir(mode=0o700)
    try:
        _, origin, layout, archive_path = extract_image(
            Path(inputs_root) / variant / "image", staging / "image",
            variant=variant, source_commit=source_commit,
            source_ref=source_ref, base=base,
        )
        subject = repository + "@" + origin["archive"]["manifest_digest"]
        image_digest = origin["archive"]["manifest_digest"]
        raw_spdx = staging / "syft.raw.spdx.json"
        scanned = _run_syft(syft, layout, raw_spdx)
        normalized = normalize_spdx(
            scanned, variant=variant, repository=repository,
            image_digest=image_digest, subject=subject,
        )
        workflow_ref = (
            f"{SOURCE_REPOSITORY}/.github/workflows/"
            f"release-candidate.yml@{source_ref}"
        )
        spdx_sha256 = _sha256_bytes(
            (json.dumps(normalized, indent=2) + "\n").encode()
        )
        documents = {"spdx": ("sbom.spdx.json", normalized)}
        origins = {"image": origin}
        raw_documents = {}
        for card in CARDS:
            raw, qualification_origin, supplemental = extract_qualification(
                Path(inputs_root) / variant / card, variant=variant, card=card,
                subject=subject, source_commit=source_commit,
                source_ref=source_ref,
            )
            documents[card] = (card.replace("_", "-") + ".json", unique_json(raw))
            names = {
                "stage_chain": "stage-chain.json",
                "staging_receipt": "staging-receipt.json",
                "qualification_signature_bundle":
                    "qualification-signature.bundle.json",
                "stage_cosign_authentication":
                    "stage-cosign-authentication.json",
                "stage_crane_authentication":
                    "stage-crane-authentication.json",
                "stage_tool_authentication":
                    "stage-tool-authentication.json",
                "oq_05": "oq-05-review.json",
                "oq_05_cargo_lock": "Cargo.lock",
                "oq_05_cargo_metadata": "cargo-metadata.json",
                "oq_05_cargo_deny": "cargo-deny.json",
                "oq_05_cve_bz_request": "cve-bz-request.bin",
                "oq_05_cve_bz_response": "cve-bz-response.json",
                "oq_05_tool_authentication": "oq-05-tools.json",
            }
            for name, content in supplemental.items():
                raw_documents[name] = (names[name], content)
            origins[card] = qualification_origin
        qualification_subject = documents["p0_03"][1]["qualification_image_ref"]
        evidence = {}
        for name, (filename, document) in documents.items():
            path = output_root / filename
            descriptor = _write_json(path, document)
            descriptor["path"] = f"{variant}/{filename}"
            evidence[name] = descriptor
        for name, (filename, raw) in raw_documents.items():
            path = output_root / filename
            descriptor = _write_raw(path, raw)
            descriptor["path"] = f"{variant}/{filename}"
            evidence[name] = descriptor
        release_evidence_sha256 = {
            name: descriptor["sha256"] for name, descriptor in sorted(evidence.items())
            if name != "spdx"
        }
        provenance_document = provenance(
            variant=variant, repository=repository,
            image_digest=image_digest, base=base,
            source_commit=source_commit, release_tag=release_tag,
            workflow_ref=workflow_ref, producer_run_id=producer_run_id,
            image_origin=origin, spdx_sha256=spdx_sha256,
            release_evidence_sha256=release_evidence_sha256,
        )
        provenance_path = output_root / "provenance.json"
        provenance_descriptor = _write_json(provenance_path, provenance_document)
        provenance_descriptor["path"] = f"{variant}/provenance.json"
        evidence["provenance"] = provenance_descriptor
        entry = {
            "repository": repository,
            "subject": subject,
            "qualification_subject": qualification_subject,
            "base": base,
            "image_origin": origin,
            "qualification_origins": {name: origins[name] for name in CARDS},
            "evidence": evidence,
        }
        _write_json(output_root / "entry.json", entry)
        # The protected publisher re-downloads the authenticated image artifact.
        # Candidate output retains only bounded public evidence and origin IDs.
        shutil.rmtree(staging)
        return entry
    except BaseException:
        shutil.rmtree(output_root, ignore_errors=True)
        raise


def assemble(candidate_root, *, source_commit, release_tag, producer_run_id,
             cosign_pins=None, crane_pins=None, runtime_lock=None,
             syft_pins=None):
    candidate_root = Path(candidate_root)
    trust = read_json(ROOT / "image/release-trust.json", maximum=1024**2,
                      description="release trust configuration")
    source_ref = "refs/tags/" + release_tag
    workflow_ref = (
        f"{SOURCE_REPOSITORY}/.github/workflows/release-candidate.yml@{source_ref}"
    )
    gate_workflow_ref = (
        f"{SOURCE_REPOSITORY}/.github/workflows/release-images.yml@{source_ref}"
    )
    cosign_config = cosign_pins or read_json(
        ROOT / "image/toolchain/cosign.json", maximum=1024**2,
        description="Cosign pin configuration",
    )
    syft_config = syft_pins or read_json(
        ROOT / "image/toolchain/syft.json", maximum=1024**2,
        description="Syft pin configuration",
    )
    tool_directory = candidate_root / "candidate-tool-authentication"
    tool_document = _archive_candidate_tools(
        tool_directory, cosign_pins=cosign_config, syft_pins=syft_config,
    )
    tool_path = candidate_root / "candidate-tool-authentication.json"
    tool_descriptor = _write_json(tool_path, tool_document)
    tool_descriptor["path"] = tool_path.name
    shutil.rmtree(tool_directory)
    variants = {}
    for variant in VARIANTS:
        entry = read_json(candidate_root / variant / "entry.json", maximum=1024**2,
                          description=f"{variant} candidate entry")
        provenance_path = candidate_root / entry["evidence"]["provenance"]["path"]
        provenance_document = read_json(
            provenance_path, maximum=4 * 1024**2,
            description=f"{variant} candidate provenance",
        )
        provenance_document["predicate"]["buildDefinition"][
            "externalParameters"
        ]["toolAuthenticationSha256"] = tool_descriptor["sha256"]
        provenance_descriptor = _replace_json(
            provenance_path, provenance_document,
        )
        entry["evidence"]["provenance"]["sha256"] = provenance_descriptor["sha256"]
        _replace_json(candidate_root / variant / "entry.json", entry)
        variants[variant] = entry
    manifest = {
        "schema": 1,
        "purpose": "release",
        "release_tag": release_tag,
        "source": {"repository": SOURCE_REPOSITORY, "commit": source_commit},
        "workflow_ref": workflow_ref,
        "gate_workflow_ref": gate_workflow_ref,
        "public_key_sha256": trust["public_key_sha256"],
        "candidate_tool_authentication": tool_descriptor,
        "variants": variants,
    }
    path = candidate_root / "manifest.json"
    _write_json(path, manifest)
    validate_candidate_bundle(
        path, candidate_root,
        expected_purpose="release", expected_source_commit=source_commit,
        expected_tag=release_tag, expected_workflow_ref=workflow_ref,
        expected_gate_workflow_ref=gate_workflow_ref,
        expected_producer_run_id=producer_run_id,
        cosign_pins=cosign_pins, crane_pins=crane_pins,
        runtime_lock=runtime_lock, syft_pins=syft_pins,
    )
    return manifest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)
    variant = subparsers.add_parser("prepare-variant")
    variant.add_argument("--inputs-root", type=Path, required=True)
    variant.add_argument("--output", type=Path, required=True)
    variant.add_argument("--variant", choices=VARIANTS, required=True)
    variant.add_argument("--source-commit", required=True)
    variant.add_argument("--release-tag", required=True)
    variant.add_argument("--producer-run-id", type=int, required=True)
    variant.add_argument("--syft", type=Path, required=True)
    combine = subparsers.add_parser("assemble")
    combine.add_argument("--candidate-root", type=Path, required=True)
    combine.add_argument("--source-commit", required=True)
    combine.add_argument("--release-tag", required=True)
    combine.add_argument("--producer-run-id", type=int, required=True)
    args = parser.parse_args()
    if args.command == "prepare-variant":
        result = prepare_variant(
            args.inputs_root, args.output, variant=args.variant,
            source_commit=args.source_commit, release_tag=args.release_tag,
            producer_run_id=args.producer_run_id, syft=args.syft,
        )
    else:
        result = assemble(
            args.candidate_root, source_commit=args.source_commit,
            release_tag=args.release_tag, producer_run_id=args.producer_run_id,
        )
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
