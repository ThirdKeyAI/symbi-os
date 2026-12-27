#!/usr/bin/env python3
"""Authenticate and extract the pinned Syft release on a hosted runner."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tarfile

from image.toolchain.bootstrap_cosign import verify_hash


DOWNLOAD_TIMEOUT = 310
VERIFY_TIMEOUT = 90
VERSION_TIMEOUT = 30
ARCHIVE_MEMBERS = {"CHANGELOG.md", "LICENSE", "README.md", "syft"}


def _pins(root):
    path = root / "image/toolchain/syft.json"
    value = json.loads(path.read_text())
    if (value.get("schema") != 1 or not re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+", value.get("version", ""))
            or not re.fullmatch(r"[a-f0-9]{40}", value.get("source_revision", ""))
            or value.get("release_repository") != "anchore/syft"
            or value.get("oidc_issuer") != "https://token.actions.githubusercontent.com"):
        raise ValueError("Unsupported Syft tool pin")
    return path, value


def _asset_map(pins):
    assets = pins.get("assets")
    if not isinstance(assets, list) or len(assets) != 3:
        raise ValueError("Exactly three Syft release assets are required")
    rows = {}
    for row in assets:
        if (not isinstance(row, dict) or set(row) != {"name", "bytes", "sha256"}
                or row["name"] in rows or type(row["bytes"]) is not int
                or not 0 < row["bytes"] <= 64 * 1024**2
                or not re.fullmatch(r"[a-f0-9]{64}", row["sha256"])):
            raise ValueError("Malformed Syft release asset pin")
        rows[row["name"]] = row
    version = pins["version"].removeprefix("v")
    expected = {
        f"syft_{version}_checksums.txt",
        f"syft_{version}_checksums.txt.sigstore.json",
        f"syft_{version}_linux_amd64.tar.gz",
    }
    if set(rows) != expected:
        raise ValueError("Unexpected Syft release assets")
    return rows


def _download(url, destination, row):
    subprocess.run([
        "curl", "--fail", "--silent", "--show-error", "--location",
        "--proto", "=https", "--proto-redir", "=https", "--tlsv1.2",
        "--connect-timeout", "20", "--max-time", "300", "--limit-rate", "5M",
        "--max-filesize", str(row["bytes"]), "--output", str(destination), url,
    ], check=True, timeout=DOWNLOAD_TIMEOUT)
    verify_hash(destination, row["sha256"], row["bytes"])


def _extract_binary(archive, destination, pins):
    expected = pins["binary"]
    if (set(expected) != {"name", "bytes_maximum", "sha256"}
            or expected["name"] != "syft" or type(expected["bytes_maximum"]) is not int
            or not 1 <= expected["bytes_maximum"] <= 128 * 1024**2
            or not re.fullmatch(r"[a-f0-9]{64}", expected["sha256"])):
        raise ValueError("Malformed Syft binary pin")
    names = set()
    with tarfile.open(archive, "r:gz") as bundle:
        for member in bundle:
            if (member.name in names or member.name not in ARCHIVE_MEMBERS
                    or not member.isfile() or member.linkname
                    or member.size <= 0 or member.size > expected["bytes_maximum"]):
                raise ValueError("Unsafe or unexpected Syft release archive member")
            names.add(member.name)
            if member.name != "syft":
                continue
            source = bundle.extractfile(member)
            if source is None:
                raise ValueError("Missing Syft binary payload")
            digest = hashlib.sha256()
            total = 0
            descriptor = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL
                                 | getattr(os, "O_NOFOLLOW", 0), 0o600)
            try:
                with os.fdopen(descriptor, "wb") as output:
                    while chunk := source.read(1024 * 1024):
                        total += len(chunk)
                        if total > expected["bytes_maximum"]:
                            raise ValueError("Syft binary exceeded its bound")
                        digest.update(chunk)
                        output.write(chunk)
            except BaseException:
                destination.unlink(missing_ok=True)
                raise
    if names != ARCHIVE_MEMBERS:
        destination.unlink(missing_ok=True)
        raise ValueError("Incomplete Syft release archive")
    if digest.hexdigest() != expected["sha256"]:
        destination.unlink(missing_ok=True)
        raise ValueError("Syft binary hash mismatch")
    destination.chmod(0o700)


def bootstrap(root, evidence, cosign):
    if (os.environ.get("GITHUB_ACTIONS") != "true"
            or os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted"):
        raise ValueError("Syft bootstrap requires a hosted runner")
    root = Path(root).resolve()
    evidence = Path(evidence)
    cosign = Path(cosign)
    if not cosign.is_file() or cosign.is_symlink():
        raise ValueError("Authenticated Cosign binary is required")
    pins_path, pins = _pins(root)
    assets = _asset_map(pins)
    directory = root / ".cache/syft-release-tool"
    directory.mkdir(mode=0o700)
    retained = evidence / "syft-bootstrap"
    retained.mkdir()
    shutil.copyfile(pins_path, retained / "pins.json")
    base = f"https://github.com/anchore/syft/releases/download/{pins['version']}"
    for name, row in assets.items():
        _download(f"{base}/{name}", directory / name, row)
    version = pins["version"].removeprefix("v")
    checksums = directory / f"syft_{version}_checksums.txt"
    bundle = directory / f"syft_{version}_checksums.txt.sigstore.json"
    verification = subprocess.run([
        str(cosign), "verify-blob", str(checksums), "--bundle", str(bundle),
        "--certificate-identity", pins["release_identity"],
        "--certificate-oidc-issuer", pins["oidc_issuer"],
        "--certificate-github-workflow-repository", pins["release_repository"],
    ], capture_output=True, text=True, check=False, timeout=VERIFY_TIMEOUT)
    if verification.returncode != 0:
        raise ValueError("Syft release checksum signature verification failed")
    archive_name = f"syft_{version}_linux_amd64.tar.gz"
    checksum_lines = checksums.read_text().splitlines()
    expected_line = assets[archive_name]["sha256"] + "  " + archive_name
    if checksum_lines.count(expected_line) != 1:
        raise ValueError("Signed Syft checksums do not bind the selected archive")
    installed = directory / "syft"
    _extract_binary(directory / archive_name, installed, pins)
    result = subprocess.run([str(installed), "version", "-o", "json"],
                            capture_output=True, text=True, check=False,
                            timeout=VERSION_TIMEOUT)
    if result.returncode != 0:
        raise ValueError("Authenticated Syft binary did not report its version")
    try:
        build = json.loads(result.stdout)
    except json.JSONDecodeError as error:
        raise ValueError("Malformed Syft version report") from error
    observed_version = build.get("version") or build.get("Version")
    observed_commit = build.get("gitCommit") or build.get("GitCommit")
    if observed_version not in (version, pins["version"]) or observed_commit != pins["source_revision"]:
        raise ValueError("Unexpected Syft build identity")
    shutil.copyfile(bundle, retained / bundle.name)
    shutil.copyfile(checksums, retained / checksums.name)
    (retained / "checksum-verification.txt").write_text(verification.stdout)
    (retained / "version.json").write_text(result.stdout)
    (retained / "verification.json").write_text(json.dumps({
        "schema": 1,
        "binary_sha256": pins["binary"]["sha256"],
        "source_revision": pins["source_revision"],
        "release_checksum_signature_verified": True,
        "release_identity": pins["release_identity"],
        "scope": "SPDX generation for exact candidate OCI layouts; no release credentials",
    }, indent=2) + "\n")
    return installed


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path.cwd())
    parser.add_argument("--evidence", type=Path, required=True)
    parser.add_argument("--cosign", type=Path, required=True)
    parser.add_argument("--github-output", type=Path)
    args = parser.parse_args()
    binary = bootstrap(args.root, args.evidence, args.cosign)
    if args.github_output:
        with args.github_output.open("a", encoding="utf-8") as stream:
            stream.write(f"syft={binary}\n")
    print(binary)


if __name__ == "__main__":
    main()
