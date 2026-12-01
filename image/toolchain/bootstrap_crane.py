#!/usr/bin/env python3
"""Authenticate and extract the pinned Crane registry client."""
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


MEMBERS = {"LICENSE", "README.md", "crane", "gcrane", "krane"}


def _pins(root):
    path = root / "image/toolchain/crane.json"
    pins = json.loads(path.read_text())
    if (pins.get("schema") != 1
            or not re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+", pins.get("version", ""))
            or not re.fullmatch(r"[a-f0-9]{40}", pins.get("source_revision", ""))
            or pins.get("source_repository") != "github.com/google/go-containerregistry"):
        raise ValueError("unsupported Crane tool pin")
    return path, pins


def _asset(row, expected_name, maximum):
    if (not isinstance(row, dict) or set(row) != {"name", "bytes", "sha256"}
            or row["name"] != expected_name or type(row["bytes"]) is not int
            or not 0 < row["bytes"] <= maximum
            or not re.fullmatch(r"[a-f0-9]{64}", row["sha256"])):
        raise ValueError("malformed Crane release asset pin")


def _download(url, destination, row):
    subprocess.run([
        "curl", "--fail", "--silent", "--show-error", "--location",
        "--proto", "=https", "--proto-redir", "=https", "--tlsv1.2",
        "--connect-timeout", "20", "--max-time", "300", "--limit-rate", "5M",
        "--max-filesize", str(row["bytes"]), "--output", str(destination), url,
    ], check=True, timeout=310)
    verify_hash(destination, row["sha256"], row["bytes"])


def _extract(archive, destination, expected):
    if (not isinstance(expected, dict)
            or set(expected) != {"name", "bytes_maximum", "sha256"}
            or expected["name"] != "crane"
            or type(expected["bytes_maximum"]) is not int
            or not 0 < expected["bytes_maximum"] <= 128 * 1024**2
            or not re.fullmatch(r"[a-f0-9]{64}", expected["sha256"])):
        raise ValueError("malformed Crane binary pin")
    names = set()
    observed = None
    with tarfile.open(archive, "r:gz") as bundle:
        for member in bundle:
            if (member.name in names or member.name not in MEMBERS
                    or not member.isfile() or member.linkname
                    or not 0 < member.size <= expected["bytes_maximum"]):
                raise ValueError("unsafe or unexpected Crane archive member")
            names.add(member.name)
            if member.name != "crane":
                continue
            source = bundle.extractfile(member)
            if source is None:
                raise ValueError("missing Crane binary payload")
            descriptor = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL
                                 | getattr(os, "O_NOFOLLOW", 0), 0o700)
            digest = hashlib.sha256()
            total = 0
            try:
                with os.fdopen(descriptor, "wb") as output:
                    while chunk := source.read(1024 * 1024):
                        total += len(chunk)
                        if total > expected["bytes_maximum"]:
                            raise ValueError("Crane binary exceeded its bound")
                        digest.update(chunk)
                        output.write(chunk)
            except BaseException:
                destination.unlink(missing_ok=True)
                raise
            observed = digest.hexdigest()
    if names != MEMBERS or observed != expected["sha256"]:
        destination.unlink(missing_ok=True)
        raise ValueError("Crane release archive or binary hash mismatch")


def bootstrap(root, evidence, verifier):
    if (os.environ.get("GITHUB_ACTIONS") != "true"
            or os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted"):
        raise ValueError("Crane bootstrap requires a hosted runner")
    verifier = Path(verifier)
    if not verifier.is_file() or verifier.is_symlink():
        raise ValueError("authenticated SLSA verifier is required")
    root = Path(root).resolve()
    evidence = Path(evidence)
    pins_path, pins = _pins(root)
    _asset(pins.get("archive"), "go-containerregistry_Linux_x86_64.tar.gz", 64 * 1024**2)
    _asset(pins.get("provenance"), "multiple.intoto.jsonl", 4 * 1024**2)
    directory = root / ".cache/crane-release-tool"
    directory.mkdir(mode=0o700)
    retained = evidence / "crane-bootstrap"
    retained.mkdir()
    shutil.copyfile(pins_path, retained / "pins.json")
    base = ("https://github.com/google/go-containerregistry/releases/download/"
            + pins["version"])
    for key in ("archive", "provenance"):
        row = pins[key]
        _download(base + "/" + row["name"], directory / row["name"], row)
    verification = subprocess.run([
        str(verifier), "verify-artifact", str(directory / pins["archive"]["name"]),
        "--provenance-path", str(directory / pins["provenance"]["name"]),
        "--source-uri", pins["source_repository"],
        "--source-tag", pins["version"],
    ], capture_output=True, text=True, check=False, timeout=120)
    if verification.returncode != 0:
        raise ValueError("Crane SLSA provenance verification failed")
    installed = directory / "crane"
    _extract(directory / pins["archive"]["name"], installed, pins["binary"])
    version = subprocess.run([str(installed), "version"], capture_output=True,
                             text=True, check=False, timeout=30)
    if version.returncode != 0 or pins["version"].removeprefix("v") not in version.stdout:
        raise ValueError("unexpected Crane build identity")
    shutil.copyfile(directory / pins["provenance"]["name"],
                    retained / pins["provenance"]["name"])
    (retained / "slsa-verification.txt").write_text(verification.stdout)
    (retained / "version.txt").write_text(version.stdout)
    (retained / "verification.json").write_text(json.dumps({
        "schema": 1, "binary_sha256": pins["binary"]["sha256"],
        "source_revision": pins["source_revision"],
        "slsa_provenance_verified_before_execution": True,
        "scope": "Exact OCI layout publication and immutable tag promotion",
    }, indent=2) + "\n")
    return installed


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path.cwd())
    parser.add_argument("--evidence", type=Path, required=True)
    parser.add_argument("--verifier", type=Path, required=True)
    parser.add_argument("--github-output", type=Path)
    args = parser.parse_args()
    binary = bootstrap(args.root, args.evidence, args.verifier)
    if args.github_output:
        with args.github_output.open("a", encoding="utf-8") as stream:
            stream.write(f"crane={binary}\n")
    print(binary)


if __name__ == "__main__":
    main()
