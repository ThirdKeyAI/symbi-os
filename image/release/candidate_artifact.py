#!/usr/bin/env python3
"""Fetch and safely extract an exact release-candidate artifact."""
import argparse
import os
from pathlib import Path, PurePosixPath
import shutil
import stat
import zipfile

from image.release.fetch_inputs import fetch_one


MAXIMUM = 256 * 1024**2


def extract(archive, destination):
    destination = Path(destination)
    if destination.exists() or destination.is_symlink():
        raise ValueError("candidate extraction destination must be new")
    destination.mkdir(mode=0o700, parents=True)
    total = 0
    names = set()
    try:
        with zipfile.ZipFile(archive) as bundle:
            rows = bundle.infolist()
            if not 1 <= len(rows) <= 128:
                raise ValueError("candidate artifact member count is outside its bound")
            for row in rows:
                portable = PurePosixPath(row.filename)
                mode = stat.S_IFMT(row.external_attr >> 16)
                if (row.filename in names or portable.is_absolute()
                        or ".." in portable.parts or "\\" in row.filename
                        or row.flag_bits & 1
                        or row.compress_type not in (zipfile.ZIP_STORED,
                                                     zipfile.ZIP_DEFLATED)):
                    raise ValueError("candidate artifact contains an unsafe member")
                names.add(row.filename)
                target = destination.joinpath(*portable.parts)
                if row.is_dir():
                    if mode not in (0, stat.S_IFDIR):
                        raise ValueError("candidate directory has an unsafe mode")
                    target.mkdir(mode=0o700, parents=True, exist_ok=True)
                    continue
                if mode not in (0, stat.S_IFREG) or not 0 < row.file_size <= 32 * 1024**2:
                    raise ValueError("candidate artifact file is unsafe or oversized")
                total += row.file_size
                if total > MAXIMUM:
                    raise ValueError("candidate artifact exceeds its extraction bound")
                target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                descriptor = os.open(
                    target, os.O_WRONLY | os.O_CREAT | os.O_EXCL
                    | getattr(os, "O_NOFOLLOW", 0), 0o600,
                )
                with bundle.open(row) as source, os.fdopen(descriptor, "wb") as output:
                    copied = 0
                    while chunk := source.read(1024 * 1024):
                        copied += len(chunk)
                        if copied > row.file_size:
                            raise ValueError("candidate member exceeded its declared size")
                        output.write(chunk)
                    if copied != row.file_size:
                        raise ValueError("candidate member length changed")
    except BaseException:
        shutil.rmtree(destination, ignore_errors=True)
        raise
    if not (destination / "manifest.json").is_file():
        shutil.rmtree(destination, ignore_errors=True)
        raise ValueError("candidate artifact lacks its manifest")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--origin", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--run-id", type=int, required=True)
    parser.add_argument("--source-commit", required=True)
    parser.add_argument("--release-tag", required=True)
    args = parser.parse_args()
    fetch_one(
        args.origin, run_id=args.run_id,
        artifact_name="symbi-os-release-evidence",
        workflow=".github/workflows/release-candidate.yml",
        source_commit=args.source_commit,
        source_ref="refs/tags/" + args.release_tag,
        maximum=MAXIMUM,
    )
    extract(args.origin / "artifact.zip", args.output)


if __name__ == "__main__":
    main()
