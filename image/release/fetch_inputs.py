#!/usr/bin/env python3
"""Fetch exact GitHub Actions inputs for a tagged release candidate."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import selectors
import subprocess
import time

from image.release.contract import validate_artifact_metadata
from image.release.producer import QUALIFICATION_INPUTS, VARIANTS


SOURCE_REPOSITORY = "ThirdKeyAI/symbi-os"
IMAGE_WORKFLOW = ".github/workflows/desktop-image.yml"
MAX_METADATA = 4 * 1024**2


def _positive(value):
    value = str(value)
    if not re.fullmatch(r"[1-9][0-9]*", value):
        raise ValueError("positive GitHub Actions run ID required")
    return int(value)


def _gh_json(endpoint):
    result = subprocess.run(
        ["gh", "api", endpoint], stdin=subprocess.DEVNULL,
        capture_output=True, check=False, timeout=120,
        env={key: value for key, value in os.environ.items()
             if key in {"GH_TOKEN", "GITHUB_TOKEN", "PATH", "HOME", "LANG"}},
    )
    if result.returncode != 0 or not 0 < len(result.stdout) <= MAX_METADATA:
        raise ValueError("GitHub metadata request failed or exceeded its bound")
    try:
        value = json.loads(result.stdout)
    except json.JSONDecodeError as error:
        raise ValueError("GitHub returned malformed metadata") from error
    if not isinstance(value, dict):
        raise ValueError("GitHub metadata must be an object")
    return value


def _write_json(path, value):
    path.write_text(json.dumps(value, indent=2) + "\n")


def _download(endpoint, path, expected_size, expected_digest):
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL
                         | getattr(os, "O_NOFOLLOW", 0), 0o600)
    digest = hashlib.sha256()
    total = 0
    try:
        with os.fdopen(descriptor, "wb") as output:
            process = subprocess.Popen(
                ["gh", "api", endpoint], stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                env={key: value for key, value in os.environ.items()
                     if key in {"GH_TOKEN", "GITHUB_TOKEN", "PATH", "HOME", "LANG"}},
            )
            if process.stdout is None:
                process.kill()
                raise ValueError("GitHub artifact stream was not created")
            if process.stderr is None:
                process.kill()
                raise ValueError("GitHub artifact error stream was not created")
            deadline = time.monotonic() + 1800
            stderr = bytearray()
            stderr_total = 0
            selector = selectors.DefaultSelector()
            selector.register(process.stdout, selectors.EVENT_READ, "stdout")
            selector.register(process.stderr, selectors.EVENT_READ, "stderr")
            try:
                while selector.get_map():
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise TimeoutError("GitHub artifact download timed out")
                    events = selector.select(min(remaining, 5))
                    for key, _ in events:
                        chunk = os.read(key.fd, 1024 * 1024)
                        if not chunk:
                            selector.unregister(key.fileobj)
                            continue
                        if key.data == "stderr":
                            stderr_total += len(chunk)
                            if stderr_total > 1024**2:
                                raise ValueError(
                                    "GitHub artifact error output exceeded its bound"
                                )
                            stderr.extend(chunk[:max(0, 8192 - len(stderr))])
                            continue
                        total += len(chunk)
                        if total > expected_size:
                            raise ValueError(
                                "GitHub artifact exceeded authenticated length"
                            )
                        digest.update(chunk)
                        output.write(chunk)
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError("GitHub artifact download timed out")
                returncode = process.wait(timeout=remaining)
            except BaseException:
                process.kill()
                process.wait()
                raise
            finally:
                selector.close()
                process.stdout.close()
                process.stderr.close()
            if returncode != 0:
                raise ValueError("GitHub artifact download failed: "
                                 + stderr.decode(errors="replace")[:200])
    except BaseException:
        path.unlink(missing_ok=True)
        raise
    if total != expected_size or "sha256:" + digest.hexdigest() != expected_digest:
        path.unlink(missing_ok=True)
        raise ValueError("downloaded artifact differs from authenticated metadata")


def fetch_one(destination, *, run_id, artifact_name, workflow, source_commit,
              source_ref, maximum=13 * 1024**3):
    run_id = _positive(run_id)
    destination = Path(destination)
    if destination.exists() or destination.is_symlink():
        raise ValueError("release input destination must be new")
    run = _gh_json(f"repos/{SOURCE_REPOSITORY}/actions/runs/{run_id}")
    listing = _gh_json(
        f"repos/{SOURCE_REPOSITORY}/actions/runs/{run_id}/artifacts?per_page=100"
    )
    origin = validate_artifact_metadata(
        run, listing, run_id=run_id, artifact_name=artifact_name,
        source_commit=source_commit, source_ref=source_ref,
        producer_workflow=workflow,
    )
    if type(maximum) is not int or not 0 < origin["artifact_size"] <= maximum:
        raise ValueError("hosted artifact exceeds its release profile bound")
    destination.mkdir(mode=0o700, parents=True)
    try:
        _write_json(destination / "run.json", run)
        _write_json(destination / "artifacts.json", listing)
        _download(
            f"repos/{SOURCE_REPOSITORY}/actions/artifacts/{origin['artifact_id']}/zip",
            destination / "artifact.zip", origin["artifact_size"],
            origin["artifact_digest"],
        )
    except BaseException:
        for child in destination.iterdir():
            child.unlink(missing_ok=True)
        destination.rmdir()
        raise
    return origin


def fetch_all(destination, *, source_commit, release_tag, run_ids):
    if (not re.fullmatch(r"[a-f0-9]{40}", source_commit)
            or not re.fullmatch(r"v[0-9][0-9A-Za-z._-]{0,63}", release_tag)):
        raise ValueError("exact release source and tag required")
    destination = Path(destination)
    if destination.exists() or destination.is_symlink():
        raise ValueError("release input root must be new")
    expected = {f"{variant}_{name}" for variant in VARIANTS
                for name in ("image", "p0_03", "p0_04", "p0_05")}
    if set(run_ids) != expected:
        raise ValueError("all eight image and qualification run IDs are required")
    source_ref = "refs/tags/" + release_tag
    result = {}
    try:
        for variant in VARIANTS:
            for name in ("image", "p0_03", "p0_04", "p0_05"):
                if name == "image":
                    workflow = IMAGE_WORKFLOW
                    artifact = f"desktop-development-image-{variant}"
                else:
                    workflow, template = QUALIFICATION_INPUTS[name]
                    artifact = template.format(variant=variant)
                key = f"{variant}_{name}"
                result[key] = fetch_one(
                    destination / variant / name, run_id=run_ids[key],
                    artifact_name=artifact, workflow=workflow,
                    source_commit=source_commit, source_ref=source_ref,
                )
    except BaseException:
        import shutil
        shutil.rmtree(destination, ignore_errors=True)
        raise
    return result


def fetch_images(destination, *, source_commit, release_tag, run_ids):
    if (not re.fullmatch(r"[a-f0-9]{40}", source_commit)
            or not re.fullmatch(r"v[0-9][0-9A-Za-z._-]{0,63}", release_tag)
            or set(run_ids) != {f"{variant}_image" for variant in VARIANTS}):
        raise ValueError("both exact tagged image run IDs are required")
    destination = Path(destination)
    if destination.exists() or destination.is_symlink():
        raise ValueError("release input root must be new")
    result = {}
    try:
        for variant in VARIANTS:
            key = f"{variant}_image"
            result[key] = fetch_one(
                destination / variant / "image", run_id=run_ids[key],
                artifact_name=f"desktop-development-image-{variant}",
                workflow=IMAGE_WORKFLOW, source_commit=source_commit,
                source_ref="refs/tags/" + release_tag,
            )
    except BaseException:
        import shutil
        shutil.rmtree(destination, ignore_errors=True)
        raise
    return result


def fetch_qualifications(destination, *, source_commit, release_tag, run_ids):
    if (not re.fullmatch(r"[a-f0-9]{40}", source_commit)
            or not re.fullmatch(r"v[0-9][0-9A-Za-z._-]{0,63}", release_tag)
            or set(run_ids) != {f"{variant}_{card}" for variant in VARIANTS
                                for card in ("p0_03", "p0_04", "p0_05")}):
        raise ValueError("all six exact tagged qualification run IDs are required")
    destination = Path(destination)
    if destination.exists() or destination.is_symlink():
        raise ValueError("release input root must be new")
    result = {}
    try:
        for variant in VARIANTS:
            for card in ("p0_03", "p0_04", "p0_05"):
                workflow, template = QUALIFICATION_INPUTS[card]
                key = f"{variant}_{card}"
                result[key] = fetch_one(
                    destination / variant / card, run_id=run_ids[key],
                    artifact_name=template.format(variant=variant),
                    workflow=workflow, source_commit=source_commit,
                    source_ref="refs/tags/" + release_tag,
                )
    except BaseException:
        import shutil
        shutil.rmtree(destination, ignore_errors=True)
        raise
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--destination", type=Path, required=True)
    parser.add_argument("--source-commit", required=True)
    parser.add_argument("--release-tag", required=True)
    parser.add_argument("--candidate-manifest", type=Path)
    parser.add_argument("--images-only", action="store_true")
    parser.add_argument("--qualifications-only", action="store_true")
    for variant in VARIANTS:
        for name in ("image", "p0-03", "p0-04", "p0-05"):
            parser.add_argument(f"--{variant}-{name}-run-id")
    args = parser.parse_args()
    run_ids = {}
    candidate = None
    if args.candidate_manifest:
        candidate = json.loads(args.candidate_manifest.read_text())
    for variant in VARIANTS:
        supplied = getattr(args, f"{variant}_image_run_id")
        if candidate is not None:
            supplied = candidate["variants"][variant]["image_origin"]["producer_run_id"]
        run_ids[f"{variant}_image"] = supplied
        for card in ("p0_03", "p0_04", "p0_05"):
            supplied = getattr(args, f"{variant}_{card}_run_id")
            if candidate is not None:
                supplied = candidate["variants"][variant]["qualification_origins"][card]["producer_run_id"]
            run_ids[f"{variant}_{card}"] = supplied
    if args.images_only and args.qualifications_only:
        raise ValueError("choose only one bounded release input subset")
    if args.images_only:
        run_ids = {key: value for key, value in run_ids.items()
                   if key.endswith("_image")}
        result = fetch_images(
            args.destination, source_commit=args.source_commit,
            release_tag=args.release_tag, run_ids=run_ids,
        )
    elif args.qualifications_only:
        run_ids = {key: value for key, value in run_ids.items()
                   if not key.endswith("_image")}
        result = fetch_qualifications(
            args.destination, source_commit=args.source_commit,
            release_tag=args.release_tag, run_ids=run_ids,
        )
    else:
        result = fetch_all(
            args.destination, source_commit=args.source_commit,
            release_tag=args.release_tag, run_ids=run_ids,
        )
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
