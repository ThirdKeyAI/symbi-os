#!/usr/bin/env python3
"""Validate GitHub package and draft-release state before protected signing."""
import argparse
import json
from pathlib import Path
import re


REPOSITORY = "ThirdKeyAI/symbi-os"
HEX40 = re.compile(r"[0-9a-f]{40}")
PACKAGE_NAMES = {
    "generic": "symbiont-os-qualification",
    "nvidia": "symbiont-os-nvidia-qualification",
}
PRODUCTION_PACKAGE_NAMES = {
    "generic": "symbiont-os",
    "nvidia": "symbiont-os-nvidia",
}
ASSET_NAME = re.compile(
    r"(?:"
    r"symbi-os-(?:prepublication-evidence|release-evidence)-[1-9][0-9]*-"
    r"[1-9][0-9]*\.tar\.gz(?:\.sha256)?"
    r"|publication-[1-9][0-9]*-[1-9][0-9]*\.(?:json|bundle\.json)"
    r")"
)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def _read(path, maximum=4 * 1024**2):
    path = Path(path)
    info = path.lstat()
    require(path.is_file() and not path.is_symlink() and info.st_nlink == 1
            and 0 < info.st_size <= maximum, "unsafe GitHub API response")
    return path.read_bytes()


def _json(path):
    try:
        value = json.loads(_read(path))
    except json.JSONDecodeError as error:
        raise ValueError("malformed GitHub API response") from error
    require(isinstance(value, dict), "GitHub API response must be an object")
    return value


def validate_packages(paths, *, names=PACKAGE_NAMES, visibility="private"):
    require(visibility in {"private", "public"}, "unsupported package visibility")
    for variant, expected_name in names.items():
        document = _json(paths[variant])
        repository = document.get("repository") or {}
        require(document.get("name") == expected_name
                and document.get("package_type") == "container"
                and document.get("visibility") == visibility
                and repository.get("full_name") == REPOSITORY,
                f"{expected_name} must be a {visibility} container package linked "
                f"to {REPOSITORY}")


def protected_main_sha(path):
    """Return the exact protected main head from an authenticated API response."""
    document = _json(path)
    commit = document.get("commit") or {}
    sha = commit.get("sha")
    require(document.get("name") == "main"
            and document.get("protected") is True
            and isinstance(sha, str) and HEX40.fullmatch(sha),
            "release source requires an exact protected main branch head")
    return sha


def validate_release_source(branch_path, compare_path, *, source_commit):
    """Require the tagged source to equal or precede the protected main head."""
    require(isinstance(source_commit, str) and HEX40.fullmatch(source_commit),
            "release source commit must be a full lowercase Git SHA")
    main_sha = protected_main_sha(branch_path)
    comparison = _json(compare_path)
    base = comparison.get("base_commit") or {}
    merge_base = comparison.get("merge_base_commit") or {}
    head = comparison.get("head_commit") or {}
    ahead_by = comparison.get("ahead_by")
    behind_by = comparison.get("behind_by")
    status = comparison.get("status")
    relation = (
        status == "identical" and source_commit == main_sha and ahead_by == 0
    ) or (
        status == "ahead" and source_commit != main_sha
        and type(ahead_by) is int and ahead_by > 0
    )
    require(base.get("sha") == source_commit
            and merge_base.get("sha") == source_commit
            and head.get("sha") == main_sha
            and relation
            and type(ahead_by) is int and ahead_by >= 0
            and type(behind_by) is int and behind_by == 0,
            "release tag commit is not equal to or an ancestor of protected main")
    return main_sha


def _included_response(path):
    raw = _read(path)
    separator = b"\r\n\r\n" if b"\r\n\r\n" in raw else b"\n\n"
    header, found, body = raw.partition(separator)
    require(found, "GitHub API response lacks an HTTP header boundary")
    first = header.splitlines()[0].decode("ascii", errors="replace")
    match = re.fullmatch(r"HTTP/(?:1\.1|2(?:\.0)?) ([0-9]{3})(?: .*)?", first)
    require(match, "GitHub API response lacks a supported HTTP status")
    return int(match.group(1)), body


def release_action(path, *, command_status, release_tag):
    require(type(command_status) is int and command_status >= 0,
            "GitHub command status must be nonnegative")
    status, body = _included_response(path)
    if status == 404:
        require(command_status != 0,
                "GitHub API reported 404 with a successful command status")
        return "create"
    require(status == 200 and command_status == 0,
            "GitHub release lookup failed without an authenticated 404")
    try:
        document = json.loads(body)
    except json.JSONDecodeError as error:
        raise ValueError("malformed GitHub release response") from error
    require(isinstance(document, dict)
            and document.get("tag_name") == release_tag
            and document.get("name") == f"Symbi OS {release_tag}"
            and document.get("draft") is True
            and document.get("prerelease") is False,
            "existing GitHub release is not the exact resumable draft")
    assets = document.get("assets")
    require(isinstance(assets, list), "GitHub draft asset list is missing")
    names = [row.get("name") for row in assets if isinstance(row, dict)]
    require(len(names) == len(assets) and len(names) == len(set(names))
            and all(isinstance(name, str) and ASSET_NAME.fullmatch(name)
                    for name in names)
            and all(row.get("state") == "uploaded" for row in assets),
            "GitHub draft contains an unexpected or incomplete asset")
    return "resume"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)
    packages = subparsers.add_parser("packages")
    packages.add_argument("--generic", type=Path, required=True)
    packages.add_argument("--nvidia", type=Path, required=True)
    production = subparsers.add_parser("production-packages")
    production.add_argument("--generic", type=Path, required=True)
    production.add_argument("--nvidia", type=Path, required=True)
    release = subparsers.add_parser("release")
    release.add_argument("--response", type=Path, required=True)
    release.add_argument("--command-status", type=int, required=True)
    release.add_argument("--release-tag", required=True)
    release.add_argument("--output", type=Path, required=True)
    main_branch = subparsers.add_parser("protected-main")
    main_branch.add_argument("--branch", type=Path, required=True)
    main_branch.add_argument("--output", type=Path, required=True)
    source = subparsers.add_parser("protected-source")
    source.add_argument("--branch", type=Path, required=True)
    source.add_argument("--compare", type=Path, required=True)
    source.add_argument("--source-commit", required=True)
    args = parser.parse_args()
    if args.command == "packages":
        validate_packages({"generic": args.generic, "nvidia": args.nvidia})
    elif args.command == "production-packages":
        validate_packages(
            {"generic": args.generic, "nvidia": args.nvidia},
            names=PRODUCTION_PACKAGE_NAMES, visibility="public",
        )
    elif args.command == "release":
        action = release_action(
            args.response, command_status=args.command_status,
            release_tag=args.release_tag,
        )
        args.output.write_text(action + "\n")
    elif args.command == "protected-main":
        args.output.write_text(protected_main_sha(args.branch) + "\n")
    else:
        validate_release_source(
            args.branch, args.compare, source_commit=args.source_commit,
        )


if __name__ == "__main__":
    main()
