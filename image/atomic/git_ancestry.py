"""Produce and retain one bounded, offline predecessor ancestry receipt."""

import argparse
import copy
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess

from image.toolchain.reuse import exact_hash, unique_json
from image.variants import require_variant


GIT = "/usr/bin/git"
GIT_TIMEOUT_SECONDS = 10
MAX_GIT_OUTPUT_BYTES = 4096
MAX_RECEIPT_BYTES = 16 * 1024
ANCESTRY_SCHEMA = 1
REPOSITORY = {"id": 1472078858, "full_name": "ThirdKeyAI/symbi-os"}
SCOPE = (
    "Offline local Git ancestry for one selected desktop-image successor; "
    "no image, update, rollback, OS or release qualification"
)
_PATH = re.compile(
    r"docs/security/reports/P0-03-desktop/([1-9][0-9]*)/git-ancestry\.json"
)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def _digest(raw):
    return hashlib.sha256(raw).hexdigest()


def receipt_path(successor_run):
    """Return the only retained path accepted for one selected image run."""
    require(type(successor_run) is int and successor_run > 0,
            "invalid successor run for Git ancestry receipt")
    return (Path("docs/security/reports/P0-03-desktop")
            / str(successor_run) / "git-ancestry.json")


def _path_run(path):
    path = Path(path)
    require(not path.is_absolute(),
            "Git ancestry receipt path must be repository-relative")
    match = _PATH.fullmatch(path.as_posix())
    require(match is not None,
            "unexpected retained Git ancestry receipt path")
    return int(match.group(1))


def _git_environment():
    environment = {
        key: value for key, value in os.environ.items()
        if not key.startswith("GIT_")
    }
    environment.update({
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_GRAFT_FILE": "/dev/null",
        "GIT_NO_LAZY_FETCH": "1",
        "GIT_NO_REPLACE_OBJECTS": "1",
        "GIT_OPTIONAL_LOCKS": "0",
        "GIT_TERMINAL_PROMPT": "0",
        "LC_ALL": "C",
    })
    return environment


def _git(root, arguments, accepted=(0,)):
    """Run one fixed local-object query with bounded time and output."""
    try:
        result = subprocess.run(
            [GIT, "-C", str(root), "-c", "core.commitGraph=false",
             *arguments],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=GIT_TIMEOUT_SECONDS,
            check=False,
            env=_git_environment(),
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise ValueError("bounded local Git ancestry query failed") from error
    require(result.returncode in accepted,
            "bounded local Git ancestry query was refused")
    require(len(result.stdout) <= MAX_GIT_OUTPUT_BYTES
            and len(result.stderr) <= MAX_GIT_OUTPUT_BYTES,
            "bounded local Git ancestry query exceeded its output limit")
    try:
        output = result.stdout.decode("ascii").strip()
    except UnicodeDecodeError as error:
        raise ValueError("local Git ancestry query returned invalid output") from error
    return result.returncode, output


def _require_ungrafted_history(root):
    """Return the fixed common Git directory only when grafts are absent."""
    _code, common = _git(root, ["rev-parse", "--git-common-dir"])
    common = Path(common)
    if not common.is_absolute():
        common = Path(root) / common
    try:
        common = common.resolve(strict=True)
        require(common.is_dir(), "Git common directory is unavailable")
        (common / "info/grafts").lstat()
    except FileNotFoundError:
        return common
    except OSError as error:
        raise ValueError("Git graft state is unavailable") from error
    raise ValueError("Git grafts cannot produce ancestry receipts")


def _repository_observation(root, predecessor, successor):
    """Prove P is a strict ancestor of S using local objects only."""
    require(exact_hash(predecessor, 40) and exact_hash(successor, 40)
            and predecessor != successor,
            "Git ancestry requires distinct full predecessor and successor commits")
    root = Path(root).resolve(strict=True)
    require(root.is_dir(), "Git ancestry root is not a directory")
    _code, top = _git(root, ["rev-parse", "--show-toplevel"])
    require(Path(top).resolve(strict=True) == root,
            "Git ancestry root is not the repository top level")
    _code, bare = _git(root, ["rev-parse", "--is-bare-repository"])
    require(bare == "false", "Git ancestry repository must be a work tree")
    _code, shallow = _git(root, ["rev-parse", "--is-shallow-repository"])
    require(shallow in {"true", "false"},
            "Git ancestry shallow state is invalid")
    require(shallow == "false",
            "shallow Git repositories cannot produce ancestry receipts")
    _code, object_format = _git(root, ["rev-parse", "--show-object-format"])
    require(object_format == "sha1",
            "Git ancestry requires the repository's 40-character object format")
    common = _require_ungrafted_history(root)
    for label, commit in (("predecessor", predecessor),
                          ("successor", successor)):
        _code, canonical = _git(
            root, ["rev-parse", "--verify", commit + "^{commit}"])
        require(canonical == commit,
                label + " Git commit is unavailable or abbreviated")
        _code, object_type = _git(root, ["cat-file", "-t", commit])
        require(object_type == "commit", label + " Git object is not a commit")
    code, _output = _git(
        root, ["merge-base", "--is-ancestor", predecessor, successor],
        accepted=(0, 1))
    require(code == 0,
            "selected predecessor is not an ancestor of the successor")
    _code, merge_base = _git(root, ["merge-base", predecessor, successor])
    require(merge_base == predecessor,
            "selected predecessor is not the exact successor merge base")
    require(_require_ungrafted_history(root) == common,
            "Git common directory changed during ancestry validation")
    return {
        "object_format": "sha1",
        "shallow": False,
        "network": "disabled",
        "predecessor_type": "commit",
        "successor_type": "commit",
        "merge_base": predecessor,
        "predecessor_is_ancestor": True,
    }


def render_receipt(root, variant, predecessor, successor):
    """Render a deterministic receipt after checking the complete local graph."""
    variant = require_variant(variant)
    observation = _repository_observation(root, predecessor, successor)
    receipt = {
        "schema": ANCESTRY_SCHEMA,
        "repository": copy.deepcopy(REPOSITORY),
        "variant": variant,
        "predecessor": predecessor,
        "successor": successor,
        "git": observation,
        "scope": SCOPE,
    }
    raw = (json.dumps(receipt, indent=2) + "\n").encode()
    require(0 < len(raw) <= MAX_RECEIPT_BYTES,
            "Git ancestry receipt exceeds its byte limit")
    return raw


def validate_receipt(raw, repository, variant, predecessor, successor):
    """Validate closed receipt bytes against an independently supplied pair."""
    try:
        variant = require_variant(variant)
        require(repository == REPOSITORY,
                "Git ancestry repository identity differs")
        require(isinstance(raw, bytes) and 0 < len(raw) <= MAX_RECEIPT_BYTES,
                "invalid Git ancestry receipt bytes")
        require(exact_hash(predecessor, 40) and exact_hash(successor, 40)
                and predecessor != successor,
                "invalid Git ancestry commit pair")
        receipt = unique_json(raw)
        expected_git = {
            "object_format": "sha1",
            "shallow": False,
            "network": "disabled",
            "predecessor_type": "commit",
            "successor_type": "commit",
            "merge_base": predecessor,
            "predecessor_is_ancestor": True,
        }
        require(isinstance(receipt, dict) and set(receipt) == {
                    "schema", "repository", "variant", "predecessor",
                    "successor", "git", "scope",
                }
                and type(receipt.get("schema")) is int
                and receipt["schema"] == ANCESTRY_SCHEMA
                and receipt.get("repository") == repository
                and receipt.get("variant") == variant
                and receipt.get("predecessor") == predecessor
                and receipt.get("successor") == successor
                and receipt.get("git") == expected_git
                and receipt.get("scope") == SCOPE,
                "retained Git ancestry receipt differs from the selected pair")
        return copy.deepcopy(receipt)
    except (KeyError, TypeError, AttributeError) as error:
        raise ValueError("malformed Git ancestry receipt") from error


def verify_receipt(root, raw, repository, variant, predecessor, successor):
    """Recheck retained bytes against the current complete local object graph."""
    receipt = validate_receipt(
        raw, repository, variant, predecessor, successor)
    require(receipt["git"]
            == _repository_observation(root, predecessor, successor),
            "retained Git ancestry observation changed")
    return receipt


def receipt_binding(path, raw, variant, predecessor, successor):
    """Bind exact retained bytes and their independently supplied identities."""
    variant = require_variant(variant)
    _path_run(path)
    validate_receipt(raw, REPOSITORY, variant, predecessor, successor)
    return {
        "schema": ANCESTRY_SCHEMA,
        "path": Path(path).as_posix(),
        "bytes": len(raw),
        "sha256": _digest(raw),
        "repository": copy.deepcopy(REPOSITORY),
        "variant": variant,
        "predecessor": predecessor,
        "successor": successor,
    }


def validate_binding(binding, variant, predecessor, successor, successor_run):
    """Require the schema-3 lock's full receipt and current-selection binding."""
    try:
        variant = require_variant(variant)
        expected = {
            "schema": ANCESTRY_SCHEMA,
            "path": receipt_path(successor_run).as_posix(),
            "repository": REPOSITORY,
            "variant": variant,
            "predecessor": predecessor,
            "successor": successor,
        }
        require(isinstance(binding, dict) and set(binding) == {
                    "schema", "path", "bytes", "sha256", "repository",
                    "variant", "predecessor", "successor",
                }
                and type(binding.get("bytes")) is int
                and 0 < binding["bytes"] <= MAX_RECEIPT_BYTES
                and exact_hash(binding.get("sha256"))
                and all(binding.get(key) == value
                        for key, value in expected.items()),
                "Git ancestry binding differs from the selected successor")
        return copy.deepcopy(binding)
    except (KeyError, TypeError, AttributeError) as error:
        raise ValueError("malformed Git ancestry binding") from error


def _direct_bytes(path):
    path = Path(path)
    descriptor = None
    try:
        before_path = path.lstat()
        require(path.resolve(strict=True) == path
                and stat.S_ISREG(before_path.st_mode)
                and before_path.st_nlink == 1
                and 0 < before_path.st_size <= MAX_RECEIPT_BYTES,
                "retained Git ancestry receipt is not a bounded direct file")
        descriptor = os.open(
            path, os.O_RDONLY | os.O_CLOEXEC | os.O_NONBLOCK | os.O_NOFOLLOW)
        before = os.fstat(descriptor)
        require((before.st_dev, before.st_ino, before.st_mode, before.st_nlink,
                 before.st_size)
                == (before_path.st_dev, before_path.st_ino,
                    before_path.st_mode, before_path.st_nlink,
                    before_path.st_size),
                "retained Git ancestry receipt changed while opening")
        chunks = []
        remaining = MAX_RECEIPT_BYTES + 1
        while remaining:
            chunk = os.read(descriptor, min(remaining, 4096))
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
        require(0 < len(raw) <= MAX_RECEIPT_BYTES
                and identity(before) == identity(after),
                "retained Git ancestry receipt changed while reading")
        return raw
    except (OSError, RuntimeError) as error:
        raise ValueError("retained Git ancestry receipt is unavailable") from error
    finally:
        if descriptor is not None:
            os.close(descriptor)


def load_retained_receipt(root, binding, *, variant=None, predecessor=None,
                          successor=None, successor_run=None,
                          verify_repository=False):
    """Load exact retained bytes; optionally recheck a complete local graph."""
    try:
        variant = binding["variant"] if variant is None else variant
        predecessor = (binding["predecessor"] if predecessor is None
                       else predecessor)
        successor = binding["successor"] if successor is None else successor
        successor_run = (_path_run(binding["path"])
                         if successor_run is None else successor_run)
        validated = validate_binding(
            binding, variant, predecessor, successor, successor_run)
        root = Path(root).resolve(strict=True)
        path = root / validated["path"]
        raw = _direct_bytes(path)
        require(len(raw) == validated["bytes"]
                and _digest(raw) == validated["sha256"],
                "retained Git ancestry receipt bytes changed")
        receipt = validate_receipt(
            raw, validated["repository"], variant, predecessor, successor)
        if verify_repository:
            verify_receipt(
                root, raw, validated["repository"], variant,
                predecessor, successor)
        return receipt
    except (KeyError, TypeError, AttributeError) as error:
        raise ValueError("malformed retained Git ancestry binding") from error


def proposal_binding(root, path, variant, predecessor, successor, successor_run):
    """Recheck an explicitly supplied retained receipt before proposal output."""
    root = Path(root).resolve(strict=True)
    path = Path(path)
    expected = root / receipt_path(successor_run)
    require(path.is_absolute() and path.resolve(strict=False) == expected,
            "Git ancestry receipt path differs from the selected successor")
    raw = _direct_bytes(path)
    verify_receipt(
        root, raw, REPOSITORY, variant, predecessor, successor)
    return receipt_binding(
        receipt_path(successor_run), raw, variant, predecessor, successor)


def write_receipt(root, output, variant, predecessor, successor, successor_run):
    """Create one fresh receipt at the selected successor's retained path."""
    root = Path(root).resolve(strict=True)
    output = Path(output)
    require(output.is_absolute()
            and output.resolve(strict=False)
                == root / receipt_path(successor_run),
            "Git ancestry receipt output does not match the selected run")
    raw = render_receipt(root, variant, predecessor, successor)
    parent = output.parent
    require(parent.is_dir() and parent.resolve(strict=True) == parent,
            "Git ancestry receipt output directory is unavailable")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | os.O_NOFOLLOW
    try:
        descriptor = os.open(output, flags, 0o644)
    except OSError as error:
        raise ValueError("Git ancestry receipt output must be fresh") from error
    try:
        pending = memoryview(raw)
        while pending:
            written = os.write(descriptor, pending)
            require(written > 0, "Git ancestry receipt write made no progress")
            pending = pending[written:]
        os.fsync(descriptor)
        result = os.fstat(descriptor)
        require(stat.S_ISREG(result.st_mode) and result.st_nlink == 1
                and result.st_size == len(raw),
                "Git ancestry receipt output identity changed")
    finally:
        os.close(descriptor)
    return receipt_binding(
        receipt_path(successor_run), raw, variant, predecessor, successor)


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Produce one bounded offline Git ancestry receipt")
    parser.add_argument("--root", type=Path, default=Path.cwd())
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--variant", choices=("generic", "nvidia"), required=True)
    parser.add_argument("--predecessor", required=True)
    parser.add_argument("--successor", required=True)
    parser.add_argument("--successor-run", type=int, required=True)
    args = parser.parse_args(argv)
    try:
        binding = write_receipt(
            args.root, args.output, args.variant, args.predecessor,
            args.successor, args.successor_run)
        print(json.dumps(binding, sort_keys=True))
    except (OSError, ValueError, KeyError, TypeError) as error:
        parser.exit(1, "Git ancestry receipt refused: " + str(error) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
