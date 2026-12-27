"""Candidate requirements and payload-byte contracts for Atomic SELinux."""
import copy
import hashlib
import json
import os
from pathlib import Path
import re
import stat

from .policy import validate_sesearch_evidence


SELECTION_PROFILE = "headless-selinux-build-selection"
REQUIREMENTS_PROFILE = "headless-selinux-build-requirements"
MANIFEST_PROFILE = "headless-selinux-artifact-candidate"
SCOPE = ("Candidate payload byte comparison only; no claim that build commands "
         "ran, constraints were enforced, RPM inputs were authenticated, policy "
         "evidence came from these bytes, artifacts are installable, or the OS "
         "is qualified")
REQUIREMENTS_SCOPE = ("Candidate requirements for a future signed Fedora build "
                      "closure; no package authentication, build execution, "
                      "artifact production, installation, image or OS "
                      "qualification")
SOURCE_PATHS = (
    "image/atomic/selinux/artifact.py",
    "image/atomic/selinux/build_artifact.py",
    "image/atomic/selinux/policy.py",
    "image/atomic/selinux/symbi-atomic-update.c",
    "image/atomic/selinux/symbi-bootc-transition.c",
    "image/atomic/selinux/symbi_atomic_update.fc",
    "image/atomic/selinux/symbi_atomic_update.te",
)
ARTIFACTS = {
    "symbi-atomic-update": (0o755, 256 * 1024, True),
    "symbi-atomic-python3": (0o755, 32 * 1024 * 1024, True),
    "symbi-bootc-transition": (0o755, 256 * 1024, True),
    "symbi_atomic_update.pp": (0o644, 256 * 1024, False),
}
LEGACY_REQUIREMENTS_SHA256 = (
    "83a27212212424e6c39615a727302d60febf0809aad4034b1ca5c7bcf49ffac7")
LEGACY_SELECTION_SHA256 = (
    "ae9fe1cff9b424d9f850f92bdce211965e196918d8a2b08c478ab64cb6b7f3a8")
TOOL_NAMES = {
    "checkpolicy", "gcc", "make", "policycoreutils-devel",
    "selinux-policy-devel",
}
INHERITED_REMOVAL_NEVRAS = [
    "checkpolicy-3.11-2.fc45.x86_64",
    "m4-1.4.21-3.fc45.x86_64",
    "make-1:4.4.1-13.fc45.x86_64",
    "policycoreutils-devel-3.11-2.fc45.x86_64",
    "selinux-policy-devel-45.24-1.fc45.noarch",
]
PRIMARY_FORBIDDEN_PATHS = [
    "/usr/bin/gcc",
    "/usr/bin/make",
    "/usr/share/selinux/devel/Makefile",
]
EXPECTED_LIMITS = {
    "memory.max": "1073741824",
    "memory.swap.max": "0",
    "cpu.max": "100000 100000",
    "pids.max": "64",
}
EXPECTED_ENVIRONMENT = {
    "HOME": "/nonexistent",
    "LANG": "C.UTF-8",
    "LC_ALL": "C.UTF-8",
    "PATH": "/usr/sbin:/usr/bin:/sbin:/bin",
    "SOURCE_DATE_EPOCH": "0",
    "TZ": "UTC",
}
COMPILE_FLAGS = (
    "/usr/bin/gcc", "-std=c17", "-O2", "-fPIE", "-pie", "-fno-ident",
    "-Werror", "-Wall", "-Wextra", "-Wl,-z,relro,-z,now",
    "-Wl,--build-id=none", "-o",
)
POLICY_COMMAND = [
    "/usr/bin/make", "-f", "/usr/share/selinux/devel/Makefile",
    "symbi_atomic_update.pp",
]
NORMALIZE_COMMANDS = [
    ["/usr/bin/chmod", "0755", "symbi-atomic-update",
     "symbi-atomic-python3", "symbi-bootc-transition"],
    ["/usr/bin/chmod", "0644", "symbi_atomic_update.pp"],
]
INTERPRETER_COMMAND = [
    "/usr/bin/install", "-m", "0755", "--", "/usr/bin/python3",
    "symbi-atomic-python3",
]
LEGACY_NORMALIZE_COMMANDS = [
    ["/usr/bin/chmod", "0755", "symbi-atomic-update",
     "symbi-bootc-transition"],
    ["/usr/bin/chmod", "0644", "symbi_atomic_update.pp"],
]
STAGE_COMMANDS = [
    ["/usr/bin/install", "-m", "0600", "--",
     "/inputs/selinux/symbi_atomic_update.te", "symbi_atomic_update.te"],
    ["/usr/bin/install", "-m", "0600", "--",
     "/inputs/selinux/symbi_atomic_update.fc", "symbi_atomic_update.fc"],
]
SHA256 = re.compile(r"[a-f0-9]{64}")
BASE = re.compile(
    r"ghcr\.io/secureblue/securecore-main-hardened@sha256:[a-f0-9]{64}")


def compile_command(output, source):
    if ((output, source) not in {
            ("symbi-atomic-update", "symbi-atomic-update.c"),
            ("symbi-bootc-transition", "symbi-bootc-transition.c")}):
        raise ValueError("unknown Atomic update launcher build")
    return [*COMPILE_FLAGS, output, "/inputs/selinux/" + source]


def canonical_bytes(value):
    return (json.dumps(value, sort_keys=True, indent=2) + "\n").encode("utf-8")


def digest(path):
    with Path(path).open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def _exact(value, keys, label):
    if not isinstance(value, dict) or set(value) != set(keys):
        raise ValueError("unexpected " + label + " schema")


def _source_hashes(value, root):
    if not isinstance(value, dict) or set(value) != set(SOURCE_PATHS):
        raise ValueError("SELinux artifact source inventory changed")
    repository = Path(root).resolve(strict=True)
    for name in SOURCE_PATHS:
        expected = value[name]
        relative = Path(name)
        path = repository / relative
        if (relative.is_absolute() or ".." in relative.parts
                or not SHA256.fullmatch(expected) or expected == "0" * 64
                or path.is_symlink() or not path.is_file()
                or path.resolve(strict=True) != path.absolute()
                or not 0 < path.stat().st_size <= 1024 * 1024
                or digest(path) != expected):
            raise ValueError("SELinux artifact source bytes changed: " + name)


def _validate_base(base):
    _exact(base, {"index", "child", "rpm_inventory"}, "base binding")
    inventory = base["rpm_inventory"]
    _exact(inventory, {"count", "sha256"}, "base RPM inventory")
    if (not isinstance(base["index"], str) or not BASE.fullmatch(base["index"])
            or base["index"].endswith("0" * 64)
            or not isinstance(base["child"], str) or not BASE.fullmatch(base["child"])
            or base["child"].endswith("0" * 64)
            or base["index"] == base["child"]
            or type(inventory["count"]) is not int
            or not 0 < inventory["count"] <= 10000
            or not SHA256.fullmatch(inventory["sha256"])
            or inventory["sha256"] == "0" * 64):
        raise ValueError("exact headless base binding changed")


def _validate_build(build, *, legacy=False):
    _exact(build, {"uid", "gid", "passes", "network", "umask", "limits",
                   "environment", "input_mount", "working_directories",
                   "commands"}, "build boundary")
    expected_commands = {
        "stage_policy_sources": STAGE_COMMANDS,
        "entrypoint": compile_command(
            "symbi-atomic-update", "symbi-atomic-update.c"),
        "bridge": compile_command(
            "symbi-bootc-transition", "symbi-bootc-transition.c"),
        "policy": POLICY_COMMAND,
        "normalize": (LEGACY_NORMALIZE_COMMANDS if legacy
                      else NORMALIZE_COMMANDS),
    }
    if not legacy:
        expected_commands["interpreter"] = INTERPRETER_COMMAND
    if (type(build["uid"]) is not int or build["uid"] != 10001
            or type(build["gid"]) is not int or build["gid"] != 10001
            or type(build["passes"]) is not int or build["passes"] != 2
            or build["network"] != "none" or build["umask"] != "0077"
            or build["limits"] != EXPECTED_LIMITS
            or build["environment"] != EXPECTED_ENVIRONMENT
            or build["input_mount"] != {
                "path": "/inputs/selinux", "read_only": True}
            or build["working_directories"] != [
                "/work/pass-a", "/work/pass-b"]
            or build["commands"] != expected_commands):
        raise ValueError("SELinux artifact build boundary changed")


def validate_selection(selection, *, root):
    _exact(selection, {"schema", "profile", "base", "rpm_lock_sha256",
                       "source_sha256", "build", "tool_nevras",
                       "os_qualified"}, "SELinux artifact selection")
    if (type(selection["schema"]) is not int or selection["schema"] != 1
            or selection["profile"] != SELECTION_PROFILE
            or not SHA256.fullmatch(selection["rpm_lock_sha256"])
            or selection["rpm_lock_sha256"] == "0" * 64
            or selection["os_qualified"] is not False):
        raise ValueError("SELinux artifact selection state changed")
    _validate_base(selection["base"])
    _source_hashes(selection["source_sha256"], root)
    _validate_build(selection["build"])
    tools = selection["tool_nevras"]
    if (not isinstance(tools, dict) or set(tools) != TOOL_NAMES
            or any(type(value) is not str or not value.startswith(name + "-")
                   or any(character.isspace() for character in value)
                   or len(value.encode()) > 256
                   for name, value in tools.items())):
        raise ValueError("SELinux artifact tool identities changed")
    return copy.deepcopy(selection)


def validate_historical_selection(selection, *, root):
    """Validate the immutable pre-interpreter selection without upgrading it."""
    _exact(selection, {"schema", "profile", "base", "rpm_lock_sha256",
                       "source_sha256", "build", "tool_nevras",
                       "os_qualified"}, "historical SELinux artifact selection")
    if (hashlib.sha256(canonical_bytes(selection)).hexdigest()
            != LEGACY_SELECTION_SHA256
            or type(selection["schema"]) is not int
            or selection["schema"] != 1
            or selection["profile"] != SELECTION_PROFILE
            or selection["rpm_lock_sha256"] == "0" * 64
            or not SHA256.fullmatch(selection["rpm_lock_sha256"])
            or selection["os_qualified"] is not False):
        raise ValueError("historical SELinux artifact selection changed")
    _validate_base(selection["base"])
    _source_hashes(selection["source_sha256"], root)
    _validate_build(selection["build"], legacy=True)
    tools = selection["tool_nevras"]
    if (not isinstance(tools, dict) or set(tools) != TOOL_NAMES
            or any(type(value) is not str or not value.startswith(name + "-")
                   or any(character.isspace() for character in value)
                   or len(value.encode()) > 256
                   for name, value in tools.items())):
        raise ValueError("historical SELinux artifact tool identities changed")
    return copy.deepcopy(selection)


def validate_requirements(requirements, *, root):
    _exact(requirements, {"schema", "profile", "scope", "base", "packages",
                          "source_sha256", "build",
                          "inherited_removal_nevras",
                          "primary_forbidden_paths", "os_qualified"},
           "SELinux build requirements")
    if (type(requirements["schema"]) is not int
            or requirements["schema"] != 1
            or requirements["profile"] != REQUIREMENTS_PROFILE
            or requirements["scope"] != REQUIREMENTS_SCOPE
            or requirements["packages"] != ["gcc"]
            or requirements["inherited_removal_nevras"] !=
                INHERITED_REMOVAL_NEVRAS
            or requirements["primary_forbidden_paths"] !=
                PRIMARY_FORBIDDEN_PATHS
            or requirements["os_qualified"] is not False):
        raise ValueError("SELinux build requirements changed")
    _validate_base(requirements["base"])
    _source_hashes(requirements["source_sha256"], root)
    _validate_build(requirements["build"])
    return copy.deepcopy(requirements)


def validate_historical_requirements(requirements, *, root):
    """Validate the exact requirements retained by the reviewed RPM lock."""
    _exact(requirements, {"schema", "profile", "scope", "base", "packages",
                          "source_sha256", "build",
                          "inherited_removal_nevras",
                          "primary_forbidden_paths", "os_qualified"},
           "historical SELinux build requirements")
    if (hashlib.sha256(canonical_bytes(requirements)).hexdigest()
            != LEGACY_REQUIREMENTS_SHA256
            or type(requirements["schema"]) is not int
            or requirements["schema"] != 1
            or requirements["profile"] != REQUIREMENTS_PROFILE
            or requirements["scope"] != REQUIREMENTS_SCOPE
            or requirements["packages"] != ["gcc"]
            or requirements["inherited_removal_nevras"] !=
                INHERITED_REMOVAL_NEVRAS
            or requirements["primary_forbidden_paths"] !=
                PRIMARY_FORBIDDEN_PATHS
            or requirements["os_qualified"] is not False):
        raise ValueError("historical SELinux build requirements changed")
    _validate_base(requirements["base"])
    _source_hashes(requirements["source_sha256"], root)
    _validate_build(requirements["build"], legacy=True)
    return copy.deepcopy(requirements)


def _directory(path, expected_names):
    path = Path(path)
    if (path.is_symlink() or not path.is_dir()
            or path.resolve(strict=True) != path.absolute()):
        raise ValueError("SELinux artifact directory is not direct")
    names = {entry.name for entry in path.iterdir()}
    if names != set(expected_names):
        raise ValueError("SELinux artifact inventory changed")
    return path


def _identity(path, mode, maximum, elf):
    path = Path(path)
    descriptor = os.open(
        path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        before = os.fstat(descriptor)
        if (not stat.S_ISREG(before.st_mode) or before.st_nlink != 1
                or stat.S_IMODE(before.st_mode) != mode
                or not 0 < before.st_size <= maximum):
            raise ValueError("SELinux artifact file controls changed")
        prefix = os.read(descriptor, 4)
        if elf and prefix != b"\x7fELF":
            raise ValueError("SELinux launcher is not an ELF artifact")
        os.lseek(descriptor, 0, os.SEEK_SET)
        with os.fdopen(os.dup(descriptor), "rb") as stream:
            value = hashlib.file_digest(stream, "sha256").hexdigest()
        after = os.fstat(descriptor)
        fields = lambda item: (item.st_dev, item.st_ino, item.st_mode,
                               item.st_uid, item.st_gid, item.st_nlink,
                               item.st_size, item.st_mtime_ns, item.st_ctime_ns)
        if fields(before) != fields(after):
            raise ValueError("SELinux artifact changed while hashing")
        return {"bytes": before.st_size, "sha256": value,
                "mode": format(mode, "04o")}
    finally:
        os.close(descriptor)


def artifact_identities(directory):
    directory = _directory(directory, ARTIFACTS)
    identities = {
        name: _identity(directory / name, mode, maximum, elf)
        for name, (mode, maximum, elf) in ARTIFACTS.items()
    }
    if len({item["sha256"] for item in identities.values()}) != len(ARTIFACTS):
        raise ValueError("SELinux artifacts have duplicate identities")
    return identities


def _direct_bytes(path, mode, maximum):
    """Read one bounded regular file without following its final component."""
    descriptor = os.open(
        path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        before = os.fstat(descriptor)
        if (not stat.S_ISREG(before.st_mode) or before.st_nlink != 1
                or stat.S_IMODE(before.st_mode) != mode
                or not 0 < before.st_size <= maximum):
            raise ValueError("SELinux artifact metadata file controls changed")
        data = b""
        while len(data) <= maximum:
            chunk = os.read(descriptor, min(65536, maximum + 1 - len(data)))
            if not chunk:
                break
            data += chunk
        after = os.fstat(descriptor)
        fields = lambda item: (item.st_dev, item.st_ino, item.st_mode,
                               item.st_uid, item.st_gid, item.st_nlink,
                               item.st_size, item.st_mtime_ns, item.st_ctime_ns)
        if (len(data) != before.st_size or fields(before) != fields(after)):
            raise ValueError("SELinux artifact metadata changed while reading")
        return data
    finally:
        os.close(descriptor)


def validate_manifest(manifest, *, root, selection):
    _exact(manifest, {"schema", "profile", "selection_sha256", "selection",
                      "artifacts", "byte_comparison",
                      "expected_policy_contract", "status", "consumable",
                      "os_qualified", "scope"}, "SELinux artifact manifest")
    checked = validate_selection(selection, root=root)
    if (type(manifest["schema"]) is not int or manifest["schema"] != 1
            or manifest["profile"] != MANIFEST_PROFILE
            or manifest["selection"] != checked
            or manifest["selection_sha256"] != hashlib.sha256(
                canonical_bytes(checked)).hexdigest()
            or manifest["byte_comparison"] != {
                "directories": 2, "byte_identical": True,
                "independent_builds_verified": False}
            or manifest["status"] != "candidate-bytes-only"
            or manifest["consumable"] is not False
            or manifest["os_qualified"] is not False
            or manifest["scope"] != SCOPE):
        raise ValueError("SELinux artifact manifest binding changed")
    artifacts = manifest["artifacts"]
    if not isinstance(artifacts, dict) or set(artifacts) != set(ARTIFACTS):
        raise ValueError("SELinux artifact manifest inventory changed")
    for name, (mode, maximum, _elf) in ARTIFACTS.items():
        row = artifacts[name]
        _exact(row, {"bytes", "sha256", "mode"}, "artifact identity")
        if (type(row["bytes"]) is not int or not 0 < row["bytes"] <= maximum
                or not SHA256.fullmatch(row["sha256"])
                or row["sha256"] == "0" * 64
                or row["mode"] != format(mode, "04o")):
            raise ValueError("SELinux artifact manifest identity changed")
    if len({row["sha256"] for row in artifacts.values()}) != len(ARTIFACTS):
        raise ValueError("SELinux artifact manifest identities are ambiguous")
    validate_sesearch_evidence(manifest["expected_policy_contract"])
    return copy.deepcopy(manifest)


def unique_json(raw):
    if not isinstance(raw, bytes) or not 0 < len(raw) <= 1024 * 1024:
        raise ValueError("SELinux artifact manifest is empty or oversized")
    def pairs(rows):
        result = {}
        for key, value in rows:
            if key in result:
                raise ValueError("duplicate SELinux artifact manifest key")
            result[key] = value
        return result
    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=pairs)
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise ValueError("malformed SELinux artifact manifest") from error


def validate_candidate_payload(directory, *, root, selection):
    directory = _directory(directory, {*ARTIFACTS, "manifest.json"})
    manifest_path = directory / "manifest.json"
    raw = _direct_bytes(manifest_path, 0o644, 1024 * 1024)
    manifest = unique_json(raw)
    if raw != canonical_bytes(manifest):
        raise ValueError("SELinux artifact manifest is not canonical")
    validate_manifest(manifest, root=root, selection=selection)
    actual = {
        name: _identity(directory / name, mode, maximum, elf)
        for name, (mode, maximum, elf) in ARTIFACTS.items()
    }
    if actual != manifest["artifacts"]:
        raise ValueError("SELinux artifact payload bytes changed")
    return manifest
