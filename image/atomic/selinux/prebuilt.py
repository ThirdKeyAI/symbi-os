#!/usr/bin/python3
"""Install a reviewed prebuilt Atomic update SELinux payload.

This path is shared by image profiles that cannot carry compilers or policy
development packages into assembly.  The profile-specific selector must first
stage an exact bundle containing the four artifacts and one canonical install
contract.  This installer never downloads, builds, or selects artifacts.
"""
import argparse
import copy
import ctypes
import errno
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import stat
import subprocess

from . import artifact
from . import install as source_install
from .policy import (BRIDGE_CONTEXT, BRIDGE_PATH, CONTROLLER_CONTEXT,
                     CONTROLLER_PATH, ENTRYPOINT_CONTEXT, ENTRYPOINT_PATH,
                     INSTALL_CONTEXT, INTERPRETER_CONTEXT, INTERPRETER_PATH,
                     MANIFEST_PATH, POLICY_NAME,
                     validate_sesearch_evidence)


PROFILE = "symbi-atomic-update-prebuilt-install"
SCOPE = (
    "Hash-bound prebuilt Atomic update SELinux payload selected for the "
    "headless image build; installation, image, boot, OS and release "
    "qualification remain unproved"
)
CLAIMS = {
    "selected": True,
    "consumable": True,
    "installed": False,
    "os_qualified": False,
    "release_qualified": False,
}
SOURCE_PATHS = set(artifact.SOURCE_PATHS)
SHA256 = re.compile(r"[a-f0-9]{64}")
MAX_CONTRACT_BYTES = 1024 * 1024
MAX_COMMAND_BYTES = 128 * 1024
RENAME_NOREPLACE = 1


def _require(condition, message):
    if not condition:
        raise ValueError(message)


def _exact(value, fields, label):
    _require(isinstance(value, dict) and set(value) == set(fields),
             label + " fields changed")


def _identity(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid,
            info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _read_descriptor(descriptor, maximum, label):
    before = os.fstat(descriptor)
    _require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
             and 0 < before.st_size <= maximum,
             label + " controls changed")
    os.lseek(descriptor, 0, os.SEEK_SET)
    digest = hashlib.sha256()
    chunks = []
    count = 0
    while True:
        chunk = os.read(descriptor, min(65536, maximum + 1 - count))
        if not chunk:
            break
        count += len(chunk)
        _require(count <= maximum, label + " exceeds its byte ceiling")
        digest.update(chunk)
        chunks.append(chunk)
    after = os.fstat(descriptor)
    _require(count == before.st_size and _identity(before) == _identity(after),
             label + " changed while reading")
    return b"".join(chunks), digest.hexdigest(), before


def _unique_json(raw):
    def pairs(rows):
        result = {}
        for key, value in rows:
            _require(key not in result,
                     "duplicate prebuilt install contract key")
            result[key] = value
        return result

    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=pairs)
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise ValueError("malformed prebuilt install contract") from error


def _canonical_bytes(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":"))
            + "\n").encode("utf-8")


def validate_contract(contract, *, release_profile, selection_lock_sha256):
    _exact(contract, {
        "schema", "profile", "release_profile", "selection_lock_sha256",
        "candidate_manifest_sha256", "candidate_selection_sha256", "source",
        "source_sha256", "artifacts", "expected_policy_contract", "claims",
        "scope",
    }, "prebuilt install contract")
    _require(type(contract["schema"]) is int and contract["schema"] == 1
             and contract["profile"] == PROFILE
             and release_profile == "headless"
             and contract["release_profile"] == release_profile
             and SHA256.fullmatch(selection_lock_sha256 or "")
             and contract["selection_lock_sha256"] == selection_lock_sha256
             and SHA256.fullmatch(contract["candidate_manifest_sha256"] or "")
             and SHA256.fullmatch(contract["candidate_selection_sha256"] or "")
             and contract["claims"] == CLAIMS
             and contract["scope"] == SCOPE,
             "prebuilt install contract binding changed")
    source = contract["source"]
    _require(isinstance(source, dict)
             and source.get("repository") == "ThirdKeyAI/symbi-os"
             and source.get("workflow") ==
             ".github/workflows/headless-selinux-artifact.yml"
             and isinstance(source.get("run"), dict)
             and source["run"].get("event") == "workflow_dispatch"
             and source["run"].get("conclusion") == "success"
             and isinstance(source.get("artifact"), dict)
             and source["artifact"].get("name") ==
             "headless-selinux-artifact-candidates",
             "prebuilt install source changed")
    sources = contract["source_sha256"]
    _require(isinstance(sources, dict) and set(sources) == SOURCE_PATHS
             and all(isinstance(path, str)
                     and SHA256.fullmatch(value or "")
                     and value != "0" * 64
                     for path, value in sources.items()),
             "prebuilt source binding changed")
    rows = contract["artifacts"]
    _require(isinstance(rows, dict) and set(rows) == set(artifact.ARTIFACTS),
             "prebuilt artifact inventory changed")
    for name, (mode, maximum, _elf) in artifact.ARTIFACTS.items():
        row = rows[name]
        _exact(row, {"bytes", "sha256", "mode"},
               "prebuilt artifact identity")
        _require(type(row["bytes"]) is int and 0 < row["bytes"] <= maximum
                 and SHA256.fullmatch(row["sha256"] or "")
                 and row["sha256"] != "0" * 64
                 and row["mode"] == format(mode, "04o"),
                 "prebuilt artifact identity changed")
    _require(len({row["sha256"] for row in rows.values()}) == len(rows),
             "prebuilt artifact identities overlap")
    validate_sesearch_evidence(contract["expected_policy_contract"])
    return copy.deepcopy(contract)


class OpenBundle:
    """Descriptor-bound bundle whose source files cannot be path-swapped."""

    def __init__(self, directory, files, identities, contract):
        self.directory = directory
        self.files = files
        self.identities = identities
        self.contract = contract

    def close(self):
        for descriptor in self.files.values():
            try:
                os.close(descriptor)
            except OSError:
                pass
        self.files.clear()
        if self.directory is not None:
            os.close(self.directory)
            self.directory = None

    def __enter__(self):
        return self

    def __exit__(self, _kind, _value, _traceback):
        self.close()


def open_bundle(path, *, release_profile, selection_lock_sha256,
                install_contract_sha256,
                expected_uid=0, expected_gid=0):
    path = Path(path)
    directory = os.open(
        path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    files = {}
    try:
        directory_info = os.fstat(directory)
        _require(stat.S_ISDIR(directory_info.st_mode)
                 and directory_info.st_uid == expected_uid
                 and directory_info.st_gid == expected_gid
                 and stat.S_IMODE(directory_info.st_mode) == 0o555,
                 "prebuilt bundle directory controls changed")
        names = set(os.listdir(directory))
        _require(names == {*artifact.ARTIFACTS, "install-contract.json"},
                 "prebuilt bundle inventory changed")
        contract_fd = os.open(
            "install-contract.json",
            os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC,
            dir_fd=directory)
        try:
            raw, digest, info = _read_descriptor(
                contract_fd, MAX_CONTRACT_BYTES, "prebuilt install contract")
            _require(info.st_uid == expected_uid and info.st_gid == expected_gid
                     and stat.S_IMODE(info.st_mode) == 0o444
                     and SHA256.fullmatch(install_contract_sha256 or "")
                     and digest == install_contract_sha256,
                     "prebuilt install contract controls changed")
        finally:
            os.close(contract_fd)
        contract = _unique_json(raw)
        _require(raw == _canonical_bytes(contract),
                 "prebuilt install contract is not canonical")
        checked = validate_contract(
            contract, release_profile=release_profile,
            selection_lock_sha256=selection_lock_sha256)
        identities = {}
        for name, (mode, maximum, elf) in artifact.ARTIFACTS.items():
            descriptor = os.open(
                name, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW
                | os.O_CLOEXEC, dir_fd=directory)
            files[name] = descriptor
            raw, digest, info = _read_descriptor(
                descriptor, maximum, "prebuilt artifact " + name)
            observed = {"bytes": len(raw), "sha256": digest,
                        "mode": format(mode, "04o")}
            _require(info.st_uid == expected_uid and info.st_gid == expected_gid
                     and stat.S_IMODE(info.st_mode) == mode
                     and (not elf or raw.startswith(b"\x7fELF"))
                     and observed == checked["artifacts"][name],
                     "prebuilt artifact " + name + " changed")
            identities[name] = _identity(info)
        return OpenBundle(directory, files, identities, checked)
    except BaseException:
        for descriptor in files.values():
            os.close(descriptor)
        os.close(directory)
        raise


def _open_parent(path):
    path = Path(path)
    _require(path.is_absolute() and path.name not in ("", ".", ".."),
             "prebuilt installation path is unsafe")
    descriptor = os.open(
        "/", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        for part in path.parent.parts[1:]:
            child = os.open(
                part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
                | os.O_CLOEXEC, dir_fd=descriptor)
            os.close(descriptor)
            descriptor = child
        return descriptor
    except BaseException:
        os.close(descriptor)
        raise


def _open_or_create_parent(path, *, expected_uid=0, expected_gid=0):
    """Open an absolute parent, creating missing directories without symlinks."""
    path = Path(path)
    _require(path.is_absolute() and path.name not in ("", ".", ".."),
             "prebuilt installation path is unsafe")
    descriptor = os.open(
        "/", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        for part in path.parent.parts[1:]:
            created = False
            try:
                observed = os.stat(part, dir_fd=descriptor,
                                   follow_symlinks=False)
            except FileNotFoundError:
                os.mkdir(part, 0o755, dir_fd=descriptor)
                os.fsync(descriptor)
                observed = os.stat(part, dir_fd=descriptor,
                                   follow_symlinks=False)
                created = True
            child = None
            try:
                child = os.open(
                    part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
                    | os.O_CLOEXEC, dir_fd=descriptor)
                opened = os.fstat(child)
                _require(_identity(observed) == _identity(opened)
                         and stat.S_ISDIR(opened.st_mode),
                         "prebuilt manifest parent changed while opening")
                if created:
                    _require(opened.st_uid == expected_uid
                             and opened.st_gid == expected_gid,
                             "prebuilt manifest parent owner changed")
                    os.fchmod(child, 0o755)
                    os.fsync(child)
                    opened = os.fstat(child)
                    _require(opened.st_uid == expected_uid
                             and opened.st_gid == expected_gid
                             and stat.S_IMODE(opened.st_mode) == 0o755,
                             "prebuilt manifest parent controls changed")
            except BaseException:
                if child is not None:
                    os.close(child)
                raise
            os.close(descriptor)
            descriptor = child
        return descriptor
    except BaseException:
        os.close(descriptor)
        raise


def _rename_noreplace(old_name, new_name, directory):
    libc = ctypes.CDLL(None, use_errno=True)
    function = getattr(libc, "renameat2", None)
    _require(function is not None,
             "atomic no-replace rename is unavailable")
    result = function(
        ctypes.c_int(directory), ctypes.c_char_p(os.fsencode(old_name)),
        ctypes.c_int(directory), ctypes.c_char_p(os.fsencode(new_name)),
        ctypes.c_uint(RENAME_NOREPLACE))
    if result != 0:
        number = ctypes.get_errno()
        if number == errno.EEXIST:
            raise FileExistsError(number, os.strerror(number), new_name)
        raise OSError(number, os.strerror(number), new_name)


def _copy_bound_file(source, source_identity, destination, binding, mode,
                     *, expected_uid=0, expected_gid=0):
    parent = _open_parent(destination)
    candidate = "." + Path(destination).name + ".candidate-" + secrets.token_hex(16)
    target = None
    renamed = False
    try:
        _require(_identity(os.fstat(source)) == source_identity,
                 "prebuilt source changed before installation")
        target = os.open(
            candidate, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
            | os.O_CLOEXEC, mode, dir_fd=parent)
        os.lseek(source, 0, os.SEEK_SET)
        digest = hashlib.sha256()
        count = 0
        while True:
            chunk = os.read(source, 65536)
            if not chunk:
                break
            count += len(chunk)
            _require(count <= binding["bytes"],
                     "prebuilt source grew while installing")
            digest.update(chunk)
            view = memoryview(chunk)
            while view:
                written = os.write(target, view)
                _require(written > 0,
                         "prebuilt installation copy made no progress")
                view = view[written:]
        os.fchmod(target, mode)
        os.fsync(target)
        observed = os.fstat(target)
        _require(count == binding["bytes"]
                 and digest.hexdigest() == binding["sha256"]
                 and _identity(os.fstat(source)) == source_identity
                 and stat.S_ISREG(observed.st_mode) and observed.st_nlink == 1
                 and observed.st_size == binding["bytes"]
                 and observed.st_uid == expected_uid
                 and observed.st_gid == expected_gid
                 and stat.S_IMODE(observed.st_mode) == mode,
                 "installed prebuilt artifact differs")
        os.close(target)
        target = None
        _rename_noreplace(candidate, Path(destination).name, parent)
        renamed = True
        os.fsync(parent)
    finally:
        if target is not None:
            os.close(target)
        if not renamed:
            try:
                os.unlink(candidate, dir_fd=parent)
            except FileNotFoundError:
                pass
        os.close(parent)


def _run(command, *, runner=subprocess.run, pass_fds=()):
    result = runner(
        command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
        stderr=subprocess.PIPE, timeout=120, check=False,
        env={"LANG": "C.UTF-8", "LC_ALL": "C.UTF-8",
             "PATH": "/usr/sbin:/usr/bin:/sbin:/bin"},
        pass_fds=pass_fds)
    stdout = result.stdout if isinstance(result.stdout, bytes) else b""
    stderr = result.stderr if isinstance(result.stderr, bytes) else b""
    _require(type(result.returncode) is int and result.returncode == 0
             and len(stdout) <= MAX_COMMAND_BYTES
             and len(stderr) <= MAX_COMMAND_BYTES,
             "prebuilt SELinux installation command failed or exceeded bounds")
    return result


def _write_manifest(path, value, *, expected_uid=0, expected_gid=0):
    path = Path(path)
    parent = _open_or_create_parent(
        path, expected_uid=expected_uid, expected_gid=expected_gid)
    descriptor = None
    try:
        descriptor = os.open(
            path.name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
            | os.O_CLOEXEC, 0o444, dir_fd=parent)
        raw = _canonical_bytes(value)
        view = memoryview(raw)
        while view:
            written = os.write(descriptor, view)
            _require(written > 0, "prebuilt manifest write made no progress")
            view = view[written:]
        os.fchmod(descriptor, 0o444)
        os.fsync(descriptor)
        observed = os.fstat(descriptor)
        _require(stat.S_ISREG(observed.st_mode) and observed.st_nlink == 1
                 and observed.st_uid == expected_uid
                 and observed.st_gid == expected_gid
                 and observed.st_size == len(raw)
                 and stat.S_IMODE(observed.st_mode) == 0o444,
                 "prebuilt installed manifest controls changed")
        os.fsync(parent)
    finally:
        if descriptor is not None:
            os.close(descriptor)
        os.close(parent)


def _policy_source_record(source_hashes):
    keys = {
        "te_sha256": "image/atomic/selinux/symbi_atomic_update.te",
        "fc_sha256": "image/atomic/selinux/symbi_atomic_update.fc",
        "launcher_sha256": "image/atomic/selinux/symbi-atomic-update.c",
        "bridge_sha256": "image/atomic/selinux/symbi-bootc-transition.c",
    }
    return {name: source_hashes[path] for name, path in keys.items()}


def _prepare_controller(path, *, expected_uid=0, expected_gid=0):
    descriptor = os.open(
        path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        before = os.fstat(descriptor)
        _require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
                 and before.st_uid == expected_uid
                 and before.st_gid == expected_gid
                 and 0 < before.st_size <= source_install.POLICY_MAX_BYTES,
                 "prebuilt controller controls changed")
        os.fchmod(descriptor, 0o444)
        os.fsync(descriptor)
        after = os.fstat(descriptor)
        _require(stat.S_ISREG(after.st_mode) and after.st_nlink == 1
                 and after.st_dev == before.st_dev
                 and after.st_ino == before.st_ino
                 and after.st_uid == expected_uid
                 and after.st_gid == expected_gid
                 and after.st_size == before.st_size
                 and stat.S_IMODE(after.st_mode) == 0o444,
                 "prebuilt controller changed while fixing controls")
    finally:
        os.close(descriptor)


def install_bundle(bundle, *, runner=subprocess.run,
                   semantic_collector=source_install.expanded_evidence,
                   context_checker=source_install.require_default_file_context,
                   entrypoint_path=ENTRYPOINT_PATH, bridge_path=BRIDGE_PATH,
                   interpreter_path=INTERPRETER_PATH,
                   controller_path=CONTROLLER_PATH,
                   manifest_path=MANIFEST_PATH,
                   policy_glob=Path("/etc/selinux/targeted/policy/policy.*"),
                   expected_uid=0, expected_gid=0):
    """Install an already-opened bundle without reopening its source paths."""
    _require(isinstance(bundle, OpenBundle) and bundle.directory is not None,
             "prebuilt bundle is closed")
    entrypoint_path = Path(entrypoint_path)
    interpreter_path = Path(interpreter_path)
    bridge_path = Path(bridge_path)
    controller_path = Path(controller_path)
    manifest_path = Path(manifest_path)
    for name in artifact.ARTIFACTS:
        _require(_identity(os.fstat(bundle.files[name])) ==
                 bundle.identities[name],
                 "prebuilt source changed before installation")
    _prepare_controller(controller_path, expected_uid=expected_uid,
                        expected_gid=expected_gid)
    _copy_bound_file(
        bundle.files["symbi-atomic-update"],
        bundle.identities["symbi-atomic-update"], entrypoint_path,
        bundle.contract["artifacts"]["symbi-atomic-update"], 0o755,
        expected_uid=expected_uid, expected_gid=expected_gid)
    _copy_bound_file(
        bundle.files["symbi-atomic-python3"],
        bundle.identities["symbi-atomic-python3"], interpreter_path,
        bundle.contract["artifacts"]["symbi-atomic-python3"], 0o755,
        expected_uid=expected_uid, expected_gid=expected_gid)
    _copy_bound_file(
        bundle.files["symbi-bootc-transition"],
        bundle.identities["symbi-bootc-transition"], bridge_path,
        bundle.contract["artifacts"]["symbi-bootc-transition"], 0o755,
        expected_uid=expected_uid, expected_gid=expected_gid)
    policy_fd = bundle.files["symbi_atomic_update.pp"]
    _require(_identity(os.fstat(policy_fd)) ==
             bundle.identities["symbi_atomic_update.pp"],
             "prebuilt policy source changed before installation")
    _run(["/usr/sbin/semodule", "-n", "-X", "400", "-i",
          "/proc/self/fd/" + str(policy_fd)], runner=runner,
         pass_fds=(policy_fd,))
    _require(_identity(os.fstat(policy_fd)) ==
             bundle.identities["symbi_atomic_update.pp"],
             "prebuilt policy source changed during installation")
    policy_glob = Path(policy_glob)
    policy_files = sorted(policy_glob.parent.glob(policy_glob.name))
    _require(len(policy_files) == 1 and policy_files[0].is_file()
             and not policy_files[0].is_symlink(),
             "installed SELinux policy image is ambiguous")
    evidence = validate_sesearch_evidence(semantic_collector(policy_files[0]))
    _require(evidence == bundle.contract["expected_policy_contract"],
             "installed expanded SELinux policy differs from selection")
    context_checker(entrypoint_path, ENTRYPOINT_CONTEXT)
    context_checker(interpreter_path, INTERPRETER_CONTEXT)
    context_checker(bridge_path, BRIDGE_CONTEXT)
    entrypoint_hash = source_install.fixed_file(
        entrypoint_path, mode=0o755, maximum=artifact.ARTIFACTS[
            "symbi-atomic-update"][1])
    interpreter_hash = source_install.fixed_file(
        interpreter_path, mode=0o755, maximum=artifact.ARTIFACTS[
            "symbi-atomic-python3"][1])
    bridge_hash = source_install.fixed_file(
        bridge_path, mode=0o755, maximum=artifact.ARTIFACTS[
            "symbi-bootc-transition"][1])
    controller_hash = source_install.fixed_file(
        controller_path, mode=0o444, maximum=source_install.POLICY_MAX_BYTES)
    _require(entrypoint_hash == bundle.contract["artifacts"][
                 "symbi-atomic-update"]["sha256"]
             and interpreter_hash == bundle.contract["artifacts"][
                 "symbi-atomic-python3"]["sha256"]
             and bridge_hash == bundle.contract["artifacts"][
                 "symbi-bootc-transition"]["sha256"],
             "installed launcher bytes differ from selection")
    manifest = {
        "schema": 2,
        "policy": POLICY_NAME,
        "entrypoint": {"path": str(entrypoint_path),
                       "sha256": entrypoint_hash, "uid": 0, "gid": 0,
                       "mode": "0755", "selinux_label": ENTRYPOINT_CONTEXT},
        "bridge": {"path": str(bridge_path), "sha256": bridge_hash,
                   "uid": 0, "gid": 0, "mode": "0755",
                   "selinux_label": BRIDGE_CONTEXT},
        "interpreter": {"path": str(interpreter_path),
                        "sha256": interpreter_hash,
                        "uid": 0, "gid": 0, "mode": "0755",
                        "selinux_label": INTERPRETER_CONTEXT},
        "controller": {"path": str(controller_path),
                       "sha256": controller_hash, "uid": 0, "gid": 0,
                       "mode": "0444"},
        "controller_context": CONTROLLER_CONTEXT,
        "install_context": INSTALL_CONTEXT,
        "policy_sources": _policy_source_record(
            bundle.contract["source_sha256"]),
        "expanded_policy": evidence,
    }
    _write_manifest(manifest_path, manifest, expected_uid=expected_uid,
                    expected_gid=expected_gid)
    return manifest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--release-profile", choices=["headless"], required=True)
    parser.add_argument("--selection-lock-sha256", required=True)
    parser.add_argument("--install-contract-sha256", required=True)
    args = parser.parse_args()
    try:
        _require(os.geteuid() == 0
                 and (Path("/run/.containerenv").exists()
                      or Path("/.dockerenv").exists()),
                 "use the prebuilt installer only during an image build")
        with open_bundle(
                args.source, release_profile=args.release_profile,
                selection_lock_sha256=args.selection_lock_sha256,
                install_contract_sha256=
                args.install_contract_sha256) as bundle:
            install_bundle(bundle)
    except (OSError, ValueError) as error:
        parser.exit(1, "Prebuilt SELinux installation refused: "
                    + str(error) + "\n")


if __name__ == "__main__":
    main()
