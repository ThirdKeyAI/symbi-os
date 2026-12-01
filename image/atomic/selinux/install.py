#!/usr/bin/python3
"""Build, install, query and bind the minimal Atomic update policy module."""
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess

if __package__:
    from .policy import (BRIDGE_CONTEXT, BRIDGE_PATH, CONTROLLER_CONTEXT,
                         CONTROLLER_PATH, ENTRYPOINT_CONTEXT, ENTRYPOINT_PATH,
                         FC_SOURCE, INSTALL_CONTEXT, INTERPRETER_CONTEXT,
                         INTERPRETER_PATH, INTERPRETER_SOURCE_PATH,
                         INSTALL_TRANSITION_INVENTORY, MANIFEST_PATH, POLICY_NAME,
                         TE_SOURCE, validate_policy_sources,
                         validate_sesearch_evidence)
else:
    from policy import (BRIDGE_CONTEXT, BRIDGE_PATH, CONTROLLER_CONTEXT,
                        CONTROLLER_PATH, ENTRYPOINT_CONTEXT, ENTRYPOINT_PATH,
                        FC_SOURCE, INSTALL_CONTEXT, INTERPRETER_CONTEXT,
                        INTERPRETER_PATH, INTERPRETER_SOURCE_PATH,
                        INSTALL_TRANSITION_INVENTORY, MANIFEST_PATH, POLICY_NAME,
                        TE_SOURCE, validate_policy_sources,
                        validate_sesearch_evidence)


ROOT = Path("/tmp/symbi-atomic-update-policy")
POLICY_MAX_BYTES = 256 * 1024
INTERPRETER_MAX_BYTES = 32 * 1024 * 1024
QUERY_MAX_BYTES = 128 * 1024


def digest(path):
    with Path(path).open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def fixed_file(path, *, mode, maximum):
    path = Path(path)
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        before = os.fstat(descriptor)
        if (not stat.S_ISREG(before.st_mode) or before.st_uid != 0
                or before.st_gid != 0 or before.st_nlink != 1
                or stat.S_IMODE(before.st_mode) != mode
                or not 0 < before.st_size <= maximum):
            raise ValueError("image-owned Atomic update file controls differ")
        with os.fdopen(os.dup(descriptor), "rb") as stream:
            value = hashlib.file_digest(stream, "sha256").hexdigest()
        after = os.fstat(descriptor)
        identity = lambda item: (item.st_dev, item.st_ino, item.st_mode,
                                 item.st_uid, item.st_gid, item.st_nlink,
                                 item.st_size, item.st_mtime_ns, item.st_ctime_ns)
        if identity(before) != identity(after):
            raise ValueError("image-owned Atomic update file changed")
        return value
    finally:
        os.close(descriptor)


def install_private_interpreter(source, destination, *, expected_uid=0,
                                expected_gid=0):
    """Copy one pinned-base interpreter into the private executable type."""
    source, destination = Path(source), Path(destination)
    if (not source.is_absolute() or not destination.is_absolute()
            or destination.name in ("", ".", "..")):
        raise ValueError("Atomic update interpreter paths differ")
    source_fd = os.open(source, os.O_RDONLY | os.O_CLOEXEC)
    parent_fd = output_fd = None
    created = False
    try:
        before = os.fstat(source_fd)
        if (not stat.S_ISREG(before.st_mode) or before.st_uid != expected_uid
                or before.st_gid != expected_gid or before.st_nlink < 1
                or stat.S_IMODE(before.st_mode) != 0o755
                or not 0 < before.st_size <= INTERPRETER_MAX_BYTES):
            raise ValueError("Atomic update interpreter source controls differ")
        parent_fd = os.open(
            destination.parent,
            os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        parent = os.fstat(parent_fd)
        if (not stat.S_ISDIR(parent.st_mode)
                or parent.st_uid != expected_uid or parent.st_gid != expected_gid
                or parent.st_mode & 0o022):
            raise ValueError("Atomic update interpreter parent controls differ")
        output_fd = os.open(
            destination.name,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
            | os.O_CLOEXEC,
            0o755, dir_fd=parent_fd)
        created = True
        digest_value = hashlib.sha256()
        count = 0
        while True:
            block = os.read(source_fd, 65536)
            if not block:
                break
            count += len(block)
            if count > before.st_size:
                raise ValueError("Atomic update interpreter source grew")
            digest_value.update(block)
            view = memoryview(block)
            while view:
                written = os.write(output_fd, view)
                if written <= 0:
                    raise OSError("Atomic update interpreter copy stopped")
                view = view[written:]
        os.fchmod(output_fd, 0o755)
        os.fsync(output_fd)
        after = os.fstat(source_fd)
        installed = os.fstat(output_fd)
        identity = lambda item: (
            item.st_dev, item.st_ino, item.st_mode, item.st_uid, item.st_gid,
            item.st_nlink, item.st_size, item.st_mtime_ns, item.st_ctime_ns)
        if (identity(before) != identity(after) or count != before.st_size
                or not stat.S_ISREG(installed.st_mode)
                or installed.st_uid != expected_uid
                or installed.st_gid != expected_gid or installed.st_nlink != 1
                or stat.S_IMODE(installed.st_mode) != 0o755
                or installed.st_size != count):
            raise ValueError("Atomic update interpreter copy differs")
        os.fsync(parent_fd)
        return digest_value.hexdigest()
    except BaseException:
        if created and parent_fd is not None:
            try:
                os.unlink(destination.name, dir_fd=parent_fd)
            except FileNotFoundError:
                pass
        raise
    finally:
        if output_fd is not None:
            os.close(output_fd)
        if parent_fd is not None:
            os.close(parent_fd)
        os.close(source_fd)


def run(command, *, cwd=None, require_empty_stderr=False):
    result = subprocess.run(command, cwd=cwd, stdin=subprocess.DEVNULL,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            timeout=120, check=False,
                            env={"LANG": "C.UTF-8", "PATH": "/usr/sbin:/usr/bin:/sbin:/bin"})
    if (len(result.stdout) > QUERY_MAX_BYTES or len(result.stderr) > QUERY_MAX_BYTES
            or result.returncode != 0
            or (require_empty_stderr and result.stderr)):
        raise ValueError("Atomic update policy build/query command failed")
    return result.stdout.decode("utf-8", "strict")


def require_default_file_context(path, expected):
    """Require the exact file context bootc will apply when deploying the image."""
    value = run(["/usr/bin/matchpathcon", "-N", "-n", "-m", "file",
                 str(path)], require_empty_stderr=True)
    if value != expected + "\n":
        raise ValueError("Atomic update default file context differs")


def query(policy, mode, source, target, klass, permission=None):
    command = ["/usr/bin/sesearch", mode]
    if source is not None:
        command += ["-s", source]
    if target is not None:
        command += ["-t", target]
    command += ["-c", klass]
    if permission is not None:
        command += ["-p", permission]
    command.append(str(policy))
    raw = run(command)
    if any(not " " <= character <= "~" and character != "\n" for character in raw):
        raise ValueError("Atomic update sesearch output is not bounded ASCII")
    return [" ".join(line.split()) for line in raw.splitlines()
            if line.strip() and not line.lstrip().startswith("#")]


def queried_permission_target(line, klass, permission):
    """Return the compiled target token for one canonical matching allow rule."""
    match = re.fullmatch(
        r"allow ([A-Za-z0-9_]+) ([A-Za-z0-9_]+|self):"
        r"([A-Za-z0-9_]+) (.+);", line)
    if match is None or match.group(3) != klass:
        return None
    value = match.group(4)
    if value.startswith("{ ") and value.endswith(" }"):
        permissions = value[2:-2].split()
        if (not permissions
                or any(re.fullmatch(r"[a-z_]+", item) is None
                       for item in permissions)
                or len(set(permissions)) != len(permissions)):
            return None
    elif re.fullmatch(r"[a-z_]+", value) is not None:
        permissions = [value]
    else:
        return None
    if permission not in permissions:
        return None
    return match.group(2)


def contains_queried_permission(lines, klass, permission):
    """Accept attribute-backed grants selected by exact sesearch arguments."""
    return bool(lines) and all(
        queried_permission_target(line, klass, permission) is not None
        for line in lines)


def controller_has_forbidden_process_permission(lines, permission):
    """Reject controller authority except compiled same-domain sigkill."""
    targets = [queried_permission_target(line, "process", permission)
               for line in lines]
    if any(target is None for target in targets):
        return bool(lines)
    if permission == "sigkill":
        return any(target != "symbi_atomic_update_t" for target in targets)
    return bool(targets)


def install_transition_inventory(lines):
    """Inventory every controller process transition whose destination is install_t."""
    if not isinstance(lines, list) or len(lines) > 4096 or any(
            not isinstance(line, str) or len(line) > 4096 for line in lines):
        raise ValueError("expanded process transition inventory is invalid")
    if len(set(lines)) != len(lines):
        raise ValueError("expanded process transition inventory is ambiguous")
    pattern = re.compile(
        r"type_transition ([A-Za-z0-9_]+) ([A-Za-z0-9_]+):"
        r"([A-Za-z0-9_]+) ([A-Za-z0-9_]+);")
    install_rules = []
    for line in lines:
        match = pattern.fullmatch(line)
        if (match is None or match.group(1) != "symbi_atomic_update_t"
                or match.group(3) != "process"):
            raise ValueError("expanded process transition rule is not canonical")
        if match.group(4) == "install_t":
            install_rules.append(line)
    return {
        "schema": 1,
        "source": "symbi_atomic_update_t",
        "class": "process",
        "destination": "install_t",
        "rules": sorted(install_rules),
    }


def collect_expanded_evidence(policy):
    """Collect a bounded semantic candidate before applying the exact contract."""
    transition_inventory = install_transition_inventory(query(
        policy, "-T", "symbi_atomic_update_t", None, "process"))
    required = {
        "controller_interpreter_execute": contains_queried_permission(
            query(policy, "-A", "symbi_atomic_update_t",
                  "symbi_atomic_python_exec_t", "file", "execute"),
            "file", "execute"),
        "controller_interpreter_execute_no_trans":
            contains_queried_permission(
                query(policy, "-A", "symbi_atomic_update_t",
                      "symbi_atomic_python_exec_t", "file",
                      "execute_no_trans"),
                "file", "execute_no_trans"),
        "init_entrypoint": contains_queried_permission(
            query(policy, "-A", "symbi_atomic_update_t",
                  "symbi_atomic_update_exec_t", "file", "entrypoint"),
            "file", "entrypoint"),
        "init_transition": contains_queried_permission(
            query(policy, "-A", "init_t", "symbi_atomic_update_t",
                  "process", "transition"),
            "process", "transition"),
        "bridge_entrypoint": contains_queried_permission(
            query(policy, "-A", "install_t", "symbi_bootc_transition_exec_t",
                  "file", "entrypoint"),
            "file", "entrypoint"),
        "bridge_transition": contains_queried_permission(
            query(policy, "-A", "symbi_atomic_update_t", "install_t",
                  "process", "transition"),
            "process", "transition"),
        "bridge_type_transition": (
            transition_inventory == INSTALL_TRANSITION_INVENTORY),
        "install_sigchld": contains_queried_permission(
            query(policy, "-A", "install_t", "symbi_atomic_update_t",
                  "process", "sigchld"),
            "process", "sigchld"),
    }
    forbidden_permissions = (
        "noatsecure", "setexec", "setcurrent", "dyntransition",
        "siginh", "rlimitinh", "sigkill",
    )
    forbidden = {
        "controller_generic_bin_execute": bool(
            query(policy, "-A", "symbi_atomic_update_t", "bin_t", "file",
                  "execute")
            or query(policy, "-A", "symbi_atomic_update_t", "bin_t", "file",
                     "execute_no_trans")),
        "shared_install_type_transition": any(
            rule == "type_transition symbi_atomic_update_t "
            "install_exec_t:process install_t;"
            for rule in transition_inventory["rules"]),
        "generic_install_transition": bool(query(
            policy, "-A", "unconfined_service_t", "install_t",
            "process", "transition")),
        # These are authorities the controller must not hold. Fedora deliberately
        # grants init_t lifecycle permissions targeting every domain; those
        # incoming rules do not authorize the controller to act on another domain.
        "controller_forbidden_process_permissions": any(
            controller_has_forbidden_process_permission(
                query(policy, "-A", "symbi_atomic_update_t", None,
                      "process", permission), permission)
            for permission in forbidden_permissions),
        "controller_policy_load": bool(query(
            policy, "-A", "symbi_atomic_update_t", None, "security", "load_policy")),
        "controller_enforcing_change": bool(query(
            policy, "-A", "symbi_atomic_update_t", None, "security", "setenforce")),
    }
    return {
        "schema": 2, "policy": POLICY_NAME,
        "install_transition_inventory": transition_inventory,
        "required": required, "forbidden": forbidden,
    }


def expanded_evidence(policy):
    """Return only an exact reviewed semantic result."""
    return validate_sesearch_evidence(collect_expanded_evidence(policy))


def validate_and_retain_expanded_evidence(candidate, output):
    """Retain the bounded native result even when the exact contract rejects it."""
    passed = False
    failure = "expanded-policy-mismatch"
    try:
        evidence = validate_sesearch_evidence(candidate)
        passed = True
        failure = None
    except ValueError:
        evidence = None
    record = {
        "schema": 1,
        "passed": passed,
        "failure": failure,
        "candidate": candidate,
    }
    raw = (json.dumps(record, sort_keys=True, separators=(",", ":"))
           + "\n").encode("utf-8")
    if len(raw) > POLICY_MAX_BYTES:
        raise ValueError("Atomic update policy result exceeds its evidence bound")
    directory = os.open(
        Path(output), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        descriptor = os.open(
            "atomic-update-policy.json",
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
            0o600, dir_fd=directory)
        try:
            view = memoryview(raw)
            while view:
                written = os.write(descriptor, view)
                if written <= 0:
                    raise OSError("Atomic update policy evidence write stopped")
                view = view[written:]
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
    finally:
        os.close(directory)
    if not passed:
        validate_sesearch_evidence(candidate)
    return evidence


def main():
    if os.geteuid() != 0 or not (Path("/run/.containerenv").exists()
                                  or Path("/.dockerenv").exists()):
        raise SystemExit("Use only during the image build")
    te = ROOT / (POLICY_NAME + ".te")
    fc = ROOT / (POLICY_NAME + ".fc")
    validate_policy_sources(te.read_bytes(), fc.read_bytes())
    os.chmod(CONTROLLER_PATH, 0o444, follow_symlinks=False)
    controller_hash = fixed_file(CONTROLLER_PATH, mode=0o444,
                                 maximum=POLICY_MAX_BYTES)
    interpreter_source_hash = install_private_interpreter(
        INTERPRETER_SOURCE_PATH, INTERPRETER_PATH)
    interpreter_hash = fixed_file(
        INTERPRETER_PATH, mode=0o755, maximum=INTERPRETER_MAX_BYTES)
    if interpreter_hash != interpreter_source_hash:
        raise ValueError("Atomic update interpreter bytes differ from source")
    compile_flags = [
        "/usr/bin/gcc", "-std=c17", "-O2", "-fPIE", "-pie", "-fno-ident",
        "-Werror", "-Wall", "-Wextra", "-Wl,-z,relro,-z,now",
        "-Wl,--build-id=none", "-o",
    ]
    run([*compile_flags, str(ENTRYPOINT_PATH),
         str(ROOT / "symbi-atomic-update.c")])
    run([*compile_flags, str(BRIDGE_PATH),
         str(ROOT / "symbi-bootc-transition.c")])
    for path in (ENTRYPOINT_PATH, BRIDGE_PATH):
        os.chmod(path, 0o755, follow_symlinks=False)
    entrypoint_hash = fixed_file(
        ENTRYPOINT_PATH, mode=0o755, maximum=POLICY_MAX_BYTES)
    bridge_hash = fixed_file(
        BRIDGE_PATH, mode=0o755, maximum=POLICY_MAX_BYTES)
    run(["/usr/bin/make", "-f", "/usr/share/selinux/devel/Makefile",
         POLICY_NAME + ".pp"], cwd=ROOT)
    module = ROOT / (POLICY_NAME + ".pp")
    fixed_file(module, mode=0o644, maximum=POLICY_MAX_BYTES)
    run(["/usr/sbin/semodule", "-n", "-X", "400", "-i", str(module)])
    policy_files = sorted(Path("/etc/selinux/targeted/policy").glob("policy.*"))
    if len(policy_files) != 1:
        raise ValueError("installed SELinux policy image is ambiguous")
    candidate = collect_expanded_evidence(policy_files[0])
    evidence = validate_and_retain_expanded_evidence(
        candidate, Path("/symbi-build-evidence"))
    require_default_file_context(ENTRYPOINT_PATH, ENTRYPOINT_CONTEXT)
    require_default_file_context(BRIDGE_PATH, BRIDGE_CONTEXT)
    require_default_file_context(INTERPRETER_PATH, INTERPRETER_CONTEXT)
    manifest = {
        "schema": 2, "policy": POLICY_NAME,
        "entrypoint": {"path": str(ENTRYPOINT_PATH), "sha256": entrypoint_hash,
                       "uid": 0, "gid": 0, "mode": "0755",
                       "selinux_label": ENTRYPOINT_CONTEXT},
        "bridge": {"path": str(BRIDGE_PATH), "sha256": bridge_hash,
                   "uid": 0, "gid": 0, "mode": "0755",
                   "selinux_label": BRIDGE_CONTEXT},
        "interpreter": {"path": str(INTERPRETER_PATH),
                        "sha256": interpreter_hash,
                        "uid": 0, "gid": 0, "mode": "0755",
                        "selinux_label": INTERPRETER_CONTEXT},
        "controller": {"path": str(CONTROLLER_PATH), "sha256": controller_hash,
                       "uid": 0, "gid": 0, "mode": "0444"},
        "controller_context": CONTROLLER_CONTEXT,
        "install_context": INSTALL_CONTEXT,
        "policy_sources": {"te_sha256": hashlib.sha256(TE_SOURCE).hexdigest(),
                           "fc_sha256": hashlib.sha256(FC_SOURCE).hexdigest(),
                           "launcher_sha256": digest(
                               ROOT / "symbi-atomic-update.c"),
                           "bridge_sha256": digest(
                               ROOT / "symbi-bootc-transition.c")},
        "expanded_policy": evidence,
    }
    MANIFEST_PATH.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
    descriptor = os.open(MANIFEST_PATH, os.O_WRONLY | os.O_CREAT | os.O_EXCL
                         | os.O_CLOEXEC, 0o444)
    try:
        raw = (json.dumps(manifest, sort_keys=True, separators=(",", ":")) + "\n").encode()
        if os.write(descriptor, raw) != len(raw):
            raise OSError("short Atomic update manifest write")
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
if __name__ == "__main__":
    main()
