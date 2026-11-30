#!/usr/bin/env python3
"""Authenticate and inventory the exact securecore headless base on hosted CI."""
import fnmatch
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import stat
import sys
import time
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from image.headless.bounded_process import run_bounded


EXPECTED_TAG = "ghcr.io/secureblue/securecore-main-hardened:latest"
IMAGE = re.compile(r"ghcr\.io/secureblue/securecore-main-hardened@(sha256:[a-f0-9]{64})")
DISCOVERED = "discovered-awaiting-hosted-signature-verification"
AUTHENTICATED = "signature-verified-awaiting-hosted-compatibility"
VERIFIED = "verified-compatible-base-awaiting-image-qualification"
OUTER_LIMITS = {"memory.max": "2147483648", "memory.swap.max": "0",
                "cpu.max": "100000 100000", "pids.max": "256"}
INNER_LIMITS = {"memory.max": "536870912", "memory.swap.max": "0",
                "cpu.max": "50000 100000", "pids.max": "64"}
INDEX_TYPES = {"application/vnd.oci.image.index.v1+json",
               "application/vnd.docker.distribution.manifest.list.v2+json"}
MANIFEST_TYPES = {"application/vnd.oci.image.manifest.v1+json",
                  "application/vnd.docker.distribution.manifest.v2+json"}
CAPABILITY_FIELDS = ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb")
STORAGE_BYTES = 8 * 1024**3
HOST_RESERVE_BYTES = 4 * 1024**3
STORAGE_PROFILES = {
    "headless-base": {
        "backing": "headless-base-storage.ext4",
        "label": "SYMBIHEADLESS",
        "mount_prefix": "symbi-headless-base-",
    },
    "headless-selinux-artifact": {
        "backing": "headless-selinux-artifact-storage.ext4",
        "label": "SYMBISELINUX",
        "mount_prefix": "symbi-headless-selinux-",
    },
}
HOST_CONTAINERS = Path("/var/lib/containers")
STORAGE_TOOLS = {"mount": "/usr/bin/mount", "umount": "/usr/bin/umount",
                 "losetup": "/usr/sbin/losetup", "findmnt": "/usr/bin/findmnt",
                 "mkfs.ext4": "/usr/sbin/mkfs.ext4", "blkid": "/usr/sbin/blkid"}
GUEST_TIMEOUT = 420
CLEANUP_TIMEOUT = 15
PRIMARY_RUNTIME_SECONDS = 40 * 60
PRIMARY_WORK_SECONDS = 34 * 60
POST_UNIT_RUNTIME_SECONDS = 3 * 60
REPORT_RESERVE_SECONDS = 30
_COMMAND_DEADLINE = None


def sha256(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def require_candidate_state(config):
    discovery = (config.get("status") == DISCOVERED
                 and config.get("signature_verified") is False
                 and config.get("compatibility_verified") is False
                 and config.get("os_qualified") is False)
    authenticated = (config.get("status") == AUTHENTICATED
                     and config.get("signature_verified") is True
                     and config.get("compatibility_verified") is False
                     and config.get("os_qualified") is False)
    verified = (config.get("status") == VERIFIED
                and config.get("signature_verified") is True
                and config.get("compatibility_verified") is True
                and config.get("os_qualified") is False)
    if not (discovery or authenticated or verified):
        raise ValueError("headless base candidate state is incoherent")
    return config["status"]


def load_candidate(root):
    path = root / "image/headless/base-images.json"
    if path.is_symlink() or not path.is_file() or not 0 < path.stat().st_size <= 16384:
        raise ValueError("expected one bounded regular headless base candidate")
    sys.path.insert(0, str(root / "image/toolchain"))
    from reuse import unique_json
    config = unique_json(path.read_bytes())
    variants = config.get("variants")
    if (config.get("schema") != 1 or config.get("profile") != "headless"
            or not isinstance(variants, dict) or set(variants) != {"generic"}):
        raise ValueError("unexpected headless base candidate schema or variants")
    require_candidate_state(config)
    pin = variants["generic"]
    match = IMAGE.fullmatch(pin.get("image", ""))
    if (not match or match[1] == "sha256:" + "0" * 64
            or pin.get("discovery_reference") != EXPECTED_TAG):
        raise ValueError("unexpected securecore candidate")
    key = Path(pin.get("public_key", ""))
    if key.is_absolute() or ".." in key.parts or key.parts[:2] != ("image", "keys"):
        raise ValueError("unexpected securecore verification key path")
    resolved = (root / key).resolve(strict=True)
    if not resolved.is_relative_to(root.resolve() / "image/keys"):
        raise ValueError("securecore verification key escapes image/keys")
    if sha256(resolved) != pin.get("public_key_sha256"):
        raise ValueError("securecore verification key hash mismatch")
    return config, pin, resolved


def load_contract(root):
    path = root / "image/headless/base-contract.json"
    if path.is_symlink() or not path.is_file() or not 0 < path.stat().st_size <= 32768:
        raise ValueError("expected one bounded regular headless base contract")
    sys.path.insert(0, str(root / "image/toolchain"))
    from reuse import unique_json
    value = unique_json(path.read_bytes())
    expected = {"schema", "profile", "platform", "os_release", "required_tools",
                "build_only_tools", "build_only_paths", "bootc", "selinux",
                "forbidden_desktop", "ssh_host_private_key_glob"}
    if (not isinstance(value, dict) or set(value) != expected or value.get("schema") != 1
            or value.get("profile") != "headless"
            or value.get("platform") != {"os": "linux", "architecture": "amd64"}):
        raise ValueError("unexpected headless base contract")
    return value, path, sha256(path)


def require_signatures(signatures, exact_image):
    repository, digest = exact_image.split("@")
    if not isinstance(signatures, list) or not signatures:
        raise ValueError("no verified securecore signatures")
    for signature in signatures:
        try:
            critical = signature["critical"]
            valid = (critical["type"] == "cosign container image signature"
                     and critical["identity"]["docker-reference"] == repository
                     and critical["image"]["docker-manifest-digest"] == digest)
        except (KeyError, TypeError):
            raise ValueError("malformed verified securecore subject") from None
        if not valid:
            raise ValueError("verified securecore subject differs from the candidate")


def authentication_references(state, exact_image):
    if IMAGE.fullmatch(exact_image) is None:
        raise ValueError("exact securecore reference required")
    if state == DISCOVERED:
        return (EXPECTED_TAG, exact_image)
    if state in (AUTHENTICATED, VERIFIED):
        return (exact_image,)
    raise ValueError("unexpected headless authentication state")


def select_child_manifest(document, exact_image, platform):
    digest = exact_image.split("@", 1)[1]
    if not isinstance(document, dict) or document.get("schemaVersion") != 2:
        raise ValueError("malformed exact base manifest")
    media_type = document.get("mediaType")
    if media_type in MANIFEST_TYPES:
        return {"parent_digest": digest, "child_digest": digest,
                "platform": platform, "index": False}
    manifests = document.get("manifests")
    if media_type not in INDEX_TYPES or not isinstance(manifests, list) or not 0 < len(manifests) <= 256:
        raise ValueError("exact base is not a bounded OCI image or index")
    matches = []
    for item in manifests:
        if not isinstance(item, dict):
            raise ValueError("malformed exact base child descriptor")
        child = item.get("digest", "")
        child_platform = item.get("platform")
        if (not re.fullmatch(r"sha256:[a-f0-9]{64}", child)
                or item.get("mediaType") not in MANIFEST_TYPES
                or type(item.get("size")) is not int or not 0 < item["size"] <= 64 * 1024**2
                or not isinstance(child_platform, dict)):
            raise ValueError("malformed exact base child descriptor")
        if (child_platform.get("os") == platform["os"]
                and child_platform.get("architecture") == platform["architecture"]
                and child_platform.get("variant") in (None, "")):
            matches.append(child)
    if len(matches) != 1:
        raise ValueError("exactly one linux/amd64 child manifest is required")
    return {"parent_digest": digest, "child_digest": matches[0],
            "platform": platform, "index": True}


def validate_image_inspect(rows, child_reference, child_digest):
    try:
        if not isinstance(rows, list) or len(rows) != 1:
            raise ValueError("loaded exact child identity or platform changed")
        row = rows[0]
        image_id = "sha256:" + row["Id"].removeprefix("sha256:")
        if (not re.fullmatch(r"sha256:[a-f0-9]{64}", image_id)
                or row["Architecture"] != "amd64" or row["Os"] != "linux"
                or row["Digest"] != child_digest
                or child_reference not in row["RepoDigests"]):
            raise ValueError("loaded exact child identity or platform changed")
    except (IndexError, KeyError, TypeError, AttributeError) as error:
        raise ValueError("malformed loaded exact child inspection") from error
    return image_id


def validate_file_identity(identity, expected_path, *, executable=False,
                           maximum=1024**3):
    expected = {"present", "usable", "path", "resolved", "bytes", "sha256", "mode"}
    if not isinstance(identity, dict) or set(identity) != expected:
        raise ValueError("incomplete file identity: " + expected_path)
    path = Path(identity["path"])
    resolved = Path(identity["resolved"])
    mode = identity["mode"]
    if (identity["present"] is not True or identity["usable"] is not True
            or identity["path"] != expected_path or not path.is_absolute()
            or not resolved.is_absolute() or ".." in resolved.parts
            or str(resolved) != os.path.normpath(str(resolved))
            or type(identity["bytes"]) is not int
            or not 0 < identity["bytes"] <= maximum
            or not re.fullmatch(r"[a-f0-9]{64}", identity["sha256"])
            or type(mode) is not int or not 0 <= mode <= 0o7777
            or executable and mode & 0o111 == 0):
        raise ValueError("invalid file identity: " + expected_path)
    return identity


def _usable(identity):
    return (isinstance(identity, dict) and identity.get("present") is True
            and identity.get("usable") is True)


def _exact_keys(value, expected, label):
    if not isinstance(value, dict) or set(value) != set(expected):
        raise ValueError("unexpected " + label + " schema")


def _bounded_strings(value, label, *, maximum_items=128, maximum_bytes=65536):
    if (not isinstance(value, list) or len(value) > maximum_items
            or any(type(item) is not str for item in value)
            or sum(len(item.encode()) for item in value) > maximum_bytes):
        raise ValueError("malformed " + label)


def _validate_optional_identity(identity, expected_path, *, executable=False,
                                maximum=1024**3):
    if identity == {"present": False} or identity == {"present": True, "usable": False}:
        return False
    validate_file_identity(identity, expected_path, executable=executable,
                           maximum=maximum)
    return True


def _validate_command_record(row, command, *, unique_json=False):
    expected = {"command", "exit_code", "stdout", "stderr", "duration_ms"}
    if unique_json:
        expected.add("stdout_json_unique")
    _exact_keys(row, expected, "command record")
    if (row["command"] != command or type(row["exit_code"]) is not int
            or type(row["stdout"]) is not str or type(row["stderr"]) is not str
            or type(row["duration_ms"]) is not int or row["duration_ms"] < 0
            or unique_json and row["stdout_json_unique"] is not True):
        raise ValueError("malformed command record")


def validate_inventory(report, contract):
    try:
        _exact_keys(report, {"schema", "profile", "platform", "os_release",
            "isolation", "tools", "build_only_paths", "bootc", "default_target",
            "selinux", "forbidden_desktop", "ssh_host_private_keys", "rpm_inventory",
            "compatibility_blockers", "contract_satisfied", "resource_final",
            "os_qualified", "scope"}, "headless inventory")
        if (report.get("schema") != 1 or report.get("profile") != "headless"
                or report.get("platform") != contract["platform"]
                or report.get("os_qualified") is not False
                or report.get("scope") != "Read-only exact-base compatibility inventory; no build, boot, image or release qualification"):
            raise ValueError("headless compatibility scope changed")
        isolation = report["isolation"]
        groups = isolation.get("groups") if isinstance(isolation, dict) else None
        if (groups not in ([], [10001])
                or isolation != {"uid": 10001, "gid": 10001, "groups": groups,
                                 "limits": INNER_LIMITS,
                                 "capabilities": {name: "0" * 16
                                                  for name in CAPABILITY_FIELDS},
                                 "no_new_privileges": "1", "root_readonly": True,
                                 "interfaces": ["lo"]}):
            raise ValueError("headless inventory isolation changed")
        blockers = []
        release = report["os_release"]
        if (not isinstance(release, dict) or not 0 < len(release) <= 64
                or any(type(key) is not str or type(value) is not str
                       or not key or len(key.encode()) > 128 or len(value.encode()) > 4096
                       for key, value in release.items())):
            raise ValueError("malformed os-release inventory")
        for name in ("ID", "VERSION_ID", "VARIANT_ID", "IMAGE_ID"):
            if release.get(name) != contract["os_release"][name]:
                blockers.append("os-release:" + name)
        if not set(contract["os_release"]["ID_LIKE_contains"]).issubset(
                set(release.get("ID_LIKE", "").split())):
            blockers.append("os-release:ID_LIKE")
        tool_names = contract["required_tools"] + contract["build_only_tools"]
        if set(report["tools"]) != set(tool_names):
            raise ValueError("headless tool inventory changed")
        if set(report["build_only_paths"]) != set(contract["build_only_paths"]):
            raise ValueError("headless build-input inventory changed")
        for name in contract["required_tools"]:
            if not _validate_optional_identity(report["tools"][name], name,
                                               executable=True):
                blockers.append("required-input:" + name)
        for name in contract["build_only_tools"]:
            _validate_optional_identity(report["tools"][name], name,
                                        executable=True)
        for name in contract["build_only_paths"]:
            _validate_optional_identity(report["build_only_paths"][name], name)
        bootc = report["bootc"]
        _exact_keys(bootc, {"commands", "install_options"}, "bootc inventory")
        commands = bootc["commands"]
        expected_commands = [["/usr/bin/bootc", "--version"],
            ["/usr/bin/bootc", "install", "print-configuration"],
            ["/usr/bin/bootc", "install", "print-configuration", "--all"],
            ["/usr/bin/bootc", "install", "to-disk", "--help"],
            ["/usr/bin/bootc", "container", "lint", "--help"]]
        if not isinstance(commands, list) or len(commands) != len(expected_commands):
            blockers.append("bootc-command")
        else:
            for index, (row, command) in enumerate(zip(commands, expected_commands)):
                _validate_command_record(row, command, unique_json=index in (1, 2))
                if row["exit_code"] != 0:
                    blockers.append("bootc-command")
        _bounded_strings(bootc["install_options"], "bootc install options")
        if bootc["install_options"] != sorted(set(bootc["install_options"])):
            raise ValueError("non-canonical bootc install options")
        if not set(contract["bootc"]["install_options"]).issubset(bootc["install_options"]):
            blockers.append("bootc-install-options")
        target = report["default_target"]
        _exact_keys(target, {"target", "default_path", "default_resolved",
                             "default_target"}, "default target inventory")
        target_usable = _validate_optional_identity(
            target["target"], contract["bootc"]["target_path"])
        if (not target_usable
                or target.get("default_target") != contract["bootc"]["default_target"]
                or target.get("default_path") not in
                ("/etc/systemd/system/default.target",
                 "/usr/lib/systemd/system/default.target")
                or target.get("default_resolved") != target["target"].get("resolved")):
            blockers.append("default-target")
        selinux = report["selinux"]
        _exact_keys(selinux, {"config", "policies", "bootc_context"},
                    "SELinux inventory")
        if (not isinstance(selinux["config"], dict) or len(selinux["config"]) > 64
                or any(type(key) is not str or type(value) is not str
                       for key, value in selinux["config"].items())):
            raise ValueError("malformed SELinux configuration inventory")
        if any(selinux["config"].get(key) != value for key, value in contract["selinux"]["config"].items()):
            blockers.append("selinux-config")
        if len(selinux["policies"]) != 1 or not _usable(selinux["policies"][0]):
            blockers.append("selinux-policy")
        else:
            policy = selinux["policies"][0]
            validate_file_identity(policy, policy.get("path", ""), maximum=128 * 1024**2)
            policy_path = Path(policy["path"])
            policy_resolved = Path(policy["resolved"])
            policy_glob = Path(contract["selinux"]["policy_glob"])
            if (policy_resolved != policy_path
                    or policy_path.parent != policy_glob.parent
                    or not fnmatch.fnmatchcase(policy_path.name, policy_glob.name)):
                raise ValueError("SELinux policy identity escaped the contract")
        context = selinux["bootc_context"]
        _validate_command_record(context,
                                 ["/usr/sbin/matchpathcon", "-n", "/usr/bin/bootc"])
        fields = context.get("stdout", "").strip().split(":") if context.get("exit_code") == 0 else []
        if len(fields) < 3 or fields[2] != contract["selinux"]["bootc_exec_type"]:
            blockers.append("bootc-selinux-type")
        forbidden = report["forbidden_desktop"]
        _exact_keys(forbidden, {"executables", "session_directories"},
                    "forbidden desktop inventory")
        _bounded_strings(forbidden["executables"], "forbidden desktop executables")
        _bounded_strings(forbidden["session_directories"], "desktop session directories")
        if forbidden["session_directories"] != sorted(set(forbidden["session_directories"])):
            raise ValueError("non-canonical desktop session inventory")
        session_roots = [Path(name) for name in contract["forbidden_desktop"][
            "session_directories"]]
        if any(not Path(name).is_absolute()
               or not any(Path(name) == root or Path(name).parent == root
                          for root in session_roots)
               for name in forbidden["session_directories"]):
            raise ValueError("desktop session inventory escaped the contract")
        if forbidden["executables"]:
            blockers.append("desktop-executables")
        if forbidden["session_directories"]:
            blockers.append("desktop-sessions")
        _bounded_strings(report["ssh_host_private_keys"], "SSH host private keys")
        if report["ssh_host_private_keys"]:
            blockers.append("ssh-host-private-keys")
        packages = report["rpm_inventory"]
        _exact_keys(packages, {"entries", "count", "sha256", "command", "duration_ms"},
                    "RPM inventory")
        rows = packages["entries"]
        canonical = ("\n".join(rows) + "\n").encode()
        if (not isinstance(rows, list) or not 0 < len(rows) <= 10000
                or rows != sorted(set(rows)) or any(len(row.split("\t")) != 5 for row in rows)
                or packages.get("count") != len(rows)
                or packages.get("sha256") != hashlib.sha256(canonical).hexdigest()
                or packages.get("command") != ["/usr/bin/rpm", "-qa", "--qf",
                    "%{NAME}\t%{EPOCHNUM}\t%{VERSION}\t%{RELEASE}\t%{ARCH}\\n"]
                or type(packages.get("duration_ms")) is not int
                or packages["duration_ms"] < 0
                or len(canonical) > 4 * 1024**2):
            raise ValueError("complete canonical RPM inventory changed")
        final = report["resource_final"]
        events = dict(line.split() for line in final["memory.events"].splitlines())
        if (set(final) != {"memory.peak", "memory.events", "cpu.stat"}
                or any(events.get(name) != "0" for name in ("oom", "oom_kill", "oom_group_kill"))):
            raise ValueError("inner compatibility resource record changed")
        blockers = sorted(set(blockers))
        if (report.get("compatibility_blockers") != blockers
                or report.get("contract_satisfied") is not (not blockers)):
            raise ValueError("guest compatibility conclusion changed")
        return blockers
    except (KeyError, TypeError, AttributeError) as error:
        raise ValueError("malformed headless compatibility inventory") from error


def unique_json_output(data):
    def pairs(rows):
        value = {}
        for key, item in rows:
            if key in value:
                raise ValueError("duplicate JSON key in command output: " + key)
            value[key] = item
        return value
    return json.loads(data, object_pairs_hook=pairs)


def bounded_run(command, timeout, evidence, name, maximum=2 * 1024**2,
                input_path=None, env=None):
    if _COMMAND_DEADLINE is not None:
        remaining = _COMMAND_DEADLINE - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("headless verifier command deadline exhausted")
        timeout = min(timeout, remaining)
    return run_bounded(command, evidence, name, timeout,
                       stdout_limit=maximum, stderr_limit=maximum,
                       stdin_path=input_path,
                       stdin_limit=512 * 1024, env=env)


def save_output(result):
    return result.record()


def run_json(command, timeout, evidence, name, maximum=2 * 1024**2, env=None):
    observed = bounded_run(command, timeout, evidence, name, maximum, env=env)
    saved = save_output(observed)
    observed.check_returncode()
    return unique_json_output(observed.stdout), saved


def verify_exact(cosign, key, reference, evidence, name):
    signatures, saved = run_json(
        [str(cosign), "verify", "--key", str(key), "--output", "json", reference],
        120, evidence, name)
    require_signatures(signatures, reference)
    path = evidence / (name + ".json")
    path.write_text(json.dumps(signatures, indent=2) + "\n")
    path.chmod(0o600)
    return {**saved, "reference": reference, "sha256": sha256(path),
            "signatures": len(signatures)}


def _direct_regular(path, *, size=None, mode=None, owner=None):
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
            or size is not None and info.st_size != size
            or mode is not None and stat.S_IMODE(info.st_mode) != mode
            or owner is not None and info.st_uid != owner):
        raise ValueError("private storage backing identity changed")
    return {"device": info.st_dev, "inode": info.st_ino,
            "bytes": info.st_size, "mode": stat.S_IMODE(info.st_mode),
            "uid": info.st_uid, "gid": info.st_gid}


def _same_identity(path, identity):
    observed = _direct_regular(path, size=identity["bytes"],
                               mode=identity["mode"], owner=identity["uid"])
    if observed != identity:
        raise ValueError("private storage backing identity changed")


def _write_exclusive(path, content, mode=0o600):
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL
                         | os.O_CLOEXEC | os.O_NOFOLLOW, mode)
    try:
        encoded = content.encode() if isinstance(content, str) else content
        written = os.write(descriptor, encoded)
        if written != len(encoded):
            raise ValueError("short write to private storage configuration")
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    return _direct_regular(path, size=len(encoded), mode=mode, owner=0)


def _parse_blkid(text):
    result = {}
    for line in text.splitlines():
        key, separator, value = line.partition("=")
        if not separator or not key or key in result:
            raise ValueError("ambiguous private storage filesystem identity")
        result[key] = value
    return result


def _loop_rows(document):
    if not isinstance(document, dict) or set(document) != {"loopdevices"}:
        raise ValueError("malformed loop-device inventory")
    rows = document["loopdevices"]
    if not isinstance(rows, list) or len(rows) > 1:
        raise ValueError("unbounded loop-device inventory")
    return rows


def associated_loops(backing, evidence, name):
    document, saved = run_json(
        [STORAGE_TOOLS["losetup"], "--json", "--list", "--output",
         "NAME,BACK-FILE,OFFSET,SIZELIMIT,AUTOCLEAR,RO", "--associated", str(backing)],
        CLEANUP_TIMEOUT, evidence, name)
    return _loop_rows(document), saved


def _verify_loop(row, backing, *, require_autoclear=True):
    if not isinstance(row, dict):
        raise ValueError("malformed private storage loop identity")
    device = row.get("name")
    back_file = row.get("back-file")
    if (not isinstance(device, str) or re.fullmatch(r"/dev/loop[0-9]+", device) is None
            or not isinstance(back_file, str)
            or Path(back_file).resolve(strict=True) != backing.resolve(strict=True)
            or int(row.get("offset", -1)) != 0
            or int(row.get("sizelimit", -1)) not in (0, STORAGE_BYTES)
            or row.get("ro") not in (False, "0", 0)
            or require_autoclear and row.get("autoclear") not in (True, "1", 1)):
        raise ValueError("private storage loop identity changed")
    return Path(device)


def _find_mount(mountpoint, evidence, name, *, must_exist):
    observed = bounded_run(
        [STORAGE_TOOLS["findmnt"], "--json", "--mountpoint", str(mountpoint), "--output",
         "SOURCE,TARGET,FSTYPE,VFS-OPTIONS,FS-OPTIONS"],
        CLEANUP_TIMEOUT, evidence, name)
    saved = save_output(observed)
    if (not must_exist and observed.failure is None and observed.returncode == 1
            and not observed.stdout.strip() and not observed.stderr.strip()):
        return None, saved
    observed.check_returncode()
    document = unique_json_output(observed.stdout)
    filesystems = document.get("filesystems") if isinstance(document, dict) else None
    if not isinstance(filesystems, list) or len(filesystems) != 1:
        raise ValueError("private storage mount identity changed")
    return filesystems[0], saved


def _mount_propagation(path, evidence, name):
    document, saved = run_json(
        [STORAGE_TOOLS["findmnt"], "--json", "--target", str(path), "--output",
         "TARGET,PROPAGATION"], CLEANUP_TIMEOUT, evidence, name)
    rows = document.get("filesystems") if isinstance(document, dict) else None
    propagation = (rows[0].get("propagation")
                   if isinstance(rows, list) and len(rows) == 1
                   and isinstance(rows[0], dict) else None)
    if (not isinstance(rows, list) or len(rows) != 1
            or not isinstance(rows[0].get("target"), str)
            or not isinstance(propagation, str)
            or re.fullmatch(r"[a-z]+(?:,[a-z]+)*", propagation) is None):
        raise ValueError("host mount propagation inventory is malformed")
    return {"mount": rows[0], "propagation": propagation.split(","),
            "record": saved}


def privatize_mount_namespace(evidence):
    if os.readlink("/proc/self/ns/mnt") == os.readlink("/proc/1/ns/mnt"):
        raise ValueError("headless verifier lacks a private mount namespace")
    before = _mount_propagation(
        Path("/"), evidence, "host-mount-propagation-before")
    changed = bounded_run(
        [STORAGE_TOOLS["mount"], "--make-rprivate", "/"], CLEANUP_TIMEOUT,
        evidence, "host-mount-make-rprivate")
    after = _mount_propagation(
        Path("/"), evidence, "host-mount-propagation-after")
    if after["propagation"] != ["private"]:
        raise ValueError("private mount namespace propagation remained unsafe")
    changed.check_returncode()
    return {"before": before, "change": save_output(changed), "after": after}


def _require_private_mount_propagation(path, evidence, name):
    observed = _mount_propagation(path, evidence, name)
    if observed["propagation"] != ["private"]:
        raise ValueError("host container-state mount propagation is unsafe")
    return observed


def _verify_mount(row, mountpoint, loop):
    if not isinstance(row, dict):
        raise ValueError("malformed private storage mount identity")
    vfs_options = set(str(row.get("vfs-options", "")).split(","))
    fs_options = set(str(row.get("fs-options", "")).split(","))
    if (row.get("source") != str(loop) or row.get("target") != str(mountpoint)
            or row.get("fstype") != "ext4" or "rw" not in vfs_options | fs_options
            or not {"nodev", "nosuid"}.issubset(vfs_options | fs_options)):
        raise ValueError("private storage mount identity changed")
    mounted = mountpoint.stat()
    block = loop.stat()
    if (os.major(mounted.st_dev), os.minor(mounted.st_dev)) != (
            os.major(block.st_rdev), os.minor(block.st_rdev)):
        raise ValueError("private storage device identity changed")
    capacity = os.statvfs(mountpoint).f_blocks * os.statvfs(mountpoint).f_frsize
    if not 0 < capacity <= STORAGE_BYTES:
        raise ValueError("private storage capacity exceeded its hard ceiling")
    return capacity


def create_storage(root, evidence, run_id, attempt, *,
                   profile="headless-base"):
    if not re.fullmatch(r"[0-9]{1,32}", run_id) or not re.fullmatch(r"[0-9]{1,8}", attempt):
        raise ValueError("invalid hosted run identity for private storage")
    if profile not in STORAGE_PROFILES:
        raise ValueError("unknown private storage profile")
    storage_profile = STORAGE_PROFILES[profile]
    cache = root / ".cache"
    if cache.is_symlink() or not cache.is_dir() or cache.resolve() != cache:
        raise ValueError("headless cache root must be a direct directory")
    free = os.statvfs(cache).f_bavail * os.statvfs(cache).f_frsize
    if free < STORAGE_BYTES + HOST_RESERVE_BYTES:
        raise ValueError("host lacks the private storage ceiling plus reserve")
    if os.readlink("/proc/self/ns/mnt") == os.readlink("/proc/1/ns/mnt"):
        raise ValueError("headless verifier lacks a private mount namespace")
    backing = cache / storage_profile["backing"]
    if backing.exists() or backing.is_symlink():
        raise ValueError("private storage backing must start absent")
    descriptor = os.open(backing, os.O_WRONLY | os.O_CREAT | os.O_EXCL
                         | os.O_CLOEXEC | os.O_NOFOLLOW, 0o600)
    try:
        os.ftruncate(descriptor, STORAGE_BYTES)
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    identity = _direct_regular(backing, size=STORAGE_BYTES, mode=0o600,
                               owner=0)
    filesystem_uuid = str(uuid.uuid4())
    formatted = bounded_run(
        [STORAGE_TOOLS["mkfs.ext4"], "-q", "-F", "-m", "0", "-L",
         storage_profile["label"],
         "-U", filesystem_uuid, "-E", "lazy_itable_init=0,lazy_journal_init=0",
         str(backing)], 90, evidence, "storage-mkfs")
    formatted.check_returncode()
    _same_identity(backing, identity)
    blkid = bounded_run([STORAGE_TOOLS["blkid"], "-p", "-o", "export", str(backing)],
                        CLEANUP_TIMEOUT, evidence, "storage-blkid")
    blkid.check_returncode()
    fields = _parse_blkid(blkid.stdout)
    if (fields.get("TYPE") != "ext4"
            or fields.get("LABEL") != storage_profile["label"]
            or fields.get("UUID") != filesystem_uuid):
        raise ValueError("private storage filesystem identity changed")
    rows, no_loop = associated_loops(backing, evidence, "storage-loops-before")
    if rows:
        raise ValueError("private storage backing was already loop-attached")
    mountpoint = Path("/run") / (
        storage_profile["mount_prefix"] + run_id + "-" + attempt)
    if mountpoint.exists() or mountpoint.is_symlink():
        raise ValueError("private storage mountpoint must start absent")
    mountpoint.mkdir(mode=0o700)
    mount_identity = {"device": mountpoint.stat().st_dev,
                      "inode": mountpoint.stat().st_ino,
                      "mode": stat.S_IMODE(mountpoint.stat().st_mode)}
    mounted = bounded_run(
        [STORAGE_TOOLS["mount"], "-t", "ext4", "-o", "loop,rw,nodev,nosuid,noatime,nodiratime",
         str(backing), str(mountpoint)], 90, evidence, "storage-mount")
    mounted.check_returncode()
    mount_row, mount_record = _find_mount(mountpoint, evidence,
                                           "storage-findmnt", must_exist=True)
    rows, loop_record = associated_loops(backing, evidence, "storage-loops-mounted")
    if len(rows) != 1:
        raise ValueError("private storage requires exactly one loop device")
    loop = _verify_loop(rows[0], backing)
    capacity = _verify_mount(mount_row, mountpoint, loop)
    for directory in (mountpoint / "root", mountpoint / "run", mountpoint / "tmp",
                      mountpoint / "tmp/libpod", mountpoint / "home",
                      mountpoint / "config", mountpoint / "data", mountpoint / "cache",
                      mountpoint / "hooks", mountpoint / "containers-root",
                      mountpoint / "root/volumes", mountpoint / "root/libpod"):
        directory.mkdir(mode=0o700)
    auth = mountpoint / "auth.json"
    auth_identity = _write_exclusive(auth, b'{"auths": {}}\n')
    auth_sha256 = sha256(auth)
    storage_config = mountpoint / "storage.conf"
    storage_text = ("[storage]\n"
                    "driver = \"overlay\"\n"
                    f"runroot = \"{mountpoint / 'run'}\"\n"
                    f"graphroot = \"{mountpoint / 'root'}\"\n"
                    "imagestore = \"\"\n"
                    "transient_store = false\n\n"
                    "[storage.options]\n"
                    "additionalimagestores = []\n")
    storage_config_identity = _write_exclusive(storage_config, storage_text)
    storage_config_sha256 = sha256(storage_config)
    containers_conf = mountpoint / "containers.conf"
    containers_text = ("[engine]\n"
                       "events_logger = \"none\"\n"
                       f"image_copy_tmp_dir = \"{mountpoint / 'tmp'}\"\n"
                       f"static_dir = \"{mountpoint / 'root/libpod'}\"\n"
                       f"tmp_dir = \"{mountpoint / 'tmp/libpod'}\"\n"
                       f"volume_path = \"{mountpoint / 'root/volumes'}\"\n")
    containers_conf_identity = _write_exclusive(containers_conf, containers_text)
    containers_conf_sha256 = sha256(containers_conf)
    return {"profile": profile, "backing": backing,
            "backing_identity": identity,
            "filesystem_uuid": filesystem_uuid, "mountpoint": mountpoint,
            "mountpoint_identity": mount_identity, "loop": loop,
            "capacity_bytes": capacity, "auth": auth,
            "auth_identity": auth_identity, "storage_config": storage_config,
            "auth_sha256": auth_sha256,
            "storage_config_identity": storage_config_identity,
            "storage_config_sha256": storage_config_sha256,
            "containers_conf": containers_conf,
            "containers_conf_identity": containers_conf_identity,
            "containers_conf_sha256": containers_conf_sha256,
            "graph_root": mountpoint / "root", "run_root": mountpoint / "run",
            "static_dir": mountpoint / "root/libpod",
            "image_copy_tmp": mountpoint / "tmp",
            "libpod_tmp": mountpoint / "tmp/libpod",
            "home": mountpoint / "home", "config_home": mountpoint / "config",
            "data_home": mountpoint / "data", "cache_home": mountpoint / "cache",
            "hooks": mountpoint / "hooks", "volume_path": mountpoint / "root/volumes",
            "host_containers_source": mountpoint / "containers-root",
            "host_containers_bind": None,
            "records": {"mkfs": save_output(formatted),
                        "blkid": save_output(blkid), "loops_before": no_loop,
                        "mount": save_output(mounted), "findmnt": mount_record,
                        "loops_mounted": loop_record}}


def revalidate_storage_filesystem(storage, evidence, suffix):
    _same_identity(storage["backing"], storage["backing_identity"])
    row, mount_record = _find_mount(storage["mountpoint"], evidence,
                                     "storage-findmnt-" + suffix, must_exist=True)
    rows, loop_record = associated_loops(storage["backing"], evidence,
                                          "storage-loops-" + suffix)
    if len(rows) != 1 or _verify_loop(rows[0], storage["backing"]) != storage["loop"]:
        raise ValueError("private storage loop identity changed")
    _verify_mount(row, storage["mountpoint"], storage["loop"])
    return {"findmnt": mount_record, "loops": loop_record}


def _verify_private_host_bind(row, storage):
    binding = storage.get("host_containers_bind")
    if not isinstance(binding, dict) or not isinstance(row, dict):
        raise ValueError("private host container-state bind is unavailable")
    source = binding["source"]
    target = binding["target"]
    relative = source.relative_to(storage["mountpoint"])
    expected_source = str(storage["loop"]) + "[/" + relative.as_posix() + "]"
    vfs_options = set(str(row.get("vfs-options", "")).split(","))
    fs_options = set(str(row.get("fs-options", "")).split(","))
    source_identity = _directory_identity(source)
    target_identity = _directory_identity(target)
    mount_identity = _directory_identity(storage["mountpoint"])
    if (row.get("source") != expected_source
            or row.get("target") != str(target) or row.get("fstype") != "ext4"
            or "rw" not in vfs_options | fs_options
            or not {"nodev", "nosuid"}.issubset(vfs_options | fs_options)
            or source_identity != binding["source_identity"]
            or source_identity != target_identity
            or source_identity["device"] != mount_identity["device"]):
        raise ValueError("private host container-state bind identity changed")
    return {"source": str(source), "target": str(target),
            "source_identity": source_identity,
            "original_target_identity": binding["target_identity"]}


def bind_private_host_state(storage, evidence):
    source = storage["host_containers_source"]
    target = HOST_CONTAINERS
    source_identity = _directory_identity(source)
    target_identity = _directory_identity(target)
    if (source_identity["mode"] != 0o700 or source_identity["uid"] != 0
            or source_identity["gid"] != 0 or target_identity["uid"] != 0
            or target_identity["gid"] != 0):
        raise ValueError("host container-state bind directories have unsafe ownership")
    propagation = _require_private_mount_propagation(
        target, evidence, "host-containers-propagation-before")
    existing, before = _find_mount(target, evidence, "host-containers-findmnt-before",
                                   must_exist=False)
    binding = {"source": source, "target": target,
               "source_identity": source_identity,
               "target_identity": target_identity, "prior_mount": existing,
               "verified": False}
    storage["host_containers_bind"] = binding
    mounted = bounded_run([STORAGE_TOOLS["mount"], "--bind", str(source), str(target)],
                          CLEANUP_TIMEOUT, evidence, "host-containers-bind")
    row, after = _find_mount(target, evidence, "host-containers-findmnt-bound",
                             must_exist=True)
    identity = _verify_private_host_bind(row, storage)
    binding["verified"] = True
    mounted.check_returncode()
    return {"propagation": propagation, "before": before,
            "mount": save_output(mounted), "after": after,
            "identity": identity}


def revalidate_private_host_state(storage, evidence, suffix):
    binding = storage.get("host_containers_bind")
    if not isinstance(binding, dict) or binding.get("verified") is not True:
        raise ValueError("private host container-state bind was not verified")
    row, record = _find_mount(binding["target"], evidence,
                              "host-containers-findmnt-" + suffix, must_exist=True)
    return {"findmnt": record, "identity": _verify_private_host_bind(row, storage)}


def confirm_private_host_state_restored(storage, evidence, suffix):
    binding = storage.get("host_containers_bind")
    if not isinstance(binding, dict):
        raise ValueError("private host container-state bind was not established")
    row, record = _find_mount(binding["target"], evidence,
                              "host-containers-findmnt-" + suffix, must_exist=False)
    if (row != binding["prior_mount"]
            or _directory_identity(binding["target"]) != binding["target_identity"]):
        raise ValueError("host container-state path was not restored")
    return {"findmnt": record, "mount": row,
            "target_identity": binding["target_identity"]}


def release_private_host_state(storage, evidence):
    records = {"normal_unmount": False, "restored": False}
    records["pre_unmount"] = revalidate_private_host_state(storage, evidence,
                                                             "before-unmount")
    binding = storage["host_containers_bind"]
    normal = bounded_run([STORAGE_TOOLS["umount"], str(binding["target"])],
                         CLEANUP_TIMEOUT, evidence, "host-containers-unmount")
    records["unmount"] = save_output(normal)
    try:
        normal.check_returncode()
        records["normal_unmount"] = True
    except Exception as error:
        records["unmount_failure"] = type(error).__name__ + ": " + str(error)
    current, records["mount_after_unmount"] = _find_mount(
        binding["target"], evidence, "host-containers-findmnt-after-unmount",
        must_exist=False)
    if current != binding["prior_mount"]:
        _verify_private_host_bind(current, storage)
        records["normal_unmount"] = False
        lazy = bounded_run([STORAGE_TOOLS["umount"], "--lazy", str(binding["target"])],
                           CLEANUP_TIMEOUT, evidence, "host-containers-unmount-lazy")
        records["lazy_unmount"] = save_output(lazy)
        lazy.check_returncode()
    records["restored_identity"] = confirm_private_host_state_restored(
        storage, evidence, "restored")
    records["restored"] = True
    return records


def _host_binary_identity(path):
    requested = Path(path)
    resolved = requested.resolve(strict=True)
    info = resolved.stat()
    if (not requested.is_absolute() or not stat.S_ISREG(info.st_mode)
            or info.st_size <= 0 or not os.access(requested, os.X_OK)):
        raise ValueError("host executable identity changed: " + str(requested))
    return {"path": str(requested), "resolved": str(resolved),
            "bytes": info.st_size, "mode": stat.S_IMODE(info.st_mode),
            "sha256": sha256(resolved)}


def host_storage_tool_identities(evidence):
    commands = {"mount": ["--version"], "umount": ["--version"],
                "losetup": ["--version"],
                "findmnt": ["--version"], "mkfs.ext4": ["-V"],
                "blkid": ["--version"]}
    result = {}
    for name, arguments in commands.items():
        path = STORAGE_TOOLS[name]
        observed = bounded_run([path, *arguments], 15, evidence,
                               "host-tool-" + name.replace(".", "-"))
        observed.check_returncode()
        result[name] = {"executable": _host_binary_identity(path),
                        "version_record": save_output(observed)}
    return result


def podman_environment(storage):
    return {"PATH": "/usr/sbin:/usr/bin", "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8",
            "HOME": str(storage["home"]), "XDG_CONFIG_HOME": str(storage["config_home"]),
            "XDG_DATA_HOME": str(storage["data_home"]),
            "XDG_CACHE_HOME": str(storage["cache_home"]),
            "TMPDIR": str(storage["image_copy_tmp"]),
            "CONTAINERS_CONF": str(storage["containers_conf"]),
            "CONTAINERS_STORAGE_CONF": str(storage["storage_config"]),
            "REGISTRY_AUTH_FILE": str(storage["auth"])}


def validate_podman_store(info, storage, *, require_empty=True):
    try:
        store = info["store"]
        expected = {"graphRoot": storage["graph_root"],
                    "runRoot": storage["run_root"],
                    "imageCopyTmpDir": storage["image_copy_tmp"],
                    "volumePath": storage["volume_path"],
                    "configFile": storage["storage_config"]}
        if (store.get("graphDriverName") != "overlay"
                or store.get("transientStore") is not False
                or info.get("host", {}).get("eventLogger") != "none"
                or any(store.get(name) != str(path) for name, path in expected.items())
                or require_empty and store.get("containerStore", {}).get("number") != 0
                or require_empty and store.get("imageStore", {}).get("number") != 0):
            raise ValueError("Podman effective store escaped the private storage contract")
        for name, path in expected.items():
            if name == "configFile":
                if path.is_symlink() or not path.is_file():
                    raise ValueError("Podman storage configuration changed")
            elif path.is_symlink() or not path.is_dir():
                raise ValueError("Podman private store path changed")
            if not path.resolve(strict=True).is_relative_to(storage["mountpoint"].resolve(strict=True)):
                raise ValueError("Podman effective store escaped the private filesystem")
        for path in (storage["static_dir"], storage["libpod_tmp"], storage["home"],
                     storage["config_home"], storage["data_home"],
                     storage["cache_home"], storage["hooks"],
                     storage["host_containers_source"]):
            if (path.is_symlink() or not path.is_dir()
                    or not path.resolve(strict=True).is_relative_to(
                        storage["mountpoint"].resolve(strict=True))):
                raise ValueError("Podman engine path escaped the private filesystem")
        if (_direct_regular(storage["storage_config"], owner=0)
                != storage["storage_config_identity"]
                or sha256(storage["storage_config"]) != storage["storage_config_sha256"]
                or _direct_regular(storage["auth"], owner=0) != storage["auth_identity"]
                or sha256(storage["auth"]) != storage["auth_sha256"]
                or _direct_regular(storage["containers_conf"], owner=0)
                != storage["containers_conf_identity"]
                or sha256(storage["containers_conf"])
                != storage["containers_conf_sha256"]):
            raise ValueError("Podman private configuration identity changed")
    except (KeyError, TypeError, AttributeError) as error:
        raise ValueError("malformed Podman private store inventory") from error
    return {name: str(path) for name, path in expected.items()}


def host_identity(evidence, group, limits, podman, podman_env, storage,
                  storage_tools):
    version, version_record = run_json(
        podman + ["version", "--format=json"], 30, evidence, "host-podman-version",
        env=podman_env)
    info, info_record = run_json(
        podman + ["info", "--format=json"], 30, evidence, "host-podman-info",
        env=podman_env)
    private_store = validate_podman_store(info, storage)
    runtime = info.get("host", {}).get("ociRuntime", {})
    runtime_path = runtime.get("path")
    if (not isinstance(runtime_path, str) or not runtime_path.startswith("/")
            or not Path(runtime_path).is_file()):
        raise ValueError("host OCI runtime identity is unavailable")
    runtime_version = bounded_run([runtime_path, "--version"], 30, evidence,
                                  "host-oci-runtime-version")
    runtime_version.check_returncode()
    systemd_version = bounded_run(["/usr/lib/systemd/systemd", "--version"], 30, evidence,
                                  "host-systemd-version")
    systemd_version.check_returncode()
    host_write_confinement = revalidate_private_host_state(
        storage, evidence, "after-host-info")
    return {"podman": version, "podman_info": info,
            "podman_environment": podman_env, "private_store": private_store,
            "host_write_confinement": host_write_confinement,
            "podman_records": [version_record, info_record],
            "podman_executable": _host_binary_identity("/usr/bin/podman"),
            "oci_runtime": {"reported": runtime,
                            **_host_binary_identity(runtime_path),
                            "version_record": save_output(runtime_version)},
            "systemd": {"version": systemd_version.stdout.strip(),
                        "executable": _host_binary_identity("/usr/lib/systemd/systemd"),
                        "record": save_output(systemd_version)},
            "kernel": {"release": platform.release(), "version": platform.version(),
                       "machine": platform.machine()},
            "host_os_release": platform.freedesktop_os_release(),
            "runner_image": {"os": os.environ.get("RUNNER_IMAGE_OS"),
                             "version": os.environ.get("RUNNER_IMAGE_VERSION")},
            "storage_tools": storage_tools,
            "python": {"version": sys.version,
                       "executable": _host_binary_identity(sys.executable)},
            "cgroup": {"path": str(group), "limits": limits,
                       "type": (group / "cgroup.type").read_text().strip()},
            "mount_namespace": {"self": os.readlink("/proc/self/ns/mnt"),
                                "init": os.readlink("/proc/1/ns/mnt")}}


def cleanup_private_store(podman, podman_env, container, evidence):
    records = {}
    stopped = bounded_run(podman + ["rm", "--force", container], CLEANUP_TIMEOUT,
                          evidence, "cleanup-container", env=podman_env)
    records["named_container"] = save_output(stopped)
    containers, records["containers_before"] = run_json(
        podman + ["ps", "--all", "--external", "--format=json"],
        CLEANUP_TIMEOUT, evidence, "cleanup-containers-before", env=podman_env)
    if not isinstance(containers, list):
        raise ValueError("malformed private container inventory")
    if containers:
        raise ValueError("private storage still contains a container")
    images, records["images_before"] = run_json(
        podman + ["images", "--format=json"], CLEANUP_TIMEOUT, evidence,
        "cleanup-images-before", env=podman_env)
    if not isinstance(images, list) or len(images) > 8:
        raise ValueError("malformed private image inventory")
    image_ids = []
    for row in images:
        image_id = row.get("Id", row.get("ID", "")) if isinstance(row, dict) else ""
        image_id = "sha256:" + image_id.removeprefix("sha256:")
        if re.fullmatch(r"sha256:[a-f0-9]{64}", image_id) is None:
            raise ValueError("malformed private image identity")
        if image_id not in image_ids:
            image_ids.append(image_id)
    if image_ids:
        removed = bounded_run(podman + ["rmi", "--force", *image_ids],
                              CLEANUP_TIMEOUT, evidence, "cleanup-images-remove",
                              env=podman_env)
        records["images_removed"] = save_output(removed)
        removed.check_returncode()
    final_containers, records["containers_after"] = run_json(
        podman + ["ps", "--all", "--external", "--format=json"],
        CLEANUP_TIMEOUT, evidence, "cleanup-containers-after", env=podman_env)
    final_images, records["images_after"] = run_json(
        podman + ["images", "--format=json"], CLEANUP_TIMEOUT, evidence,
        "cleanup-images-after", env=podman_env)
    if final_containers != [] or final_images != []:
        raise ValueError("private Podman storage did not become empty")
    return records


def teardown_storage(storage, evidence, may_delete):
    records = {"normal_unmount": False, "may_delete": may_delete}
    normal = None
    try:
        records["pre_unmount"] = revalidate_storage_filesystem(
            storage, evidence, "before-unmount")
        normal = bounded_run([STORAGE_TOOLS["umount"], str(storage["mountpoint"])], CLEANUP_TIMEOUT,
                             evidence, "storage-unmount")
        records["unmount"] = save_output(normal)
        normal.check_returncode()
        records["normal_unmount"] = True
    except Exception as error:
        records["unmount_failure"] = type(error).__name__ + ": " + str(error)
        try:
            revalidate_storage_filesystem(storage, evidence, "before-lazy-recovery")
            lazy = bounded_run([STORAGE_TOOLS["umount"], "--lazy", str(storage["mountpoint"])],
                               CLEANUP_TIMEOUT, evidence, "storage-unmount-lazy")
            records["lazy_unmount"] = save_output(lazy)
            lazy.check_returncode()
        except Exception as recovery_error:
            records["lazy_unmount_failure"] = (type(recovery_error).__name__ + ": "
                                                + str(recovery_error))
    mount_row, records["mount_after"] = _find_mount(
        storage["mountpoint"], evidence, "storage-findmnt-after", must_exist=False)
    if mount_row is not None:
        raise ValueError("private storage mount survived cleanup")
    rows, records["loops_after"] = associated_loops(
        storage["backing"], evidence, "storage-loops-after")
    if rows:
        raise ValueError("private storage loop survived cleanup")
    info = storage["mountpoint"].stat()
    expected = storage["mountpoint_identity"]
    if (info.st_dev != expected["device"] or info.st_ino != expected["inode"]
            or stat.S_IMODE(info.st_mode) != expected["mode"]):
        raise ValueError("private storage mountpoint identity changed")
    storage["mountpoint"].rmdir()
    _same_identity(storage["backing"], storage["backing_identity"])
    if may_delete:
        storage["backing"].unlink()
        if storage["backing"].exists() or storage["backing"].is_symlink():
            raise ValueError("private storage backing survived cleanup")
    else:
        records["backing_preserved"] = True
    records["teardown_confirmed"] = True
    return records


def _directory_identity(path):
    info = path.lstat()
    if (not stat.S_ISDIR(info.st_mode) or path.is_symlink()
            or path.resolve(strict=True) != path):
        raise ValueError("cleanup directory identity changed")
    return {"device": info.st_dev, "inode": info.st_ino,
            "mode": stat.S_IMODE(info.st_mode), "uid": info.st_uid,
            "gid": info.st_gid}


def _open_direct_directory(path, expected=None):
    identity = _directory_identity(path)
    if expected is not None and identity != expected:
        raise ValueError("cleanup directory identity changed")
    descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC
                         | os.O_NOFOLLOW)
    opened = os.fstat(descriptor)
    if (opened.st_dev != identity["device"] or opened.st_ino != identity["inode"]
            or stat.S_IMODE(opened.st_mode) != identity["mode"]
            or opened.st_uid != identity["uid"] or opened.st_gid != identity["gid"]):
        os.close(descriptor)
        raise ValueError("opened cleanup directory identity changed")
    return descriptor, identity


def _validate_marker_value(marker, run_id, attempt, source_commit,
                           evidence_identity):
    _exact_keys(marker, {"schema", "container_absence_confirmed", "run_id",
        "run_attempt", "source_commit", "backing", "backing_identity",
        "filesystem_uuid", "mountpoint", "cache_identity", "evidence_identity",
        "oci_cache_confinement_confirmed", "oci_cache_target",
        "oci_cache_source_relative", "oci_cache_target_identity",
        "oci_cache_prior_mount"},
        "cleanup marker")
    _exact_keys(marker["backing_identity"],
                {"device", "inode", "bytes", "mode", "uid", "gid"},
                "cleanup backing identity")
    for field in ("cache_identity", "evidence_identity", "oci_cache_target_identity"):
        _exact_keys(marker[field], {"device", "inode", "mode", "uid", "gid"},
                    "cleanup directory identity")
    prior_mount = marker["oci_cache_prior_mount"]
    if prior_mount is not None:
        _exact_keys(prior_mount,
                    {"source", "target", "fstype", "vfs-options", "fs-options"},
                    "cleanup OCI cache prior mount")
        if (not all(isinstance(value, str) and len(value.encode()) <= 8192
                    for value in prior_mount.values())
                or prior_mount["target"] != str(HOST_CONTAINERS)):
            raise ValueError("cleanup OCI cache prior mount is malformed")
    if (marker["schema"] != 2 or marker["container_absence_confirmed"] is not True
            or marker["oci_cache_confinement_confirmed"] is not True
            or marker["oci_cache_target"] != str(HOST_CONTAINERS)
            or marker["oci_cache_source_relative"] != "containers-root"
            or marker["run_id"] != run_id or marker["run_attempt"] != attempt
            or marker["source_commit"] != source_commit
            or marker["evidence_identity"] != evidence_identity
            or not re.fullmatch(r"[a-f0-9]{40}", source_commit)
            or not re.fullmatch(r"[0-9a-f-]{36}", marker["filesystem_uuid"])):
        raise ValueError("cleanup marker does not bind this hosted run")
    return marker


def _read_marker(evidence, run_id, attempt, source_commit):
    descriptor, evidence_identity = _open_direct_directory(evidence)
    try:
        marker_name = "container-absence-confirmed.json"
        try:
            marker_fd = os.open(marker_name, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW,
                                dir_fd=descriptor)
        except FileNotFoundError:
            return None
        try:
            info = os.fstat(marker_fd)
            if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                    or info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o600
                    or not 0 < info.st_size <= 16384):
                raise ValueError("invalid cleanup marker identity")
            data = os.read(marker_fd, info.st_size + 1)
            if len(data) != info.st_size:
                raise ValueError("cleanup marker size changed")
        finally:
            os.close(marker_fd)
    finally:
        os.close(descriptor)
    return _validate_marker_value(unique_json_output(data), run_id, attempt,
                                  source_commit, evidence_identity)


def write_cleanup_marker(root, evidence, storage, run_id, attempt, source_commit):
    cache = root / ".cache"
    restored = confirm_private_host_state_restored(
        storage, evidence, "before-cleanup-marker")
    binding = storage["host_containers_bind"]
    marker = {"schema": 2, "container_absence_confirmed": True,
              "run_id": run_id, "run_attempt": attempt,
              "source_commit": source_commit,
              "backing": str(storage["backing"]),
              "backing_identity": storage["backing_identity"],
              "filesystem_uuid": storage["filesystem_uuid"],
              "mountpoint": str(storage["mountpoint"]),
              "cache_identity": _directory_identity(cache),
              "evidence_identity": _directory_identity(evidence),
              "oci_cache_confinement_confirmed": True,
              "oci_cache_target": str(binding["target"]),
              "oci_cache_source_relative": str(
                  binding["source"].relative_to(storage["mountpoint"])),
              "oci_cache_target_identity": restored["target_identity"],
              "oci_cache_prior_mount": binding["prior_mount"]}
    path = evidence / "container-absence-confirmed.json"
    identity = _write_exclusive(path, json.dumps(marker, sort_keys=True) + "\n")
    directory, _ = _open_direct_directory(evidence, marker["evidence_identity"])
    try:
        os.fsync(directory)
    finally:
        os.close(directory)
    return {"identity": identity, "sha256": sha256(path), "value": marker}


def _open_recovery_backing(cache, backing, marker):
    cache_fd, cache_identity = _open_direct_directory(cache, marker["cache_identity"])
    try:
        backing_fd = os.open(backing.name, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW,
                             dir_fd=cache_fd)
    except Exception:
        os.close(cache_fd)
        raise
    observed = os.fstat(backing_fd)
    identity = {"device": observed.st_dev, "inode": observed.st_ino,
                "bytes": observed.st_size, "mode": stat.S_IMODE(observed.st_mode),
                "uid": observed.st_uid, "gid": observed.st_gid}
    if (not stat.S_ISREG(observed.st_mode) or observed.st_nlink != 1
            or identity != marker["backing_identity"]
            or str(backing) != marker["backing"]):
        os.close(backing_fd)
        os.close(cache_fd)
        raise ValueError("cleanup backing differs from the confirmed container store")
    return cache_fd, backing_fd, cache_identity


def _revalidate_recovery_backing(cache, cache_fd, backing, backing_fd, marker):
    if (_directory_identity(cache) != marker["cache_identity"]
            or os.fstat(cache_fd).st_dev != marker["cache_identity"]["device"]
            or os.fstat(cache_fd).st_ino != marker["cache_identity"]["inode"]):
        raise ValueError("cleanup cache parent changed during recovery")
    observed = os.fstat(backing_fd)
    identity = {"device": observed.st_dev, "inode": observed.st_ino,
                "bytes": observed.st_size, "mode": stat.S_IMODE(observed.st_mode),
                "uid": observed.st_uid, "gid": observed.st_gid}
    if identity != marker["backing_identity"]:
        raise ValueError("cleanup backing changed during recovery")
    _same_identity(backing, marker["backing_identity"])


def post_unit_cleanup(evidence_relative=Path(".cache/headless-base-evidence")):
    """Audit only the exact backing after its private mount namespace exits."""
    global _COMMAND_DEADLINE
    if (os.geteuid() != 0 or os.environ.get("GITHUB_ACTIONS") != "true"
            or os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted"):
        raise SystemExit("Use the hosted post-unit storage audit")
    root = Path.cwd()
    if root.is_symlink() or root.resolve(strict=True) != root:
        raise ValueError("post-unit repository root must be direct")
    _COMMAND_DEADLINE = time.monotonic() + POST_UNIT_RUNTIME_SECONDS - REPORT_RESERVE_SECONDS
    cache = root / ".cache"
    _directory_identity(cache)
    evidence_relative = Path(evidence_relative)
    scopes = {
        Path(".cache/headless-base-evidence"):
            "Exact headless-base backing-file cleanup audit",
        Path(".cache/fedora-package-evidence"):
            "Exact Fedora package backing-file cleanup audit",
    }
    if evidence_relative not in scopes:
        raise ValueError("post-unit evidence destination is not approved")
    evidence = root / evidence_relative
    _directory_identity(evidence)
    run_id = os.environ.get("GITHUB_RUN_ID", "")
    attempt = os.environ.get("GITHUB_RUN_ATTEMPT", "")
    source_commit = os.environ.get("GITHUB_SHA", "")
    if (not re.fullmatch(r"[0-9]{1,32}", run_id)
            or not re.fullmatch(r"[0-9]{1,8}", attempt)
            or not re.fullmatch(r"[a-f0-9]{40}", source_commit)):
        raise ValueError("invalid hosted run identity for post-unit cleanup")
    mountpoint = Path("/run") / ("symbi-headless-base-" + run_id + "-" + attempt)
    report = {"schema": 1, "passed": False, "detached": [],
              "recovered_mount": False, "recovered_mountpoint": False,
              "scope": scopes[evidence_relative]}
    backing = cache / "headless-base-storage.ext4"
    cache_fd = None
    backing_fd = None
    try:
        marker = _read_marker(evidence, run_id, attempt, source_commit)
        report["marker_present"] = marker is not None
        backing_present = backing.exists() or backing.is_symlink()
        if backing_present and marker is None:
            raise ValueError("private storage preserved because container absence is unconfirmed")
        if marker is not None:
            if (marker["backing"] != str(backing)
                    or marker["mountpoint"] != str(mountpoint)
                    or marker["cache_identity"] != _directory_identity(cache)):
                raise ValueError("cleanup marker paths or parent identity changed")
            cache_mount, report["oci_cache_mount"] = _find_mount(
                HOST_CONTAINERS, evidence, "post-unit-oci-cache-mount",
                must_exist=False)
            if (cache_mount != marker["oci_cache_prior_mount"]
                    or _directory_identity(HOST_CONTAINERS)
                    != marker["oci_cache_target_identity"]):
                raise ValueError("host OCI cache path differs from its restored identity")
        if backing_present:
            cache_fd, backing_fd, _ = _open_recovery_backing(cache, backing, marker)
            filesystem = bounded_run(
                [STORAGE_TOOLS["blkid"], "-p", "-o", "export", str(backing)], CLEANUP_TIMEOUT,
                evidence, "post-unit-blkid")
            report["filesystem"] = save_output(filesystem)
            filesystem.check_returncode()
            fields = _parse_blkid(filesystem.stdout)
            if (fields.get("TYPE") != "ext4" or fields.get("LABEL") != "SYMBIHEADLESS"
                    or fields.get("UUID") != marker["filesystem_uuid"]):
                raise ValueError("cleanup filesystem differs from the confirmed store")
            _revalidate_recovery_backing(cache, cache_fd, backing, backing_fd, marker)
        rows, report["loops_before"] = associated_loops(
            backing, evidence, "post-unit-loops-before")
        mount_row, report["host_mount_before"] = _find_mount(
            mountpoint, evidence, "post-unit-mount-before", must_exist=False)
        if mount_row is not None:
            if backing_fd is None:
                raise ValueError("unexpected mount exists without confirmed private storage")
            _revalidate_recovery_backing(cache, cache_fd, backing, backing_fd, marker)
            loop_by_name = {str(_verify_loop(row, backing, require_autoclear=False)): row
                            for row in rows}
            source = mount_row.get("source")
            if source not in loop_by_name:
                raise ValueError("unexpected mount occupies the private storage mountpoint")
            _verify_mount(mount_row, mountpoint, Path(source))
            unmounted = bounded_run([STORAGE_TOOLS["umount"], str(mountpoint)], CLEANUP_TIMEOUT,
                                    evidence, "post-unit-unmount")
            report["recovered_mount"] = save_output(unmounted)
            unmounted.check_returncode()
            remaining_mount, report["host_mount_after"] = _find_mount(
                mountpoint, evidence, "post-unit-mount-after", must_exist=False)
            if remaining_mount is not None:
                raise ValueError("private storage mount survived post-unit recovery")
            report["recovered_mount"] = True
            rows, report["loops_after_unmount"] = associated_loops(
                backing, evidence, "post-unit-loops-after-unmount")
        for index, row in enumerate(rows):
            if backing_fd is None:
                raise ValueError("unexpected loop exists without confirmed private storage")
            _revalidate_recovery_backing(cache, cache_fd, backing, backing_fd, marker)
            device = _verify_loop(row, backing, require_autoclear=False)
            detached = bounded_run([STORAGE_TOOLS["losetup"], "--detach", str(device)],
                                   CLEANUP_TIMEOUT, evidence,
                                   "post-unit-detach-" + str(index))
            report["detached"].append({"device": str(device),
                                       "record": save_output(detached)})
            detached.check_returncode()
        after, report["loops_after"] = associated_loops(
            backing, evidence, "post-unit-loops-after")
        if after:
            raise ValueError("exact private storage loop survived post-unit audit")
        if mountpoint.exists() or mountpoint.is_symlink():
            mount_info = mountpoint.lstat()
            if (not stat.S_ISDIR(mount_info.st_mode) or mount_info.st_uid != 0
                    or stat.S_IMODE(mount_info.st_mode) != 0o700
                    or any(mountpoint.iterdir())):
                raise ValueError("unsafe private storage mountpoint survived the unit")
            mountpoint.rmdir()
            report["recovered_mountpoint"] = True
        if backing_fd is not None:
            _revalidate_recovery_backing(cache, cache_fd, backing, backing_fd, marker)
            os.unlink(backing.name, dir_fd=cache_fd)
        report["backing_absent"] = not backing.exists() and not backing.is_symlink()
        # Detaching an exact loop is recovery, never a passing qualification path.
        report["passed"] = (report["backing_absent"] and not report["detached"]
                            and report["recovered_mount"] is False
                            and report["recovered_mountpoint"] is False)
    except Exception as error:
        report["failure"] = type(error).__name__ + ": " + str(error)
    finally:
        if backing_fd is not None:
            os.close(backing_fd)
        if cache_fd is not None:
            os.close(cache_fd)
    path = evidence / "post-unit-cleanup.json"
    _write_exclusive(path, json.dumps(report, indent=2) + "\n")
    if report["passed"] is not True:
        raise ValueError("post-unit private storage audit failed")


def final_gate(candidate_passed, final, limits, cleanup_confirmed,
               storage_teardown_confirmed, backing_absent):
    try:
        events = dict(line.split() for line in final["memory.events"].splitlines())
        no_oom = not any(events.get(name) != "0"
                         for name in ("oom", "oom_kill", "oom_group_kill"))
        return (candidate_passed is True and no_oom and cleanup_confirmed is True
                and storage_teardown_confirmed is True and backing_absent is True
                and all(final[name] == value for name, value in limits.items()))
    except (KeyError, ValueError, TypeError):
        return False


def main():
    global _COMMAND_DEADLINE
    if (os.geteuid() != 0 or os.environ.get("GITHUB_ACTIONS") != "true"
            or os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted"):
        raise SystemExit("Use the bounded hosted headless-base verifier")
    root = Path.cwd().resolve()
    unit_started = time.monotonic()
    _COMMAND_DEADLINE = unit_started + PRIMARY_WORK_SECONDS
    evidence = root / ".cache/headless-base-evidence"
    evidence.mkdir(parents=True, exist_ok=True)
    if evidence.is_symlink() or evidence.resolve() != evidence:
        raise ValueError("headless evidence directory must be direct")
    process = Path("/sys/fs/cgroup") / Path(
        Path("/proc/self/cgroup").read_text().strip().split("::", 1)[1]).relative_to("/")
    group = process.parent
    limits = {name: (group / name).read_text().strip() for name in OUTER_LIMITS}
    if (process.name != "supervisor" or not group.name.startswith("symbi-headless-base-")
            or not group.name.endswith(".service") or (group / "cgroup.procs").read_text().strip()
            or limits != OUTER_LIMITS):
        raise ValueError("unexpected hosted headless verifier identity or limits")
    result = {"schema": 1, "passed": False, "profile": "headless",
              "source_commit": os.environ["GITHUB_SHA"], "limits": limits,
              "signature_verified": False, "inventory_completed": False,
              "candidate_contract_satisfied": False, "compatibility_verified": False,
              "os_qualified": False, "release_qualified": False,
              "scope": "Exact-base authentication and read-only compatibility inventory; no build, boot, image or release qualification"}
    storage = None
    podman = None
    podman_env = None
    container = "symbi-headless-base-inventory"
    cleanup_confirmed = False
    host_state_restored = False
    host_state_normal_unmount = False
    recovery_authorized = False
    storage_teardown_confirmed = False
    failure = None
    try:
        config, pin, key = load_candidate(root)
        contract, contract_path, contract_sha = load_contract(root)
        result.update(input_status=config["status"], exact_image=pin["image"],
                      base_contract_sha256=contract_sha,
                      retained_compatibility_reviewed=(config["status"] == VERIFIED))
        sys.path.insert(0, str(root / "image/toolchain"))
        from bootstrap_cosign import bootstrap, BOOTSTRAP_SUBPROCESS_TIMEOUT_SECONDS
        if (_COMMAND_DEADLINE - time.monotonic()
                <= BOOTSTRAP_SUBPROCESS_TIMEOUT_SECONDS + REPORT_RESERVE_SECONDS):
            raise TimeoutError("insufficient bounded time for Cosign bootstrap")
        cosign = bootstrap(root, evidence)
        references = authentication_references(config["status"], pin["image"])
        if config["status"] == DISCOVERED:
            signatures, saved = run_json(
                [str(cosign), "verify", "--key", str(key), "--output", "json",
                 references[0]], 120, evidence, "tag-signature")
            require_signatures(signatures, pin["image"])
            result["tag_signature"] = saved
            result["exact_signature"] = verify_exact(cosign, key, references[1], evidence,
                                                       "exact-signature-before-pull")
            result.update(passed=True, signature_verified=True,
                          promotion_status=AUTHENTICATED)
            return

        # Compatibility inventory alone needs OCI storage and a container runtime.
        # Discovery authenticates signatures without mounting or pulling anything.
        storage_tools = host_storage_tool_identities(evidence)
        result["mount_namespace"] = privatize_mount_namespace(evidence)
        storage = create_storage(root, evidence, os.environ["GITHUB_RUN_ID"],
                                 os.environ["GITHUB_RUN_ATTEMPT"])
        result["storage"] = {"backing": str(storage["backing"]),
                             "backing_identity": storage["backing_identity"],
                             "filesystem_uuid": storage["filesystem_uuid"],
                             "mountpoint": str(storage["mountpoint"]),
                             "loop": str(storage["loop"]),
                             "capacity_bytes": storage["capacity_bytes"],
                             "ceiling_bytes": STORAGE_BYTES,
                             "storage_config_identity": storage["storage_config_identity"],
                             "storage_config_sha256": storage["storage_config_sha256"],
                             "containers_conf_identity": storage["containers_conf_identity"],
                             "containers_conf_sha256": storage["containers_conf_sha256"],
                             "records": storage["records"]}
        result["storage"]["host_write_confinement"] = bind_private_host_state(
            storage, evidence)
        result["storage"]["filesystem_after_bind"] = revalidate_storage_filesystem(
            storage, evidence, "after-host-bind")
        if len(os.fsencode(storage["mountpoint"] / "run")) > 80:
            raise ValueError("private Podman runroot path is too long")
        podman_env = podman_environment(storage)
        podman = ["/usr/bin/podman", "--cgroup-manager=cgroupfs",
                  "--events-backend=none",
                  "--root", str(storage["mountpoint"] / "root"),
                  "--runroot", str(storage["mountpoint"] / "run"),
                  "--tmpdir", str(storage["libpod_tmp"]),
                  "--volumepath", str(storage["volume_path"]),
                  "--hooks-dir", str(storage["hooks"])]
        result["host_identity"] = host_identity(
            evidence, group, limits, podman, podman_env, storage, storage_tools)
        podman.insert(1, "--runtime=" +
                      result["host_identity"]["oci_runtime"]["path"])
        # An authenticated committed state never consults the mutable discovery tag.
        result["exact_signature_before_pull"] = verify_exact(
            cosign, key, references[0], evidence, "exact-signature-before-pull")
        result["signature_verified"] = True
        auth = storage["auth"]
        manifest_result = bounded_run(
            podman + ["manifest", "inspect", "--authfile", str(auth),
                      "--tls-verify=true", pin["image"]],
            120, evidence, "exact-manifest", env=podman_env)
        result["manifest_inspect"] = save_output(manifest_result)
        manifest_result.check_returncode()
        manifest = unique_json_output(manifest_result.stdout)
        selected = select_child_manifest(manifest, pin["image"], contract["platform"])
        repository = pin["image"].split("@", 1)[0]
        child_reference = repository + "@" + selected["child_digest"]
        result["selected_manifest"] = selected
        pull = bounded_run(podman + ["pull", "--authfile", str(auth), "--tls-verify=true",
                                     "--platform=linux/amd64", child_reference],
                           720, evidence, "pull", env=podman_env)
        result["pull"] = save_output(pull)
        pull.check_returncode()
        inspect_before = bounded_run(podman + ["image", "inspect", child_reference],
                                     30, evidence, "image-inspect-before", env=podman_env)
        result["inspect_before"] = save_output(inspect_before)
        inspect_before.check_returncode()
        rows_before = unique_json_output(inspect_before.stdout)
        image_id = validate_image_inspect(rows_before, child_reference, selected["child_digest"])
        guest_source = root / "image/headless/guest_inventory.py"
        if (guest_source.is_symlink() or not guest_source.is_file()
                or not 0 < guest_source.stat().st_size <= 512 * 1024):
            raise ValueError("guest inventory script identity changed")
        guest_script = evidence / "guest-inventory-input.py"
        descriptor = os.open(guest_script, os.O_WRONLY | os.O_CREAT | os.O_EXCL
                             | os.O_CLOEXEC | os.O_NOFOLLOW, 0o600)
        try:
            source_bytes = guest_source.read_bytes()
            os.write(descriptor, source_bytes)
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
        result["guest_script"] = {"bytes": len(source_bytes),
                                  "sha256": hashlib.sha256(source_bytes).hexdigest()}
        command = podman + ["run", "--name=" + container, "--rm", "--interactive",
            "--pull=never", "--read-only", "--network=none", "--user=10001:10001",
            "--cap-drop=ALL", "--security-opt=no-new-privileges", "--pids-limit=64",
            "--memory=512m", "--memory-swap=512m", "--cpus=0.5",
            "--cgroup-parent=/" + str(group.relative_to("/sys/fs/cgroup")),
            # A private sticky tmpfs stays writable to the non-root inventory user.
            "--tmpfs=/tmp:rw,noexec,nodev,nosuid,size=16m,mode=1777,notmpcopyup",
            "--mount", "type=bind,src=" + str(contract_path) + ",dst=/qualification/base-contract.json,ro",
            "--entrypoint=/usr/bin/python3", image_id, "-", "/qualification/base-contract.json"]
        guest = bounded_run(command, GUEST_TIMEOUT, evidence, "guest-inventory",
                            16 * 1024**2, guest_script, env=podman_env)
        result["guest"] = save_output(guest)
        guest.check_returncode()
        inventory = unique_json_output(guest.stdout)
        (evidence / "inventory.json").write_text(json.dumps(inventory, indent=2) + "\n")
        blockers = validate_inventory(inventory, contract)
        result.update(inventory_completed=True, rpm_inventory_count=inventory["rpm_inventory"]["count"],
                      rpm_inventory_sha256=inventory["rpm_inventory"]["sha256"],
                      inventory_sha256=sha256(evidence / "inventory.json"),
                      compatibility_blockers=blockers,
                      candidate_contract_satisfied=not blockers)
        inspect_after = bounded_run(podman + ["image", "inspect", image_id],
                                    30, evidence, "image-inspect-after", env=podman_env)
        result["inspect_after"] = save_output(inspect_after)
        inspect_after.check_returncode()
        rows_after = unique_json_output(inspect_after.stdout)
        validate_image_inspect(rows_after, child_reference, selected["child_digest"])
        if rows_after != rows_before:
            raise ValueError("loaded exact child changed during guest inventory")
        config_after, pin_after, key_after = load_candidate(root)
        _, _, contract_after = load_contract(root)
        if (config_after != config or pin_after != pin or key_after != key
                or contract_after != contract_sha):
            raise ValueError("headless compatibility inputs changed during inventory")
        store_after, result["podman_store_after_record"] = run_json(
            podman + ["info", "--format=json"], 30, evidence,
            "host-podman-info-after", env=podman_env)
        result["podman_store_after"] = validate_podman_store(
            store_after, storage, require_empty=False)
        result["exact_signature_after_inventory"] = verify_exact(
            cosign, key, pin["image"], evidence, "exact-signature-after-inventory")
        result["host_state_after_inventory"] = revalidate_private_host_state(
            storage, evidence, "after-inventory")
        if blockers:
            raise ValueError("headless base compatibility blockers: " + ", ".join(blockers))
        result["passed"] = True
    except Exception as error:
        failure = error
        result["failure"] = type(error).__name__ + ": " + str(error)
    finally:
        _COMMAND_DEADLINE = (unit_started + PRIMARY_RUNTIME_SECONDS
                             - REPORT_RESERVE_SECONDS)
        try:
            if podman is not None:
                result["podman_cleanup"] = cleanup_private_store(
                    podman, podman_env, container, evidence)
                cleanup_confirmed = True
            else:
                cleanup_confirmed = True
            result["all_containers_and_images_absent"] = cleanup_confirmed
            if storage is not None and cleanup_confirmed:
                result["host_state_cleanup"] = release_private_host_state(
                    storage, evidence)
                host_state_restored = result["host_state_cleanup"]["restored"] is True
                host_state_normal_unmount = (
                    result["host_state_cleanup"]["normal_unmount"] is True)
                result["host_state_restored"] = host_state_restored
                result["cleanup_marker"] = write_cleanup_marker(
                    root, evidence, storage, os.environ["GITHUB_RUN_ID"],
                    os.environ["GITHUB_RUN_ATTEMPT"], os.environ["GITHUB_SHA"])
                recovery_authorized = True
            elif storage is None:
                host_state_restored = True
                host_state_normal_unmount = True
                result["host_state_restored"] = True
        except Exception as error:
            cleanup_confirmed = False
            result["cleanup_failure"] = type(error).__name__ + ": " + str(error)
            result["all_containers_and_images_absent"] = False
        try:
            if storage is not None:
                result["storage_teardown"] = teardown_storage(
                    storage, evidence, recovery_authorized)
                storage_teardown_confirmed = result["storage_teardown"]["teardown_confirmed"]
                if (result["storage_teardown"]["normal_unmount"] is not True
                        or host_state_restored is not True
                        or host_state_normal_unmount is not True):
                    storage_teardown_confirmed = False
            else:
                backing = root / ".cache/headless-base-storage.ext4"
                storage_teardown_confirmed = not backing.exists() and not backing.is_symlink()
        except Exception as error:
            result["storage_cleanup_failure"] = type(error).__name__ + ": " + str(error)
            storage_teardown_confirmed = False
        backing = root / ".cache/headless-base-storage.ext4"
        result["private_storage_removed"] = not backing.exists() and not backing.is_symlink()
        result["storage_teardown_confirmed"] = storage_teardown_confirmed
        final = {name: (group / name).read_text().strip()
                 for name in (*OUTER_LIMITS, "memory.peak", "memory.events", "cpu.stat")}
        result["resource_final"] = final
        if not final_gate(result.get("passed"), final, limits, cleanup_confirmed,
                          storage_teardown_confirmed,
                          not backing.exists() and not backing.is_symlink()):
            result["passed"] = False
        (evidence / "result.json").write_text(json.dumps(result, indent=2) + "\n")
        if result["passed"] is not True and failure is None:
            raise ValueError("hosted headless verifier did not complete within its resource contract")
    if result["passed"] is not True:
        if failure is not None:
            raise failure
        raise ValueError("hosted headless verifier did not complete within its resource contract")


if __name__ == "__main__":
    if sys.argv[1:] == ["--post-unit-cleanup"]:
        post_unit_cleanup()
    elif not sys.argv[1:]:
        main()
    else:
        raise SystemExit("unexpected headless-base verifier arguments")
