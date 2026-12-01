"""Validate discovery state or an exact reviewed headless SELinux selection."""
import copy
import hashlib
import json
import os
from pathlib import Path
import re
import stat

from image.atomic.selinux import artifact as selinux_artifact
PROFILE = "headless-selinux"
SCOPE = ("Selected signed Fedora GCC delta for an offline disposable SELinux "
         "artifact build; no package installation, build execution, artifact "
         "production, image, OS or release qualification")
DISCOVERY_SCOPE = (
    "Pending signed Fedora GCC-delta discovery bound to the current SELinux "
    "sources; no reviewed RPM selection, package installation, build "
    "execution, artifact production, image, OS or release qualification")
LOCK_PATH = Path("image/headless/selinux-build-rpms.lock.json")
REQUIREMENTS_PATH = Path("image/headless/selinux-build-requirements.json")
TRUST_PATH = Path("image/headless/fedora-package-trust.json")
DISCOVERY_LOCK_SHA256 = (
    "4500f6d1be57df2a6dbe0474d4ebd4ab2dc531b80c38b4909769f9b3f216f182")
HISTORICAL_LOCK_SHA256 = (
    "c0cf89f2ee43be9b3da6eb405b730e2ebd92121387a8d9e4d34176c14d873eb1")
REVIEWED_LOCK_SHA256 = (
    "31744131031f5feb0261b8fe1c9c3618cef0c4cf48fa5129b2fc72ebd1828d02")
SHA256 = re.compile(r"[a-f0-9]{64}")
RPM_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9+_.~-]*\.rpm")
MAX_JSON_BYTES = 1024 * 1024
MAX_ARCHIVE_BYTES = 2 * 1024**3
MAX_PACKAGES = 512
PACKAGE_FIELDS = {
    "filename", "bytes", "sha256", "name", "nevra", "vendor", "license",
    "signature_verified", "key_fingerprint",
}
FALSE_CLAIMS = {
    "installed", "build_executed", "selinux_artifacts_produced", "qualified",
    "os_qualified", "release_qualified",
}


def canonical_bytes(value):
    return (json.dumps(value, sort_keys=True, indent=2) + "\n").encode("utf-8")


def _exact(value, keys, label):
    if not isinstance(value, dict) or set(value) != set(keys):
        raise ValueError("unexpected " + label + " schema")


def _pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key: " + key)
        result[key] = value
    return result


def _read_regular(path, maximum=MAX_JSON_BYTES):
    path = Path(path)
    direct = path.lstat()
    if (path.is_symlink() or not stat.S_ISREG(direct.st_mode)
            or direct.st_nlink != 1 or not 0 < direct.st_size <= maximum
            or path.resolve(strict=True) != path.absolute()):
        raise ValueError("reviewed input is not one direct regular file")
    descriptor = os.open(
        path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        opened = os.fstat(descriptor)
        before = (opened.st_dev, opened.st_ino, opened.st_mode, opened.st_uid,
                  opened.st_gid, opened.st_nlink, opened.st_size,
                  opened.st_mtime_ns, opened.st_ctime_ns)
        if before != (
                direct.st_dev, direct.st_ino, direct.st_mode, direct.st_uid,
                direct.st_gid, direct.st_nlink, direct.st_size,
                direct.st_mtime_ns, direct.st_ctime_ns):
            raise ValueError("reviewed input changed while opening")
        chunks = []
        total = 0
        while True:
            chunk = os.read(descriptor, min(1024 * 1024, maximum + 1 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if total > maximum:
                raise ValueError("reviewed input is oversized")
        after_info = os.fstat(descriptor)
        after = (after_info.st_dev, after_info.st_ino, after_info.st_mode,
                 after_info.st_uid, after_info.st_gid, after_info.st_nlink,
                 after_info.st_size, after_info.st_mtime_ns,
                 after_info.st_ctime_ns)
        if before != after or total != opened.st_size:
            raise ValueError("reviewed input changed while reading")
        return b"".join(chunks)
    finally:
        os.close(descriptor)


def _json(raw):
    try:
        return json.loads(raw, object_pairs_hook=_pairs)
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise ValueError("reviewed input is not unique-key JSON") from error


def digest(path):
    path = Path(path)
    direct = path.lstat()
    if (path.is_symlink() or not stat.S_ISREG(direct.st_mode)
            or direct.st_nlink != 1 or not 0 < direct.st_size <= MAX_ARCHIVE_BYTES
            or path.resolve(strict=True) != path.absolute()):
        raise ValueError("hashed input is not one direct bounded file")
    descriptor = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
    try:
        opened = os.fstat(descriptor)
        identity = lambda item: (
            item.st_dev, item.st_ino, item.st_mode, item.st_uid, item.st_gid,
            item.st_nlink, item.st_size, item.st_mtime_ns, item.st_ctime_ns)
        if identity(opened) != identity(direct):
            raise ValueError("hashed input changed while opening")
        with os.fdopen(os.dup(descriptor), "rb") as stream:
            value = hashlib.file_digest(stream, "sha256").hexdigest()
        if identity(os.fstat(descriptor)) != identity(opened):
            raise ValueError("hashed input changed while reading")
        return value
    finally:
        os.close(descriptor)


def load_discovery_contract(root):
    """Load only the exact dormant discovery contract from the live tree."""
    repository = Path(root).resolve(strict=True)
    raw = _read_regular(repository / LOCK_PATH)
    if hashlib.sha256(raw).hexdigest() != DISCOVERY_LOCK_SHA256:
        raise ValueError("headless SELinux discovery contract bytes changed")
    return validate_discovery_contract(_json(raw), root=repository)


def load_lock(root):
    """Load an exact reviewed selection and refuse the dormant live state."""
    repository = Path(root).resolve(strict=True)
    raw = _read_regular(repository / LOCK_PATH)
    observed = hashlib.sha256(raw).hexdigest()
    value = _json(raw)
    if observed == DISCOVERY_LOCK_SHA256:
        validate_discovery_contract(value, root=repository)
        raise ValueError(
            "headless SELinux RPM selection is pending discovery and review")
    if observed not in (REVIEWED_LOCK_SHA256, HISTORICAL_LOCK_SHA256):
        raise ValueError("headless SELinux RPM lock bytes changed")
    return validate_lock(value, root=repository)


def _current_inputs(root, lock):
    repository = Path(root).resolve(strict=True)
    bindings = lock["bindings"]
    requirements_path = repository / REQUIREMENTS_PATH
    trust_path = repository / TRUST_PATH
    requirements_raw = _read_regular(requirements_path)
    trust_raw = _read_regular(trust_path)
    if (bindings["requirements"] != {
            "path": str(REQUIREMENTS_PATH),
            "sha256": hashlib.sha256(requirements_raw).hexdigest()}
            or bindings["package_trust"] != {
                "path": str(TRUST_PATH),
                "sha256": hashlib.sha256(trust_raw).hexdigest()}):
        raise ValueError("headless SELinux reviewed input bytes changed")
    requirements = _json(requirements_raw)
    trust = _json(trust_raw)
    requirements_sha256 = hashlib.sha256(requirements_raw).hexdigest()
    if requirements_sha256 == selinux_artifact.LEGACY_REQUIREMENTS_SHA256:
        selinux_artifact.validate_historical_requirements(
            requirements, root=repository)
    else:
        selinux_artifact.validate_requirements(requirements, root=repository)
    _exact(trust, {
        "schema", "release", "architecture", "key", "source",
        "trust_scope", "packages_selected", "rpm_signatures_verified",
        "qualified", "os_qualified",
    }, "headless Fedora trust")
    if (trust["schema"] != 1 or trust["release"] != "45"
            or trust["architecture"] != "x86_64"
            or trust["source"].get("index") != requirements["base"]["index"]
            or trust["source"].get("child") != requirements["base"]["child"]
            or trust["source"].get("rpm_inventory") !=
                requirements["base"]["rpm_inventory"]
            or any(trust[name] is not False for name in (
                "packages_selected", "rpm_signatures_verified", "qualified",
                "os_qualified"))):
        raise ValueError("headless Fedora trust state changed")
    key_path = repository / trust["key"]["path"]
    if digest(key_path) != trust["key"]["sha256"]:
        raise ValueError("Fedora signing key bytes changed")
    return requirements, trust


def validate_discovery_contract(contract, *, root):
    """Validate the exact current-source state without selecting RPM bytes."""
    _exact(contract, {
        "schema", "profile", "state", "scope", "producer", "bindings",
        "review", "claims",
    }, "headless SELinux discovery contract")
    if (hashlib.sha256(canonical_bytes(contract)).hexdigest()
            != DISCOVERY_LOCK_SHA256
            or type(contract["schema"]) is not int
            or contract["schema"] != 2
            or contract["profile"] != PROFILE
            or contract["state"] != "pending-discovery"
            or contract["scope"] != DISCOVERY_SCOPE):
        raise ValueError("headless SELinux discovery state changed")
    _exact(contract["producer"], {
        "repository", "workflow", "event",
    }, "headless SELinux discovery producer")
    if (contract["producer"] != {
            "repository": {
                "id": 1472078858, "full_name": "ThirdKeyAI/symbi-os"},
            "workflow": {
                "id": 430800151,
                "path": ".github/workflows/fedora-packages.yml"},
            "event": "workflow_dispatch"}):
        raise ValueError("headless SELinux discovery producer changed")
    _exact(contract["bindings"], {
        "requirements", "package_trust",
    }, "headless SELinux discovery bindings")
    _current_inputs(root, contract)
    _exact(contract["review"], {
        "state", "run", "candidate_artifact", "evidence_artifact",
        "rpm_manifest_sha256", "package_count", "package_bytes", "packages",
    }, "headless SELinux pending review")
    if contract["review"] != {
            "state": "pending",
            "run": None,
            "candidate_artifact": None,
            "evidence_artifact": None,
            "rpm_manifest_sha256": None,
            "package_count": 0,
            "package_bytes": 0,
            "packages": []}:
        raise ValueError("headless SELinux pending review contains a selection")
    _exact(contract["claims"], {
        "selected", "rpm_signatures_verified", "installed",
        "build_executed", "selinux_artifacts_produced", "qualified",
        "os_qualified", "release_qualified",
    }, "headless SELinux discovery claims")
    if any(value is not False for value in contract["claims"].values()):
        raise ValueError("headless SELinux discovery contract made a claim")
    return copy.deepcopy(contract)


def _validate_resources(resources, expected):
    _exact(resources, {"guest", "parent"}, "resource evidence")
    for name in ("guest", "parent"):
        item = resources[name]
        _exact(item, {
            "limits", "peak_memory_bytes", "memory_events",
            "swap_current_bytes",
        }, name + " resource evidence")
        _exact(item["limits"], {
            "memory.max", "memory.swap.max", "cpu.max", "pids.max",
        }, name + " limits")
        _exact(item["memory_events"], {
            "max", "oom", "oom_kill", "oom_group_kill", "sock_throttled",
        }, name + " memory events")
        if (type(item["peak_memory_bytes"]) is not int
                or item["peak_memory_bytes"] <= 0
                or type(item["swap_current_bytes"]) is not int
                or item["swap_current_bytes"] != 0
                or any(type(value) is not int or value < 0
                       for value in item["memory_events"].values())
                or any(not isinstance(value, str) or not value
                       for value in item["limits"].values())
                or item["limits"]["memory.swap.max"] != "0"
                or any(item["memory_events"][field] != 0 for field in (
                    "oom", "oom_kill", "oom_group_kill"))):
            raise ValueError("resource evidence changed")
    if resources != expected:
        raise ValueError("reviewed resource observations changed")


def validate_lock(lock, *, root):
    """Validate the immutable package selection and current bound sources."""
    _exact(lock, {
        "schema", "profile", "scope", "selected", "rpm_signatures_verified",
        "installed", "build_executed", "selinux_artifacts_produced",
        "qualified", "os_qualified", "release_qualified", "repository",
        "workflow", "run", "artifacts", "bindings", "base", "key",
        "requested_root_nevras", "inherited_base_nevras", "package_count",
        "package_bytes", "packages", "negative_controls", "resources",
        "cleanup",
    }, "headless SELinux RPM lock")
    lock_sha256 = hashlib.sha256(canonical_bytes(lock)).hexdigest()
    if lock_sha256 == REVIEWED_LOCK_SHA256:
        expected_run = {
            "id": 46593079477, "attempt": 1, "job_id": 142455460349,
            "event": "workflow_dispatch",
            "head_sha": "e9ffee2ae8491dc38eb4de5b3272f98d3e420f9a",
            "head_branch": "card/P0-integration-next",
            "status": "completed", "conclusion": "success"}
        expected_artifacts = {
            "candidate": {
                "id": 15460341686,
                "name": "headless-selinux-rpm-candidates",
                "bytes": 69947147,
                "sha256":
                    "2d6b8644acd4bd70cdc1fc88b737a5209bb4991a9df9021a96231044b094f1b0",
                "expires_at": "2026-12-15T06:48:59Z",
            },
            "evidence": {
                "id": 15459727977,
                "name": "headless-selinux-fedora-package-evidence",
                "bytes": 103176,
                "sha256":
                    "cfc49ce8cf98133569cdf1644c6e10a865cded044a950f8bd9bd232722fd8ce7",
                "expires_at": "2026-12-15T06:48:58Z",
            },
        }
        expected_bindings = {
            "input_bindings_sha256":
                "637eca7975d3a828a99e71ffb4e878e0d7a8829d18e45e32482ef9580f57d777",
            "repository_configuration_sha256":
                "535aaceeafda783decd20f72553aa4cf93f281b02555b43d93712710d7048757",
            "rpm_manifest_sha256":
                "586f16bbab7b4c3b44be3d512999b900ee4c2ad80602d723a7abd158b3e0c393",
        }
        expected_resources = {
            "guest": {
                "limits": {
                    "memory.max": "2147483648", "memory.swap.max": "0",
                    "cpu.max": "100000 100000", "pids.max": "128"},
                "peak_memory_bytes": 600244224,
                "memory_events": {
                    "max": 0, "oom": 0, "oom_kill": 0,
                    "oom_group_kill": 0, "sock_throttled": 0},
                "swap_current_bytes": 0,
            },
            "parent": {
                "limits": {
                    "memory.max": "4294967296", "memory.swap.max": "0",
                    "cpu.max": "200000 100000", "pids.max": "256"},
                "peak_memory_bytes": 4307181568,
                "memory_events": {
                    "max": 10020, "oom": 0, "oom_kill": 0,
                    "oom_group_kill": 0, "sock_throttled": 0},
                "swap_current_bytes": 0,
            },
        }
    elif lock_sha256 == HISTORICAL_LOCK_SHA256:
        expected_run = {
            "id": 46247006776, "attempt": 1, "job_id": 141296309955,
            "event": "workflow_dispatch",
            "head_sha": "cc5bb05958cb27739668ae1669a845c5389dd470",
            "head_branch": "card/P0-07-headless-image",
            "status": "completed", "conclusion": "success"}
        expected_artifacts = {
            "candidate": {
                "id": 15304217892,
                "name": "headless-selinux-rpm-candidates",
                "bytes": 69946932,
                "sha256":
                    "a4b8028fe3e01e827216f5f199efece1829ba5049450cf131fbd7bed9004fb7a",
                "expires_at": "2026-12-13T09:23:46Z",
            },
            "evidence": {
                "id": 15304821326,
                "name": "headless-selinux-fedora-package-evidence",
                "bytes": 103133,
                "sha256":
                    "acb959e85c8e10abaf080c905a56b3311d9d49db43c64e29bd132e7bf10e47ad",
                "expires_at": "2026-12-13T09:23:44Z",
            },
        }
        expected_bindings = {
            "input_bindings_sha256":
                "7c5b931b0294b7f4e00645bfae34f5cd8f9663172766914a0e626880f2989774",
            "repository_configuration_sha256":
                "535aaceeafda783decd20f72553aa4cf93f281b02555b43d93712710d7048757",
            "rpm_manifest_sha256":
                "82728abbf2b828bd8e2f95e6e75daae7634dfba9e1d437853192404b586d8723",
        }
        expected_resources = {
            "guest": {
                "limits": {
                    "memory.max": "2147483648", "memory.swap.max": "0",
                    "cpu.max": "100000 100000", "pids.max": "128"},
                "peak_memory_bytes": 551522304,
                "memory_events": {
                    "max": 0, "oom": 0, "oom_kill": 0,
                    "oom_group_kill": 0, "sock_throttled": 0},
                "swap_current_bytes": 0,
            },
            "parent": {
                "limits": {
                    "memory.max": "4294967296", "memory.swap.max": "0",
                    "cpu.max": "200000 100000", "pids.max": "256"},
                "peak_memory_bytes": 4314144768,
                "memory_events": {
                    "max": 11779, "oom": 0, "oom_kill": 0,
                    "oom_group_kill": 0, "sock_throttled": 2},
                "swap_current_bytes": 0,
            },
        }
    else:
        raise ValueError("headless SELinux RPM selection changed")
    if (type(lock["schema"]) is not int or lock["schema"] != 1
            or lock["profile"] != PROFILE or lock["scope"] != SCOPE
            or lock["selected"] is not True
            or lock["rpm_signatures_verified"] is not True
            or any(lock[name] is not False for name in FALSE_CLAIMS)):
        raise ValueError("headless SELinux RPM claim state changed")
    if lock["repository"] != {
            "id": 1472078858, "full_name": "ThirdKeyAI/symbi-os"}:
        raise ValueError("package producer repository changed")
    if lock["workflow"] != {
            "id": 430800151,
            "path": ".github/workflows/fedora-packages.yml"}:
        raise ValueError("package producer workflow changed")
    if lock["run"] != expected_run:
        raise ValueError("package producer run changed")
    _exact(lock["artifacts"], {"candidate", "evidence"}, "artifact bindings")
    if lock["artifacts"] != expected_artifacts:
        raise ValueError("retained artifact identity changed")
    _exact(lock["bindings"], {
        "requirements", "package_trust", "input_bindings_sha256",
        "repository_configuration_sha256", "rpm_manifest_sha256",
    }, "discovery bindings")
    if any(lock["bindings"][name] != value
           for name, value in expected_bindings.items()):
        raise ValueError("discovery input binding changed")
    requirements, trust = _current_inputs(root, lock)
    if lock["base"] != requirements["base"] or lock["key"] != trust["key"]:
        raise ValueError("RPM selection no longer matches reviewed trust")
    packages = lock["packages"]
    if (not isinstance(packages, list) or not 0 < len(packages) <= MAX_PACKAGES
            or type(lock["package_count"]) is not int
            or lock["package_count"] != len(packages)
            or type(lock["package_bytes"]) is not int
            or lock["package_bytes"] != sum(
                row.get("bytes", 0) for row in packages
                if isinstance(row, dict))
            or lock["package_bytes"] != 69922840):
        raise ValueError("RPM package totals changed")
    seen_names = set()
    seen_nevras = set()
    for row in packages:
        _exact(row, PACKAGE_FIELDS, "RPM selection row")
        if (not isinstance(row["filename"], str)
                or RPM_NAME.fullmatch(row["filename"]) is None
                or row["filename"] in seen_names
                or not isinstance(row["nevra"], str) or not row["nevra"]
                or row["nevra"] in seen_nevras
                or type(row["bytes"]) is not int
                or not 0 < row["bytes"] <= MAX_ARCHIVE_BYTES
                or not isinstance(row["sha256"], str)
                or SHA256.fullmatch(row["sha256"]) is None
                or row["signature_verified"] is not True
                or row["key_fingerprint"] != lock["key"]["fingerprint"]
                or any(not isinstance(row[field], str) or not row[field]
                       for field in ("name", "vendor", "license"))):
            raise ValueError("RPM selection row changed")
        seen_names.add(row["filename"])
        seen_nevras.add(row["nevra"])
    if [row["filename"] for row in packages] != sorted(seen_names):
        raise ValueError("RPM selection order changed")
    gcc = [row for row in packages if row["name"] == "gcc"]
    if (len(gcc) != 1
            or lock["requested_root_nevras"] != {"gcc": gcc[0]["nevra"]}
            or lock["inherited_base_nevras"] != {
                "checkpolicy": "checkpolicy-3.11-2.fc45.x86_64",
                "m4": "m4-1.4.21-3.fc45.x86_64",
                "make": "make-1:4.4.1-13.fc45.x86_64",
                "policycoreutils-devel":
                    "policycoreutils-devel-3.11-2.fc45.x86_64",
                "selinux-policy-devel":
                    "selinux-policy-devel-45.24-1.fc45.noarch",
            }
            or lock["negative_controls"] != {
                "missing_key_rejected": True,
                "tampered_package_rejected": True}):
        raise ValueError("RPM roots or signature controls changed")
    _validate_resources(lock["resources"], expected_resources)
    _exact(lock["cleanup"], {
        "network_helper_cleanup_confirmed", "private_store_cleanup_confirmed",
        "private_storage_removed", "storage_teardown_confirmed",
        "host_state_normal_unmount", "host_state_restored",
    }, "cleanup result")
    if any(value is not True for value in lock["cleanup"].values()):
        raise ValueError("host cleanup was not confirmed")
    return copy.deepcopy(lock)


def build_selection(lock, *, root):
    """Create the still-unqualified build selection from reviewed inputs."""
    checked = validate_lock(lock, root=root)
    requirements, _ = _current_inputs(root, checked)
    inherited = checked["inherited_base_nevras"]
    selection = {
        "schema": 1,
        "profile": selinux_artifact.SELECTION_PROFILE,
        "base": requirements["base"],
        "rpm_lock_sha256": hashlib.sha256(
            canonical_bytes(checked)).hexdigest(),
        "source_sha256": requirements["source_sha256"],
        "build": requirements["build"],
        "tool_nevras": {
            "checkpolicy": inherited["checkpolicy"],
            "gcc": checked["requested_root_nevras"]["gcc"],
            "make": inherited["make"],
            "policycoreutils-devel": inherited["policycoreutils-devel"],
            "selinux-policy-devel": inherited["selinux-policy-devel"],
        },
        "os_qualified": False,
    }
    requirements_path = Path(root).resolve(strict=True) / REQUIREMENTS_PATH
    historical = (digest(requirements_path)
                  == selinux_artifact.LEGACY_REQUIREMENTS_SHA256)
    validator = (selinux_artifact.validate_historical_selection
                 if historical else selinux_artifact.validate_selection)
    return validator(selection, root=root)


def validate_evidence_record(record, lock):
    """Bind the concise committed report to the immutable selection."""
    _exact(record, {
        "schema", "run", "selection_lock", "artifacts", "package_count",
        "package_bytes", "rpm_manifest_sha256", "resources", "cleanup",
        "claims",
    }, "headless SELinux evidence record")
    expected_claims = {
        "selected": True, "rpm_signatures_verified": True,
        "installed": False,
        "build_executed": False, "selinux_artifacts_produced": False,
        "qualified": False, "os_qualified": False,
        "release_qualified": False,
    }
    lock_sha256 = hashlib.sha256(canonical_bytes(lock)).hexdigest()
    if (record["schema"] != 1 or record["run"] != lock["run"]
            or record["selection_lock"] != {
                "path": str(LOCK_PATH), "sha256": lock_sha256}
            or record["artifacts"] != lock["artifacts"]
            or record["package_count"] != lock["package_count"]
            or record["package_bytes"] != lock["package_bytes"]
            or record["rpm_manifest_sha256"] !=
                lock["bindings"]["rpm_manifest_sha256"]
            or record["resources"] != lock["resources"]
            or record["cleanup"] != lock["cleanup"]
            or record["claims"] != expected_claims):
        raise ValueError("headless SELinux evidence record changed")
    return copy.deepcopy(record)
