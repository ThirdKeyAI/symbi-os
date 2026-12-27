"""Compact, hash-bound controller inputs for retained desktop images."""
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat


MAX_BYTES = 256 * 1024
MAX_CONTEXT_FILE_BYTES = 4 * 1024 * 1024
MAX_PACKAGES = 100_000
PACKAGE_NAMES = (
    "bootc", "kernel-core", "sddm", "sddm-wayland-sway", "waybar",
)
CONTEXT_PATHS = (
    "image/atomic/update_guest.py",
    "image/atomic/selinux/symbi_atomic_update.te",
    "image/atomic/selinux/symbi_atomic_update.fc",
    "image/atomic/selinux/symbi-atomic-update.c",
    "image/atomic/selinux/symbi-bootc-transition.c",
)
CONTEXT_PATH_SET = frozenset(CONTEXT_PATHS)
TOP_LEVEL_KEYS = frozenset({
    "schema", "passed", "os_qualified", "source_commit", "variant", "base",
    "preparation_sha256", "payload", "overlay", "fonts", "context",
    "package_inventory",
})
FONT_KEYS = (
    "development_included", "selected_for_release", "os_qualified",
    "font_count", "font_paths",
)
FONT_KEY_SET = frozenset(FONT_KEYS)
PACKAGE_KEYS = frozenset({
    "raw_sha256", "entries", "unique_entries", "sorted_sha256", "identities",
})
HEX64 = re.compile(r"[0-9a-f]{64}")
HEX40 = re.compile(r"[0-9a-f]{40}")
LEGACY_UNBOUND_INPUTS = frozenset({
    (45870354828, "d436c6ee8a7ed159afa59db9bd82377ae8ea2389",
     "a267f68875634fc3155914bca8de0d2c37218cc008e4b1dc931ebd17825f9e9c"),
    (45908299514, "d436c6ee8a7ed159afa59db9bd82377ae8ea2389",
     "a50355f06bbf0df2896119efdd1b1d1a72e9a722955085f8b1181d513d969bae"),
    (46194690974, "0dd0e60b2003bbca0f2133f22ddeb551127066be",
     "6c474f66991d03df002b2654477dbceb18299d9f6ce0f935bbc16747fafffe94"),
})


def unique_json(raw):
    """Load one JSON object while rejecting duplicate keys."""
    def unique(pairs):
        value = {}
        for key, item in pairs:
            if key in value:
                raise ValueError("Duplicate controller-input key")
            value[key] = item
        return value

    try:
        value = json.loads(
            raw, object_pairs_hook=unique,
            parse_constant=lambda item: (_ for _ in ()).throw(
                ValueError("Non-finite controller-input value: " + item)),
        )
    except (json.JSONDecodeError, UnicodeDecodeError) as error:
        raise ValueError("Malformed controller-input JSON") from error
    if not isinstance(value, dict):
        raise ValueError("Controller inputs are not an object")
    return value


def _sha256(raw):
    return hashlib.sha256(raw).hexdigest()


def _current_context_sha256(root, relative):
    """Hash one direct, stable, bounded checkout source without following links."""
    path = root / relative
    try:
        if path.resolve(strict=True) != path:
            raise ValueError("Current controller source is unavailable: " + relative)
        descriptor = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
    except (OSError, RuntimeError) as error:
        raise ValueError(
            "Current controller source is unavailable: " + relative) from error
    try:
        before = os.fstat(descriptor)
        if (not stat.S_ISREG(before.st_mode) or before.st_nlink != 1
                or not 0 < before.st_size <= MAX_CONTEXT_FILE_BYTES):
            raise ValueError("Current controller source is unavailable: " + relative)
        checksum = hashlib.sha256()
        remaining = before.st_size
        while remaining:
            chunk = os.read(descriptor, min(64 * 1024, remaining))
            if not chunk:
                raise ValueError(
                    "Current controller source changed while reading: " + relative)
            checksum.update(chunk)
            remaining -= len(chunk)
        if os.read(descriptor, 1):
            raise ValueError(
                "Current controller source changed while reading: " + relative)
        after = os.fstat(descriptor)
        identity = lambda item: (
            item.st_dev, item.st_ino, item.st_mode, item.st_nlink,
            item.st_size, item.st_mtime_ns, item.st_ctime_ns,
        )
        if identity(before) != identity(after):
            raise ValueError(
                "Current controller source changed while reading: " + relative)
        return checksum.hexdigest()
    finally:
        os.close(descriptor)


def _package_rows(rows):
    if (not isinstance(rows, list) or not 0 < len(rows) <= MAX_PACKAGES
            or len(rows) != len(set(rows))):
        raise ValueError("Package inventory is empty, duplicate or oversized")
    parsed = []
    for row in rows:
        if (not isinstance(row, str) or len(row.encode()) > 2048
                or "\n" in row or "\r" in row or "\0" in row):
            raise ValueError("Malformed package inventory row")
        fields = row.split("\t")
        if len(fields) != 5 or any(not field or len(field.encode()) > 512 for field in fields):
            raise ValueError("Malformed package inventory row")
        parsed.append(fields)
    return parsed


def _package_summary(rows, raw_sha256):
    parsed = _package_rows(rows)
    identities = {}
    for name in PACKAGE_NAMES:
        matches = [row for row, fields in zip(rows, parsed) if fields[0] == name]
        if len(matches) != 1:
            raise ValueError("Missing unique retained package identity: " + name)
        identities[name] = matches[0]
    canonical = ("\n".join(sorted(rows)) + "\n").encode()
    return {
        "raw_sha256": raw_sha256,
        "entries": len(rows),
        "unique_entries": len(rows),
        "sorted_sha256": _sha256(canonical),
        "identities": identities,
    }


def _validate_file_map(name, value):
    if not isinstance(value, dict) or not value:
        raise ValueError("Missing controller-input " + name)
    for relative, expected in value.items():
        path = PurePosixPath(relative) if isinstance(relative, str) else None
        if (path is None or path.is_absolute() or not relative.startswith(("usr/", "etc/"))
                or path.as_posix() != relative or ".." in path.parts
                or not isinstance(expected, dict)):
            raise ValueError("Unsafe controller-input installed path")
        if set(expected) == {"link"}:
            target = expected["link"]
            if (not isinstance(target, str) or not target or len(target.encode()) > 4096
                    or "\0" in target):
                raise ValueError("Malformed controller-input link")
        elif set(expected) == {"sha256", "bytes", "mode"}:
            if (not isinstance(expected["sha256"], str)
                    or HEX64.fullmatch(expected["sha256"]) is None
                    or type(expected["bytes"]) is not int
                    or not 0 < expected["bytes"] <= 1024**3
                    or type(expected["mode"]) is not int
                    or not 0 <= expected["mode"] <= 0o777):
                raise ValueError("Malformed controller-input file identity")
        else:
            raise ValueError("Unknown controller-input file identity")


def validate_controller_inputs(value):
    """Validate the compact schema without trusting its producer."""
    try:
        if (set(value) != TOP_LEVEL_KEYS or type(value["schema"]) is not int
                or value["schema"] != 1 or value["passed"] is not True
                or value["os_qualified"] is not False
                or not isinstance(value["source_commit"], str)
                or HEX40.fullmatch(value["source_commit"]) is None
                or value["variant"] not in ("generic", "nvidia")
                or not isinstance(value["base"], str) or not value["base"]
                or len(value["base"].encode()) > 512
                or not isinstance(value["preparation_sha256"], str)
                or HEX64.fullmatch(value["preparation_sha256"]) is None):
            raise ValueError("Controller-input source binding changed")
        _validate_file_map("payload", value["payload"])
        _validate_file_map("overlay", value["overlay"])
        if set(value["payload"]).intersection(value["overlay"]):
            raise ValueError("Controller-input payload and overlay overlap")
        fonts = value["fonts"]
        paths = fonts["font_paths"]
        if (not isinstance(fonts, dict) or set(fonts) != FONT_KEY_SET
                or fonts["development_included"] is not True
                or fonts["selected_for_release"] is not False
                or fonts["os_qualified"] is not False
                or type(fonts["font_count"]) is not int
                or not isinstance(paths, list) or fonts["font_count"] != len(paths)
                or not 0 < len(paths) <= 128 or len(paths) != len(set(paths))
                or any(not isinstance(path, str) or len(path.encode()) > 4096
                       or not path.startswith("/usr/share/fonts/symbi-nerd-fonts/")
                       or not PurePosixPath(path).is_absolute()
                       or PurePosixPath(path).as_posix() != path
                       or ".." in PurePosixPath(path).parts for path in paths)):
            raise ValueError("Malformed controller-input font identity")
        context = value["context"]
        if (not isinstance(context, dict) or not set(context).issubset(CONTEXT_PATH_SET)
                or any(not isinstance(item, dict) or set(item) != {"sha256"}
                       or not isinstance(item["sha256"], str)
                       or HEX64.fullmatch(item["sha256"]) is None
                       for item in context.values())):
            raise ValueError("Malformed controller-input source context")
        packages = value["package_inventory"]
        identities = packages["identities"]
        if (not isinstance(packages, dict) or set(packages) != PACKAGE_KEYS
                or not isinstance(packages["raw_sha256"], str)
                or HEX64.fullmatch(packages["raw_sha256"]) is None
                or not isinstance(packages["sorted_sha256"], str)
                or HEX64.fullmatch(packages["sorted_sha256"]) is None
                or type(packages["entries"]) is not int
                or type(packages["unique_entries"]) is not int
                or not 0 < packages["entries"] <= MAX_PACKAGES
                or packages["unique_entries"] != packages["entries"]
                or not isinstance(identities, dict) or set(identities) != set(PACKAGE_NAMES)):
            raise ValueError("Malformed controller-input package inventory")
        for name in PACKAGE_NAMES:
            if _package_rows([identities[name]])[0][0] != name:
                raise ValueError("Named package identity changed")
    except (KeyError, TypeError, AttributeError) as error:
        raise ValueError("Malformed controller inputs") from error
    return value


def validate_current_context(root, value):
    """Require selected image-owned controller sources to equal this checkout."""
    value = validate_controller_inputs(value)
    context = value["context"]
    if set(context) != CONTEXT_PATH_SET:
        raise ValueError("Current controller source context is incomplete")
    try:
        root = Path(root).resolve(strict=True)
    except (OSError, RuntimeError) as error:
        raise ValueError("Current controller source root is unavailable") from error
    for relative in CONTEXT_PATHS:
        if _current_context_sha256(root, relative) != context[relative]["sha256"]:
            raise ValueError("Current controller source differs: " + relative)
    return value


def parse_controller_inputs(raw):
    if not isinstance(raw, bytes) or not 0 < len(raw) <= MAX_BYTES:
        raise ValueError("Controller-input bytes are empty or oversized")
    return validate_controller_inputs(unique_json(raw))


def derive_controller_inputs(preparation_raw, inventory_raw):
    """Discard build logs while retaining every later controller predicate."""
    if (not isinstance(preparation_raw, bytes) or not preparation_raw
            or not isinstance(inventory_raw, bytes) or not inventory_raw
            or not inventory_raw.endswith(b"\n") or b"\r" in inventory_raw
            or b"\0" in inventory_raw):
        raise ValueError("Malformed retained controller source bytes")
    prepared = unique_json(preparation_raw)
    try:
        fonts = {name: prepared["fonts"][name] for name in FONT_KEYS}
        context = {
            name: {"sha256": prepared["context"][name]["sha256"]}
            for name in CONTEXT_PATHS if name in prepared["context"]
        }
        rows = inventory_raw.decode("utf-8").splitlines()
        value = {
            "schema": 1,
            "passed": prepared["passed"],
            "os_qualified": prepared["os_qualified"],
            "source_commit": prepared["source_commit"],
            "variant": prepared["variant"],
            "base": prepared["base"],
            "preparation_sha256": _sha256(preparation_raw),
            "payload": prepared["payload"],
            "overlay": prepared["overlay"],
            "fonts": fonts,
            "context": context,
            "package_inventory": _package_summary(rows, _sha256(inventory_raw)),
        }
    except (KeyError, TypeError, UnicodeDecodeError) as error:
        raise ValueError("Retained controller sources are incomplete") from error
    return validate_controller_inputs(value)


def render_controller_inputs(value):
    validate_controller_inputs(value)
    raw = (json.dumps(value, indent=2) + "\n").encode()
    if len(raw) > MAX_BYTES:
        raise ValueError("Rendered controller inputs exceed their bound")
    return raw


def controller_inputs_path(root, selected):
    run_id = selected.get("run_id") if isinstance(selected, dict) else None
    if type(run_id) is not int or run_id <= 0:
        raise ValueError("Invalid controller-input run")
    root = Path(root).resolve()
    return root / "docs/security/reports/P0-03-desktop" / str(run_id) / "controller-inputs.json"


def _read_direct(path, expected_bytes):
    if path.resolve() != path:
        raise ValueError("Linked retained controller inputs")
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
    except OSError as error:
        raise ValueError("Missing direct retained controller inputs") from error
    try:
        before = os.fstat(descriptor)
        if (not stat.S_ISREG(before.st_mode) or before.st_nlink != 1
                or before.st_size != expected_bytes or not 0 < before.st_size <= MAX_BYTES):
            raise ValueError("Unsafe retained controller-input file")
        chunks = []
        remaining = MAX_BYTES + 1
        while remaining:
            chunk = os.read(descriptor, min(64 * 1024, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        raw = b"".join(chunks)
        after = os.fstat(descriptor)
        identity = lambda item: (item.st_dev, item.st_ino, item.st_mode, item.st_nlink,
                                 item.st_size, item.st_mtime_ns, item.st_ctime_ns)
        if len(raw) != expected_bytes or identity(before) != identity(after):
            raise ValueError("Retained controller inputs changed while reading")
        return raw
    finally:
        os.close(descriptor)


def _load_controller_inputs(root, lock, manifest, variant):
    """Return verified bytes and value from the selected compact input."""
    try:
        selected = lock["images"][variant]
        binding = selected["controller_inputs"]
        if (not isinstance(binding, dict)
                or set(binding) != {"bytes", "sha256", "producer_bound"}
                or type(binding["bytes"]) is not int
                or not 0 < binding["bytes"] <= MAX_BYTES
                or not isinstance(binding["sha256"], str)
                or HEX64.fullmatch(binding["sha256"]) is None
                or type(binding["producer_bound"]) is not bool):
            raise ValueError("Invalid controller-input lock binding")
        raw = _read_direct(controller_inputs_path(root, selected), binding["bytes"])
        if _sha256(raw) != binding["sha256"]:
            raise ValueError("Retained controller inputs differ from the image lock")
        value = parse_controller_inputs(raw)
        if (value["source_commit"] != selected["tested_commit"]
                or value["variant"] != variant or value["base"] != manifest["base"]
                or value["preparation_sha256"] != manifest["preparation_sha256"]):
            raise ValueError("Controller inputs describe a different image")
        produced = manifest.get("controller_inputs_sha256")
        legacy = (selected["run_id"], selected["tested_commit"], binding["sha256"])
        if binding["producer_bound"] is True:
            if produced != binding["sha256"]:
                raise ValueError("Producer-bound controller inputs changed")
        elif produced is not None or legacy not in LEGACY_UNBOUND_INPUTS:
            raise ValueError("Unrecognized legacy controller-input binding")
    except (KeyError, TypeError, AttributeError) as error:
        raise ValueError("Malformed controller-input lock binding") from error
    return raw, value


def load_controller_inputs(root, lock, manifest, variant):
    """Load only the canonical compact value bound by the selected image lock."""
    return _load_controller_inputs(root, lock, manifest, variant)[1]


def load_controller_input_bytes(root, lock, manifest, variant):
    """Load verified canonical bytes for a guest qualification directory."""
    return _load_controller_inputs(root, lock, manifest, variant)[0]


def validate_installed_package_inventory(rows, expected):
    """Prove equality of the complete installed RPM set without retaining every row."""
    parsed = _package_rows(rows)
    if (not isinstance(expected, dict) or set(expected) != PACKAGE_KEYS
            or len(rows) != expected.get("entries")
            or len(rows) != expected.get("unique_entries")
            or _sha256(("\n".join(sorted(rows)) + "\n").encode())
            != expected.get("sorted_sha256")):
        raise ValueError("Final image package inventory changed after installation")
    identities = expected.get("identities")
    for name in PACKAGE_NAMES:
        matches = [row for row, fields in zip(rows, parsed) if fields[0] == name]
        if len(matches) != 1 or not isinstance(identities, dict) or matches[0] != identities.get(name):
            raise ValueError("Named installed package identity changed: " + name)
    return len(rows)
