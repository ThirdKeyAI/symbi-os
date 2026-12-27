"""Bind the Tolaria compiler to signed RPMs and a removal-only Cargo lock patch."""
import json
from pathlib import Path

from image.tolaria.inputs import digest, load_pins


def require_lock_removal(before, after):
    identity = lambda row: (row["name"], row["version"], row.get("source", ""))
    old = {identity(row): row for row in before}
    new = {identity(row): row for row in after}
    if len(old) != len(before) or len(new) != len(after) or not new.keys() <= old.keys():
        raise ValueError("The managed lock patch cannot add or duplicate dependencies")
    roots = [key for key in old if key[0] == "tolaria" and not key[2]]
    if len(roots) != 1 or roots[0] not in new:
        raise ValueError("Missing unique Tolaria lock root")
    root = roots[0]
    def edges(rows, key):
        result = set()
        for dependency in rows[key].get("dependencies", []):
            fields = dependency.split(" ", 2)
            choices = [candidate for candidate in rows
                       if candidate[0] == fields[0]
                       and (len(fields) == 1 or candidate[1] == fields[1])
                       and (len(fields) < 3 or "(" + candidate[2] + ")" == fields[2])]
            if len(choices) != 1 or choices[0] in result:
                raise ValueError("Ambiguous, repeated or dangling lock dependency")
            result.add(choices[0])
        return result

    # Pinned compiler proposal 52018432080: removing the updater also disables
    # these reqwest 0.13.4 feature edges. No dependency's identity or checksum
    # may change. Cargo can shorten references once a duplicate version is gone.
    feature_owner = ("reqwest", "0.13.4", "registry+https://github.com/rust-lang/crates.io-index")
    feature_names = {"hyper-rustls", "rustls", "rustls-pki-types",
                     "rustls-platform-verifier", "tokio-rustls"}
    for key, row in new.items():
        metadata = lambda item: {k: v for k, v in item.items() if k != "dependencies"}
        if metadata(row) != metadata(old[key]):
            raise ValueError("The lock patch changed a retained dependency")
        previous, current = edges(old, key), edges(new, key)
        allowed = set()
        if key == root:
            allowed = {edge for edge in previous if edge[0] == "tauri-plugin-updater"}
            if len(allowed) != 1:
                raise ValueError("Missing unique updater root dependency")
        elif key == feature_owner:
            allowed = {edge for edge in previous if edge[0] in feature_names}
            if {edge[0] for edge in allowed} != feature_names:
                raise ValueError("Reviewed updater feature dependencies changed")
        if current != previous - allowed:
            raise ValueError("The lock patch changed an unreviewed dependency edge")

    def reachable(rows):
        seen = set()
        todo = [key for key in rows if not key[2]]
        while todo:
            key = todo.pop()
            if key in seen:
                continue
            seen.add(key)
            todo.extend(edges(rows, key))
        return seen

    removed = old.keys() - new.keys()
    if removed != reachable(old) - reachable(new):
        raise ValueError("The lock patch removed more than the updater dependency graph")
    return sorted(removed)


def load_build_inputs(root):
    root = Path(root)
    pins = load_pins(root / "image/tolaria/source.json")
    settings = json.loads((root / "image/tolaria/build-inputs.json").read_text())
    lock = json.loads((root / "image/tolaria/build-rpms.lock.json").read_text())
    if (settings["schema"] != 1 or settings["source_pins_sha256"] != digest(root / "image/tolaria/source.json")
            or settings["rpm_lock_sha256"] != digest(root / "image/tolaria/build-rpms.lock.json")
            or any(settings[n] is not False for n in ("selected", "security_qualified", "os_qualified"))
            or settings["rust_version"] != "1.100.1" or settings["node_version"] != "v22.23.4"):
        raise ValueError("Tolaria build input selection changed")
    patch = settings["lock_patch"]
    if patch["path"] != "image/tolaria/patches/0002-remove-disabled-updater-dependencies.patch":
        raise ValueError("Unexpected Tolaria lock patch path")
    file = root / patch["path"]
    if (file.is_symlink() or file.stat().st_size != patch["bytes"] or digest(file) != patch["sha256"]
            or patch["before_sha256"] != pins["required_files"]["src-tauri/Cargo.lock"]["sha256"]):
        raise ValueError("Tolaria lock patch bytes changed")
    if lock["requirements"] != json.loads((root / "image/tolaria/build-requirements.json").read_text()):
        raise ValueError("Tolaria RPM requirements changed")
    base = json.loads((root / "image/base-images.json").read_text())["variants"]["generic"]
    trust = json.loads((root / "image/hyprland/fedora-package-trust.json").read_text())
    if lock["base"] != base["image"] or lock["key"] != trust["key"]:
        raise ValueError("Tolaria compiler base or Fedora signer changed")
    return pins, settings, lock
