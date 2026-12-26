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
    expected = dict(old[root])
    expected["dependencies"] = [d for d in expected["dependencies"] if d != "tauri-plugin-updater"]
    if len(expected["dependencies"]) + 1 != len(old[root]["dependencies"]) or new[root] != expected:
        raise ValueError("The lock patch must remove exactly the updater root dependency")
    if any(row != old[key] for key, row in new.items() if key != root):
        raise ValueError("The lock patch changed a retained dependency")

    def reachable(rows):
        seen = set()
        todo = [key for key in rows if not key[2]]
        while todo:
            key = todo.pop()
            if key in seen:
                continue
            seen.add(key)
            for dependency in rows[key].get("dependencies", []):
                fields = dependency.split(" ", 2)
                choices = [candidate for candidate in rows
                           if candidate[0] == fields[0]
                           and (len(fields) == 1 or candidate[1] == fields[1])]
                if len(choices) != 1:
                    raise ValueError("Ambiguous or dangling lock dependency")
                todo.append(choices[0])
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
