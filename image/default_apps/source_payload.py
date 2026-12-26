"""Closed image layout for authenticated, source-built application candidates."""
import hashlib
import json
import os
from pathlib import Path
import zipfile

from image.default_apps.inputs import load_inputs
from image.default_apps.provenance import digest, inspect_zip
from image.tolaria.build_inputs import load_build_inputs

TERMINAL_FILES = {
    "yazi": {
        "yazi": "usr/bin/yazi", "LICENSE": "usr/share/licenses/yazi/LICENSE",
        "LICENSE-ICONS": "usr/share/licenses/yazi/LICENSE-ICONS",
        "assets/yazi.desktop": "usr/share/applications/yazi.desktop",
    },
    "glum": {
        "glum": "usr/bin/glum", "LICENSE": "usr/share/licenses/glum/LICENSE",
        "NOTICE": "usr/share/licenses/glum/NOTICE", "glum.1": "usr/share/man/man1/glum.1",
        "glum.bash": "usr/share/bash-completion/completions/glum",
        "glum.fish": "usr/share/fish/vendor_completions.d/glum.fish",
        "_glum": "usr/share/zsh/site-functions/_glum",
    },
    "tootles": {
        "tootles": "usr/libexec/symbi-tootles", "LICENSE": "usr/share/licenses/tootles/LICENSE",
        "packaging/tootles.desktop": "usr/share/symbiont/source-desktop/tootles.desktop",
        "packaging/tootles.1": "usr/share/man/man1/tootles.1",
    },
}


def terminal_layout(manifest, selected, root):
    sources = load_inputs(root / "image/default_apps/source-inputs.json")
    if (manifest.get("schema") != 1 or manifest.get("passed") is not True
            or manifest.get("compiled") is not True or manifest.get("phase") != "build"
            or manifest.get("source_commit") != selected["source_commit"]
            or manifest.get("source_inputs_sha256") != digest(root / "image/default_apps/source-inputs.json")
            or manifest.get("image_installed") is not False
            or manifest.get("os_qualified") is not False or manifest.get("security_qualified") is not False
            or set(manifest.get("applications", {})) != set(TERMINAL_FILES)):
        raise ValueError("Terminal application manifest is not the reviewed successful build")
    layout = {}
    for name, mapping in TERMINAL_FILES.items():
        app, source = manifest["applications"][name], sources["applications"][name]
        if (app["revision"] != source["revision"] or app["version"] != source["version"]
                or app["source_archive_sha256"] != source["source"]["sha256"]
                or app["cargo_lock_sha256"] != source["source"]["required_files"]["Cargo.lock"]["sha256"]
                or set(app["files"]) != set(mapping)):
            raise ValueError("Terminal application source or closed inventory changed")
        for path, destination in mapping.items():
            item = app["files"][path]
            if (set(item) != {"bytes", "sha256", "mode"}
                    or item["mode"] != (0o755 if path == name else 0o644)):
                raise ValueError("Unexpected application file permissions")
            pinned = source["source"]["required_files"].get(path)
            if pinned is not None and any(item[k] != pinned[k] for k in ("bytes", "sha256")):
                raise ValueError("Application source-backed asset changed")
            layout[name + "/" + path] = {**item, "destination": destination}
    return layout


def tolaria_layout(manifest, selected, root):
    pins, settings, _ = load_build_inputs(root)
    base = json.loads((root / "image/base-images.json").read_text())["variants"]["generic"]["image"]
    if (manifest.get("schema") != 1 or manifest.get("compiled") is not True
            or manifest.get("source_commit") != selected["source_commit"]
            or manifest.get("source_revision") != pins["release"]["source_commit"]
            or manifest.get("source_pins_sha256") != settings["source_pins_sha256"]
            or manifest.get("build_inputs_sha256") != digest(root / "image/tolaria/build-inputs.json")
            or manifest.get("cargo_lock_sha256") != settings["lock_patch"]["after_sha256"]
            or manifest.get("base") != base or manifest.get("os_qualified") is not False
            or manifest.get("security_qualified") is not False):
        raise ValueError("Tolaria manifest differs from its managed build inputs")
    files = manifest["files"]
    if not {"tolaria", "LICENSE", "128x128.png"}.issubset(files) or len(files) > 1024:
        raise ValueError("Tolaria payload omits required files or exceeds its bound")
    layout = {}
    for name, row in files.items():
        if (set(row) != {"bytes", "sha256", "mode"}
                or row["mode"] != (0o755 if name == "tolaria" else 0o644)):
            raise ValueError("Tolaria payload has unexpected file permissions")
        if name == "tolaria": destination = "usr/bin/tolaria"
        elif name == "LICENSE":
            destination = "usr/share/licenses/tolaria/LICENSE"
            if any(row[k] != pins["required_files"]["LICENSE"][k] for k in ("bytes", "sha256")):
                raise ValueError("Tolaria license differs from its source")
        elif name == "128x128.png": destination = "usr/share/icons/hicolor/128x128/apps/tolaria.png"
        elif (name.startswith(("resources/mcp-server/", "resources/agent-docs/"))
              and not any(part in (".", "..", "node_modules", "target") for part in name.split("/"))):
            # Match the Tauri bundle resource map, preserving its read-only
            # resources. The managed binary does not start the MCP listener.
            destination = "usr/lib/tolaria/" + name.removeprefix("resources/")
        else:
            raise ValueError("Unexpected Tolaria resource destination")
        layout[name] = {**row, "destination": destination}
    return layout


def read_manifest(archive, expected_hash):
    with zipfile.ZipFile(archive) as z:
        if z.getinfo("manifest.json").file_size > 2 * 1024**2:
            raise ValueError("Application manifest exceeds its size bound")
        raw = z.read("manifest.json")
    if hashlib.sha256(raw).hexdigest() != expected_hash:
        raise ValueError("Application manifest bytes changed")
    return json.loads(raw)


def stage_verified_archive(archive, layout, payload):
    """Copy only a previously authenticated archive, into fresh destinations."""
    if inspect_zip(archive) != set(layout) | {"manifest.json"}:
        raise ValueError("Application ZIP contains unexpected or missing files")
    payload = Path(payload)
    if not payload.is_dir() or payload.resolve() != payload:
        raise ValueError("Expected the private image payload directory")
    with zipfile.ZipFile(archive) as z:
        for name, row in layout.items():
            target = payload / row["destination"]
            if (not target.is_relative_to(payload) or target.resolve() != target
                    or target.exists() or target.is_symlink() or z.getinfo(name).file_size != row["bytes"]):
                raise ValueError("Application destination overlaps or changed")
        for name, row in layout.items():
            target = payload / row["destination"]
            target.parent.mkdir(parents=True, exist_ok=True)
            checksum = hashlib.sha256()
            with z.open(name) as source, target.open("xb") as out:
                pending = 0
                while block := source.read(65536):
                    out.write(block); checksum.update(block); pending += len(block)
                    if pending >= 8 * 1024**2:
                        out.flush(); os.fsync(out.fileno())
                        os.posix_fadvise(out.fileno(), 0, 0, os.POSIX_FADV_DONTNEED)
                        pending = 0
                out.flush(); os.fsync(out.fileno())
                os.posix_fadvise(out.fileno(), 0, 0, os.POSIX_FADV_DONTNEED)
            if target.stat().st_size != row["bytes"] or checksum.hexdigest() != row["sha256"]:
                raise ValueError("Application bytes differ after extraction")
            target.chmod(row["mode"])
    return {row["destination"]: {k: row[k] for k in ("bytes", "sha256", "mode")} for row in layout.values()}
