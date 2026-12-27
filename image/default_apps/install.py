"""Prepare authenticated application candidates for the experimental image."""
import argparse
import json
from pathlib import Path
import shutil
import zipfile

from image.default_apps.attest import require_selection
from image.default_apps.provenance import digest, read_json, regular, verify
from image.default_apps.source_payload import read_manifest, terminal_layout, tolaria_layout, stage_verified_archive
from image.desktop.files import copy_regular, release_file_cache
from image.toolchain.bootstrap_cosign import bootstrap
from image.toolchain.retained_inputs import fetch


def load(root):
    selected = read_json(root / "image/default_apps/build-selection.json")
    require_selection(selected, root)
    lock = read_json(root / "image/default_apps/development-payload.lock.json")
    if (set(lock) != {"schema", "development_included", "selected_for_release", "security_qualified",
                     "os_qualified", "selection_sha256", "signer", "artifact", "trusted_root", "bundles"}
            or lock["schema"] != 1 or lock["development_included"] is not True
            or any(lock[k] is not False for k in ("selected_for_release", "security_qualified", "os_qualified"))
            or lock["selection_sha256"] != digest(root / "image/default_apps/build-selection.json")
            or set(lock["bundles"]) != set(selected["applications"])
            or set(lock["signer"]) != {"source_commit", "run_id", "ref"}
            or type(lock["signer"]["run_id"]) is not int or lock["signer"]["run_id"] <= 0):
        raise ValueError("Application payload selection is incomplete or promoted without evidence")
    return selected, lock


def fetch_inputs(root):
    selected, lock = load(root)
    for name, app in selected["applications"].items():
        fetch(root, str(app["artifact"]["id"]), "application-" + name + ".zip")
    fetch(root, str(lock["artifact"]["id"]), "application-provenance.zip")
    evidence = root / ".cache/application-verifier-evidence"
    evidence.mkdir()
    # Keep this independent of the image controller's own Cosign bootstrap.
    tool_root = root / ".cache/application-verifier"
    pins = read_json(root / "image/toolchain/cosign.json")
    for relative in ("image/toolchain/cosign.json", pins["public_key_path"]):
        destination = tool_root / relative
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(root / relative, destination)
    (tool_root / ".cache").mkdir(mode=0o700)
    bootstrap(tool_root, evidence, scope="Experimental image application intake; no signing keys")


def prepare(root, payload, storage, evidence):
    selected, lock = load(root)
    output = storage / "applications"
    output.mkdir(mode=0o700)
    archive = root / ".cache/application-provenance.zip"
    regular(archive, lock["artifact"], 32 * 1024**2)
    # The entire evidence archive is hash-pinned. Materialize only the selected
    # bounded verification files, never archive-chosen destinations or code.
    verification_files = {"trusted-root.json": lock["trusted_root"],
                          **{name + ".sigstore.json": row for name, row in lock["bundles"].items()}}
    with zipfile.ZipFile(archive) as z:
        rows = z.infolist()
        if len(rows) > 256 or len({r.filename for r in rows}) != len(rows):
            raise ValueError("Invalid application provenance archive inventory")
        for name, expected in verification_files.items():
            info = z.getinfo("output/" + name)
            if info.file_size != expected["bytes"] or not 0 < info.file_size <= 2 * 1024**2:
                raise ValueError("Application verification input exceeds its bound")
            path = output / name
            path.write_bytes(z.read(info))
            regular(path, expected, 2 * 1024**2)
    tool_pins = read_json(root / "image/toolchain/cosign.json")
    tool_pin = next(row for row in tool_pins["assets"] if row["name"] == "cosign-linux-amd64")
    cosign = root / ".cache/application-verifier/.cache/cosign-test-tool/cosign"
    record = {"development_included": True, "selected_for_release": False,
              "security_qualified": False, "os_qualified": False, "applications": {},
              "selection_sha256": lock["selection_sha256"],
              "provenance_lock_sha256": digest(root / "image/default_apps/development-payload.lock.json")}
    for name, app in selected["applications"].items():
        candidate = root / (".cache/application-" + name + ".zip")
        signer = {**lock["signer"], "bundle": lock["bundles"][name], "trusted_root": lock["trusted_root"]}
        verify(candidate, output / (name + ".sigstore.json"), output / "trusted-root.json",
               app, signer, cosign, tool_pin, evidence / ("application-" + name + "-signature.log"))
        manifest = read_manifest(candidate, app["manifest_sha256"])
        layout = (terminal_layout if name == "terminal" else tolaria_layout)(manifest, app, root)
        record["applications"][name] = {
            "artifact": app["artifact"], "producer_commit": app["source_commit"],
            "signature_verified": True, "files": stage_verified_archive(candidate, layout, payload)}
        if name == "terminal":
            record["applications"][name]["versions"] = {
                app_name: item["version_output"] for app_name, item in manifest["applications"].items()}
        release_file_cache(payload)
    # Corresponding-source locations and both downstream patches accompany the
    # AGPL application. These are OS-owned documentation, not build assertions.
    if "tolaria" in selected["applications"]:
        notice = payload / "usr/share/doc/tolaria"
        notice.mkdir(parents=True)
        for name in ("SOURCE.md", "source.json", "build-inputs.json"):
            copy_regular(root / "image/tolaria" / name, notice / name)
        for path in sorted((root / "image/tolaria/patches").glob("*.patch")):
            copy_regular(path, notice / path.name)
        producer = selected["applications"]["tolaria"]
        (notice / "build-provenance.json").write_text(json.dumps({
            "producer": producer,
            "build_source": "https://github.com/ThirdKeyAI/symbi-os/tree/"
                            + producer["source_commit"] + "/image/tolaria",
        }, indent=2) + "\n")
    return record


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fetch", action="store_true", required=True)
    parser.parse_args()
    fetch_inputs(Path.cwd().resolve())


if __name__ == "__main__": main()
