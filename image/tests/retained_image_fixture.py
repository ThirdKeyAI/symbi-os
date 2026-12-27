"""Small private roots for tests of superseded retained image inputs."""
import copy
import atexit
from functools import lru_cache
import json
from pathlib import Path
import shutil
import subprocess
import tempfile


@lru_cache(maxsize=1)
def retained_runtime_fixture_root(source):
    """Keep historical qualification tests independent of the shipping runtime.

    One private copy is shared by these test modules and removed at process exit.
    It preserves all current validators and exact historical fixture locks; only
    the runtime pin is restored to their original baseline. Production continues
    to reject those locks against a different selected runtime.
    """
    temporary = tempfile.TemporaryDirectory(prefix="symbi-retained-runtime-tests-")
    atexit.register(temporary.cleanup)
    destination = Path(temporary.name) / "repository"
    shutil.copytree(source, destination, ignore=shutil.ignore_patterns(
        ".git", ".cache", ".tools", "target", "__pycache__"))
    subprocess.run(["git", "init", "--quiet", "--template=", str(destination)],
                   check=True, timeout=10, capture_output=True)
    (destination / "upstream/symbiont.toml").write_text(
        '# Historical unit-test fixture only; no build or qualification.\n'
        'revision = "deddb9e997244d2289c217ad76b8fde0e9b0339b"\n')
    return destination


def retained_desktop_selection(root, run_id):
    """Rebuild one exact selected-image record from its retained review."""
    root = Path(root)
    relative = Path("docs/security/reports/P0-03-desktop") / str(run_id) / "summary.json"
    summary = json.loads((root / relative).read_text())
    artifact = summary["image_artifact"]
    controller = summary["controller_inputs"]
    return {
        "tested_commit": summary["run"]["head_sha"],
        "run_id": summary["run"]["id"],
        "producer": copy.deepcopy(summary["producer"]),
        "manifest_sha256": summary["manifest_provenance"]["sha256"],
        "manifest": copy.deepcopy(summary["manifest"]),
        "artifact": {
            "id": artifact["id"],
            "name": artifact["name"],
            "bytes": artifact["bytes"],
            "sha256": artifact["server_digest"].removeprefix("sha256:"),
        },
        "controller_inputs": {
            "bytes": controller["bytes"],
            "sha256": controller["sha256"],
            "producer_bound": controller["producer_bound"],
        },
        "expires_at": artifact["expires_at"],
        "evidence": relative.as_posix(),
    }


def retained_container_source_root(source, destination):
    """Materialize only the files needed to test the frozen RPM closure."""
    source = Path(source)
    destination = Path(destination)
    candidates = json.loads((
        source / "image/container/fedora-runtime-candidates.lock.json"
    ).read_text())
    trust = json.loads((
        source / "image/hyprland/fedora-package-trust.json"
    ).read_text())
    inventory = candidates["source_package_plan"]["inventory"]["path"]
    controller = candidates["source_package_plan"]["controller_inputs"]["path"]
    paths = (
        "image/base-images.json",
        "image/container/daemon.json",
        "image/container/fedora-runtime-candidates.lock.json",
        "image/container/runtime-requirements.json",
        "image/hyprland/fedora-build.repo",
        "image/hyprland/fedora-package-trust.json",
        "image/hyprland/guest_inventory.py",
        "image/hyprland/package-dnf.conf",
        "image/hyprland/package-repository-inputs.json",
        "image/hyprland/resolve_packages.py",
        trust["key"]["path"],
        inventory,
        controller,
    )
    for relative in paths:
        target = destination / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source / relative, target)

    images = json.loads((source / "image/desktop-images.lock.json").read_text())
    images["images"]["generic"] = retained_desktop_selection(
        source, candidates["source_image_producer"]["run_id"])
    lock = destination / "image/desktop-images.lock.json"
    lock.write_text(json.dumps(images, indent=2) + "\n")
    return destination, images
