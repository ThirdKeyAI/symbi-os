"""Reconstruct the exact repository inputs retained by the P0-07 lock."""
import hashlib
import json
from pathlib import Path
import shutil

from image.atomic.selinux import artifact
from image.headless import selinux_package_inputs as package_inputs


HISTORICAL_LAUNCHER_SHA256 = (
    "450d2959d7671b7bf92badd88a9c031b37a208512a4dd007980e7303eab554ba")
CURRENT_LAUNCHER_SHA256 = (
    "8c234588d39024368690e526d1f67d897dbff91d04a6f1708a271d7e556bb79c")
LAUNCHER_PATH = Path("image/atomic/selinux/symbi-atomic-update.c")
FIXTURE_PATH = Path(
    "image/tests/fixtures/headless-selinux/symbi-atomic-update.c")


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def materialize(destination, source_root):
    """Copy only the direct files needed to validate the retained selection."""
    destination = Path(destination).resolve()
    source_root = Path(source_root).resolve(strict=True)
    destination.mkdir(parents=True, exist_ok=True)
    trust = json.loads(
        (source_root / package_inputs.TRUST_PATH).read_text())
    contract_path = Path("image/headless/selinux-artifact-build.json")
    contract = json.loads((source_root / contract_path).read_text())
    paths = {
        *(Path(value) for value in artifact.SOURCE_PATHS),
        *(Path(value["path"]) for value in contract["inputs"]["sources"]),
        contract_path,
        package_inputs.LOCK_PATH,
        package_inputs.REQUIREMENTS_PATH,
        package_inputs.TRUST_PATH,
        Path(trust["key"]["path"]),
    }
    for relative in sorted(paths):
        source = source_root / relative
        target = destination / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source, target)
    fixture = source_root / FIXTURE_PATH
    if (fixture.stat().st_size != 2040
            or digest(fixture) != HISTORICAL_LAUNCHER_SHA256):
        raise ValueError("historical SELinux launcher fixture changed")
    shutil.copy2(fixture, destination / LAUNCHER_PATH)
    return destination
