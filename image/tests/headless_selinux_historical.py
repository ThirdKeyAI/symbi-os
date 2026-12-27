"""Materialize immutable historical evidence or current synthetic inputs."""
import copy
import hashlib
import json
from pathlib import Path
import shutil

from image.atomic.selinux import artifact
from image.headless import selinux_package_inputs as package_inputs


HISTORICAL_COMMIT = "9aefa479b0d982824ec9bcf837e6479f68127cee"
HISTORICAL_LAUNCHER_SHA256 = (
    "450d2959d7671b7bf92badd88a9c031b37a208512a4dd007980e7303eab554ba")
CURRENT_LAUNCHER_SHA256 = (
    "aec4ffebbc0affa00d186b42f8d1cd9c3018578ac52559a98b627ada32c72404")
LAUNCHER_PATH = Path("image/atomic/selinux/symbi-atomic-update.c")
HISTORICAL_FIXTURE_ROOT = Path(
    "image/tests/fixtures/headless-selinux/repository")
FIXTURE_PATH = HISTORICAL_FIXTURE_ROOT / LAUNCHER_PATH
SELECTED_LOCK_FIXTURE = Path(
    "image/tests/fixtures/headless-selinux/selected-rpms.lock.json")
SELECTED_EXECUTION_FIXTURE = Path(
    "image/tests/fixtures/headless-selinux/selected-artifact-build.json")
HISTORICAL_EXECUTION_SHA256 = (
    "8059f22fcf944babca0932d7d6548c433f4f36e91754a6b5ffe205e87a65188b")
HISTORICAL_SOURCE_PATHS = (
    "image/atomic/selinux/artifact.py",
    "image/atomic/selinux/build_artifact.py",
    "image/atomic/selinux/policy.py",
    "image/atomic/selinux/symbi-atomic-update.c",
    "image/atomic/selinux/symbi-bootc-transition.c",
    "image/atomic/selinux/symbi_atomic_update.fc",
    "image/atomic/selinux/symbi_atomic_update.te",
    "image/headless/selinux_artifact_build.py",
    "image/headless/selinux_package_inputs.py",
    "image/atomic/selinux/install.py",
    "image/headless/selinux-build-requirements.json",
    "image/headless/fedora-package-trust.json",
    "image/hyprland/keys/fedora-45-primary.asc",
)


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def _copy(source_root, destination, relative):
    source = source_root / relative
    target = destination / relative
    target.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(source, target)


def materialize(destination, source_root):
    """Reconstruct the retained repository bytes without rewriting evidence."""
    destination = Path(destination).resolve()
    source_root = Path(source_root).resolve(strict=True)
    destination.mkdir(parents=True, exist_ok=True)
    fixture_root = source_root / HISTORICAL_FIXTURE_ROOT
    for relative in HISTORICAL_SOURCE_PATHS:
        _copy(fixture_root, destination, Path(relative))

    fixture = source_root / FIXTURE_PATH
    if (fixture.stat().st_size != 2040
            or digest(fixture) != HISTORICAL_LAUNCHER_SHA256):
        raise ValueError("historical SELinux launcher fixture changed")
    requirements = destination / package_inputs.REQUIREMENTS_PATH
    if digest(requirements) != artifact.LEGACY_REQUIREMENTS_SHA256:
        raise ValueError("historical SELinux requirements changed")

    lock_path = destination / package_inputs.LOCK_PATH
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(source_root / SELECTED_LOCK_FIXTURE, lock_path)
    if digest(lock_path) != package_inputs.HISTORICAL_LOCK_SHA256:
        raise ValueError("historical SELinux RPM lock changed")

    execution_path = destination / Path(
        "image/headless/selinux-artifact-build.json")
    execution_path.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(source_root / SELECTED_EXECUTION_FIXTURE, execution_path)
    if digest(execution_path) != HISTORICAL_EXECUTION_SHA256:
        raise ValueError("historical SELinux execution contract changed")
    execution = json.loads(execution_path.read_text())
    requirements_value = json.loads(requirements.read_text())
    if (any(digest(destination / relative) != expected
            for relative, expected in
            requirements_value["source_sha256"].items())
            or any(digest(destination / row["path"]) != row["sha256"]
                   for row in execution["inputs"]["sources"])
            or execution["inputs"]["requirements"]["sha256"]
                != digest(requirements)
            or execution["inputs"]["rpm_lock"]["sha256"]
                != digest(lock_path)):
        raise ValueError("historical SELinux source graph changed")
    return destination


def materialize_current(destination, source_root):
    """Copy a coherent current-source repository for synthetic unit tests."""
    destination = Path(destination).resolve()
    source_root = Path(source_root).resolve(strict=True)
    destination.mkdir(parents=True, exist_ok=True)
    execution_path = Path("image/headless/selinux-artifact-build.json")
    execution = json.loads((source_root / execution_path).read_text())
    trust = json.loads(
        (source_root / package_inputs.TRUST_PATH).read_text())
    paths = {
        *(Path(value) for value in artifact.SOURCE_PATHS),
        *(Path(value["path"]) for value in execution["inputs"]["sources"]),
        package_inputs.REQUIREMENTS_PATH,
        package_inputs.TRUST_PATH,
        Path(trust["key"]["path"]),
    }
    for relative in sorted(paths):
        _copy(source_root, destination, relative)
    return destination


def current_lock(root, retained_lock):
    """Return current bindings with retained metadata for synthetic tests."""
    repository = Path(root).resolve(strict=True)
    value = copy.deepcopy(retained_lock)
    requirements = repository / package_inputs.REQUIREMENTS_PATH
    value["bindings"]["requirements"] = {
        "path": str(package_inputs.REQUIREMENTS_PATH),
        "sha256": digest(requirements),
    }
    return value


def current_selection(root, retained_lock):
    """Build an explicitly synthetic current selection for unit tests only."""
    repository = Path(root).resolve(strict=True)
    requirements = json.loads(
        (repository / package_inputs.REQUIREMENTS_PATH).read_text())
    inherited = retained_lock["inherited_base_nevras"]
    selection = {
        "schema": 1,
        "profile": artifact.SELECTION_PROFILE,
        "base": copy.deepcopy(requirements["base"]),
        "rpm_lock_sha256": hashlib.sha256(
            package_inputs.canonical_bytes(retained_lock)).hexdigest(),
        "source_sha256": copy.deepcopy(requirements["source_sha256"]),
        "build": copy.deepcopy(requirements["build"]),
        "tool_nevras": {
            "checkpolicy": inherited["checkpolicy"],
            "gcc": retained_lock["requested_root_nevras"]["gcc"],
            "make": inherited["make"],
            "policycoreutils-devel": inherited["policycoreutils-devel"],
            "selinux-policy-devel": inherited["selinux-policy-devel"],
        },
        "os_qualified": False,
    }
    return artifact.validate_selection(selection, root=repository)


def materialize_current_state(destination, source_root):
    """Create a self-consistent, explicitly synthetic selected test state."""
    source_root = Path(source_root).resolve(strict=True)
    repository = materialize_current(destination, source_root)
    lock = json.loads(
        (source_root / package_inputs.LOCK_PATH).read_text())
    selection = package_inputs.build_selection(lock, root=repository)

    lock_path = repository / package_inputs.LOCK_PATH
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(source_root / package_inputs.LOCK_PATH, lock_path)

    contract = json.loads(
        (source_root / SELECTED_EXECUTION_FIXTURE).read_text())
    contract["base"] = copy.deepcopy(selection["base"])
    contract["build"] = copy.deepcopy(selection["build"])
    contract["inputs"]["selection_sha256"] = hashlib.sha256(
        artifact.canonical_bytes(selection)).hexdigest()
    contract["inputs"]["requirements"] = copy.deepcopy(
        lock["bindings"]["requirements"])
    contract["inputs"]["rpm_lock"] = {
        "path": str(package_inputs.LOCK_PATH),
        "sha256": digest(lock_path),
    }
    for row in contract["inputs"]["sources"]:
        row["sha256"] = digest(repository / row["path"])
    requirements = json.loads(
        (repository / package_inputs.REQUIREMENTS_PATH).read_text())
    inherited_names = {
        value.rsplit("-", 2)[0]
        for value in requirements["inherited_removal_nevras"]
    }
    contract["outputs"] = {
        "artifact_names": sorted(artifact.ARTIFACTS),
        "artifact_modes": {
            name: format(value[0], "04o")
            for name, value in artifact.ARTIFACTS.items()},
        "build_only_nevras": sorted(
            [row["nevra"] for row in lock["packages"]]
            + requirements["inherited_removal_nevras"]),
        "build_only_names": sorted(
            {row["name"] for row in lock["packages"]} | inherited_names),
        "primary_forbidden_paths":
            requirements["primary_forbidden_paths"],
    }
    execution_path = repository / Path(
        "image/headless/selinux-artifact-build.json")
    execution_path.parent.mkdir(parents=True, exist_ok=True)
    execution_path.write_bytes(artifact.canonical_bytes(contract))
    return repository, lock, selection
