"""Closed-set image-variant identities and variant-owned lock paths."""
from pathlib import Path


VARIANTS = ("generic", "nvidia")


def require_variant(value):
    """Return one canonical image variant; aliases and missing values fail."""
    if value not in VARIANTS:
        raise ValueError("image variant must be exactly generic or nvidia")
    return value


def preflight_lock_path(root, variant):
    """Resolve one variant's selected preflight without cross-variant fallback."""
    variant = require_variant(variant)
    name = "preflight.lock.json" if variant == "generic" else "preflight-nvidia.lock.json"
    return Path(root) / "image/atomic" / name


def atomic_preflight_artifact_name(variant):
    """Return the hosted evidence artifact owned by one exact variant."""
    return "atomic-image-preflight-" + require_variant(variant)


def update_base_lock_path(root, variant):
    """Resolve one variant's update predecessor without cross-variant fallback."""
    variant = require_variant(variant)
    name = "update-base.lock.json" if variant == "generic" else "update-base-nvidia.lock.json"
    return Path(root) / "image/atomic" / name


def successor_plan_path(root, variant):
    """Resolve one variant's frozen successor plan without fallback."""
    variant = require_variant(variant)
    name = "update-successor.json" if variant == "generic" else "update-successor-nvidia.json"
    return Path(root) / "image/desktop" / name


def runtime_candidates_lock_path(root, variant):
    """Resolve one variant's RPM-candidate selection without fallback."""
    variant = require_variant(variant)
    name = ("fedora-runtime-candidates.lock.json" if variant == "generic"
            else "fedora-runtime-candidates-nvidia.lock.json")
    return Path(root) / "image/container" / name


def runtime_candidate_artifact_name(variant):
    variant = require_variant(variant)
    return ("container-runtime-rpm-candidates" if variant == "generic"
            else "container-runtime-rpm-candidates-nvidia")


def runtime_candidate_evidence_name(variant):
    variant = require_variant(variant)
    return ("container-runtime-fedora-package-evidence"
            if variant == "generic"
            else "container-runtime-fedora-package-evidence-nvidia")


def runtime_image_lock_path(root, variant):
    """Resolve one variant's derived runtime-image selection without fallback."""
    variant = require_variant(variant)
    name = ("fedora-runtime-image.lock.json" if variant == "generic"
            else "fedora-runtime-image-nvidia.lock.json")
    return Path(root) / "image/container" / name


def runtime_archive_name(variant):
    variant = require_variant(variant)
    return f"symbi-container-runtime-{variant}.oci.tar.gz"


def runtime_artifact_name(variant):
    variant = require_variant(variant)
    # The reviewed generic selector predates the variant suffix. NVIDIA always
    # uses an explicit suffix, and the resolver never aliases one to the other.
    return ("container-runtime-development-image" if variant == "generic"
            else "container-runtime-development-image-nvidia")


def preflight_scope(variant):
    """Return the exact retained preflight scope used by each variant."""
    variant = require_variant(variant)
    other = "NVIDIA" if variant == "generic" else "generic"
    label = "generic" if variant == "generic" else "NVIDIA"
    return (f"Exact {label} development-image preflight; no installation, "
            f"boot, update, {other}, desktop or release qualification")


def release_repository(release_trust, variant):
    """Read the exact repository from the signed-release trust configuration."""
    variant = require_variant(variant)
    try:
        repositories = release_trust["repositories"]
        if set(repositories) != set(VARIANTS):
            raise ValueError("release repository set is incomplete")
        repository = repositories[variant]
    except (KeyError, TypeError, AttributeError) as error:
        raise ValueError("release repository set is malformed") from error
    if not isinstance(repository, str) or not repository:
        raise ValueError("release repository is malformed")
    return repository
