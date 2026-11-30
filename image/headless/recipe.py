#!/usr/bin/env python3
"""Render the independent headless image recipe from a verified immutable pin."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import stat

from image.headless import selinux_artifact_selection


ROOT = Path(__file__).resolve().parents[2]
IMAGE = re.compile(r"([a-z0-9.-]+(?::[0-9]+)?)/([a-z0-9_./-]+)@(sha256:[a-f0-9]{64})")
VERIFIED = "verified-compatible-base-awaiting-image-qualification"
CONSUMER_REPOSITORY_INPUTS = (
    Path("image/atomic/selinux/artifact.py"),
    Path("image/atomic/selinux/build_artifact.py"),
    Path("image/atomic/selinux/install.py"),
    Path("image/atomic/selinux/policy.py"),
    Path("image/atomic/selinux/prebuilt.py"),
    Path("image/atomic/selinux/symbi-atomic-update.c"),
    Path("image/atomic/selinux/symbi-bootc-transition.c"),
    Path("image/atomic/selinux/symbi_atomic_update.fc"),
    Path("image/atomic/selinux/symbi_atomic_update.te"),
    Path("image/headless/fedora-package-trust.json"),
    Path("image/headless/selinux-artifact-build.json"),
    Path("image/headless/selinux-build-requirements.json"),
    Path("image/headless/selinux-build-rpms.lock.json"),
    Path("image/headless/selinux_artifact_build.py"),
    Path("image/headless/selinux_package_inputs.py"),
    Path("image/hyprland/keys/fedora-45-primary.asc"),
)
CONSUMER_SOURCE_MOUNTS = tuple(
    (source, Path("/run/symbi-src") / source)
    for source in CONSUMER_REPOSITORY_INPUTS
) + ((Path("image/headless/harden-image.sh"),
      Path("/run/symbi-harden-image.sh")),)


def _consumer_source_mounts(root):
    repository = Path(root).resolve(strict=True)
    mounts = []
    for source, target in CONSUMER_SOURCE_MOUNTS:
        path = repository / source
        direct = path.lstat()
        if (path.is_symlink() or not stat.S_ISREG(direct.st_mode)
                or direct.st_nlink != 1
                or path.resolve(strict=True) != path.absolute()
                or not target.is_absolute()):
            raise ValueError("headless prebuilt consumer source is not direct")
        mounts.append(
            "--mount=type=bind,source=" + source.as_posix()
            + ",target=" + target.as_posix() + ",ro")
    return " ".join(mounts)


def render(config, variant, root=ROOT):
    if (config.get("schema") != 1 or config.get("profile") != "headless"
            or config.get("status") != VERIFIED
            or config.get("signature_verified") is not True
            or config.get("compatibility_verified") is not True
            or config.get("os_qualified") is not False):
        raise ValueError("headless base is not a verified, compatible, unqualified build input")
    if variant != "generic" or set(config.get("variants", {})) != {"generic"}:
        raise ValueError("unknown headless image variant")
    pin = config["variants"][variant]
    if pin.get("discovery_reference") != "ghcr.io/secureblue/securecore-main-hardened:latest":
        raise ValueError("unexpected headless discovery source")
    match = IMAGE.fullmatch(pin.get("image", ""))
    if (not match or match[1] != "ghcr.io"
            or match[2] != "secureblue/securecore-main-hardened"
            or match[3] == "sha256:" + "0" * 64):
        raise ValueError("headless base must be the immutable securecore server image")
    key = Path(pin.get("public_key", ""))
    if key.is_absolute() or ".." in key.parts or key.parts[:2] != ("image", "keys"):
        raise ValueError("base public key must be a committed path under image/keys")
    resolved = (root / key).resolve(strict=True)
    if not resolved.is_relative_to(root.resolve() / "image/keys"):
        raise ValueError("base public key escapes image/keys")
    if hashlib.sha256(resolved.read_bytes()).hexdigest() != pin.get("public_key_sha256"):
        raise ValueError("base public key hash mismatch")
    # The artifact lock is checked only after the immutable base contract, but
    # before a recipe or build context is emitted.  Its pending state therefore
    # cannot cause artifact, network or output-path access.
    staged = root / selinux_artifact_selection.STAGED_OUTPUT_PATH
    artifact_lock, artifact_contract_sha256 = (
        selinux_artifact_selection.validate_staged_output(
            root, staged))
    artifact_lock_raw = (
        json.dumps(artifact_lock, sort_keys=True, indent=2) + "\n").encode()
    artifact_lock_sha256 = hashlib.sha256(artifact_lock_raw).hexdigest()
    source_mounts = _consumer_source_mounts(root)
    return {
        "version": 2,
        "base": {
            "image": {"registry": match[1], "repository": match[2], "digest": match[3]},
            "public-key": key.as_posix(),
        },
        "metadata": {
            "name": "symbiont-os-headless",
            "description": "Symbiont Fedora Atomic headless host",
            "labels": {"org.opencontainers.image.licenses": "Apache-2.0"},
        },
        "spec": {"platforms": ["linux/amd64"], "tool-versions": {"bluebuild": "none"}},
        "modules": [{"type": "containerfile", "snippets": [
            "COPY image/headless/overlay/ /",
            "COPY image/atomic/update_guest.py /usr/libexec/symbi-atomic-update-controller.py",
            "COPY LICENSE /usr/share/licenses/symbiont-os/Apache-2.0",
            "RUN --network=none "
            + source_mounts + " "
            "--mount=type=bind,source="
            + selinux_artifact_selection.STAGED_OUTPUT_PATH.as_posix()
            + ",target=/run/symbi-artifacts,ro "
            "--mount=type=tmpfs,target=/run/symbi-empty-repos "
            "SYMBI_SELINUX_SELECTION_SHA256=" + artifact_lock_sha256
            + " SYMBI_SELINUX_CONTRACT_SHA256=" + artifact_contract_sha256
            + " PYTHONDONTWRITEBYTECODE=1 "
            "bash /run/symbi-harden-image.sh",
            "RUN test ! -e /run/symbi-src && "
            "test ! -e /run/symbi-artifacts && "
            "test ! -e /run/symbi-empty-repos && "
            "test ! -e /run/symbi-harden-image.sh && "
            "test -z \"$(find /usr /etc /opt /var -xdev -type f "
            "\\( -name symbi-atomic-update.c -o "
            "-name symbi-bootc-transition.c -o "
            "-name symbi_atomic_update.te -o "
            "-name symbi_atomic_update.fc -o "
            "-name build_artifact.py -o "
            "-name selinux_artifact_build.py -o "
            "-name selinux_package_inputs.py -o "
            "-name 'selinux_artifact_build*.pyc' -o "
            "-name 'selinux_package_inputs*.pyc' \\) -print -quit)\"",
            "RUN /usr/bin/bootc container lint",
        ]}],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--variant", choices=["generic"], required=True)
    parser.add_argument("--pins", type=Path, default=ROOT / "image/headless/base-images.json")
    args = parser.parse_args()
    try:
        result = render(json.loads(args.pins.read_text()), args.variant)
    except (ValueError, OSError) as error:
        parser.exit(1, f"Headless image recipe refused: {error}\n")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
