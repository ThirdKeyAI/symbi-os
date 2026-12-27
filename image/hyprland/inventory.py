#!/usr/bin/env python3
"""Inventory the authenticated Fedora base on a disposable hosted runner."""

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def require_subject(signatures, image):
    """Check Cosign's successful output; this does not verify a signature itself."""
    repository, digest = image.split("@")
    if not isinstance(signatures, list) or not signatures:
        raise ValueError("No verified image signatures")
    for signature in signatures:
        try:
            critical = signature["critical"]
            valid = (critical["type"] == "cosign container image signature"
                     and critical["identity"]["docker-reference"] == repository
                     and critical["image"]["docker-manifest-digest"] == digest)
        except (KeyError, TypeError):
            raise ValueError("Malformed verified subject") from None
        if not valid:
            raise ValueError("Verified subject does not match selected base")


def collect_inventory(command, script, output):
    # Keep partial discovery on nonzero exit or timeout for diagnosis; neither
    # becomes a passing inventory. stderr remains in the hosted execution log.
    with output.open("w") as stream:
        subprocess.run(command, input=script, text=True, stdout=stream,
                       check=True, timeout=90)
    return json.loads(output.read_text())


def main():
    if os.environ.get("GITHUB_ACTIONS") != "true" or os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted":
        raise SystemExit("Refusing local image pull or execution")
    if os.geteuid() != 0:
        raise SystemExit("Use the disposable hosted resource unit")
    root = Path.cwd()
    sys.path.insert(0, str(root / "image/toolchain"))
    from bootstrap_cosign import bootstrap
    sys.path.insert(0, str(root / "image"))
    from recipe import render
    evidence = root / ".cache/fedora-base-evidence"
    evidence.mkdir(parents=True, exist_ok=True)
    process_group = Path("/sys/fs/cgroup") / Path(Path("/proc/self/cgroup").read_text().strip().split("::", 1)[1]).relative_to("/")
    # DelegateSubgroup keeps the supervising process out of the unit's internal
    # cgroup, so Podman's sibling container can receive domain controllers.
    require((process_group.name == "supervisor"), "Validation failed: process_group.name == 'supervisor'")
    cgroup = process_group.parent
    require((cgroup.name.startswith("symbi-fedora-base-") and cgroup.name.endswith(".service")), "Validation failed: cgroup.name.startswith('symbi-fedora-base-') and cgroup.name.endswith('.service')")
    require((not (cgroup / "cgroup.procs").read_text().strip()), "Validation failed: not (cgroup / 'cgroup.procs').read_text().strip()")
    names = ("memory.max", "memory.swap.max", "cpu.max", "pids.max")
    limits = {name: (cgroup / name).read_text().strip() for name in names}
    (evidence / "cgroup-limits.json").write_text(json.dumps(limits, indent=2) + "\n")
    require((limits == {"memory.max": "2147483648", "memory.swap.max": "0", "cpu.max": "100000 100000", "pids.max": "256"}), "Validation failed: limits == {'memory.max': '2147483648', 'memory.swap.max': '0', 'cpu.max': '100000 100000', 'pids.max': '256'}")
    try:
        pins = json.loads((root / "image/base-images.json").read_text())
        render(pins, "generic", root)  # Reuse digest and committed-key validation.
        pin = pins["variants"]["generic"]
        cosign = bootstrap(root, evidence)
        verified = subprocess.check_output([str(cosign), "verify", "--key", str(root / pin["public_key"]),
                                            "--output", "json", pin["image"]], text=True, timeout=180)
        require_subject(json.loads(verified), pin["image"])
        (evidence / "base-signature.json").write_text(verified)
        storage = root / ".cache/fedora-inventory-storage"
        storage.mkdir()
        auth = storage / "auth.json"
        auth.write_text('{"auths": {}}\n')
        podman = ["podman", "--cgroup-manager=cgroupfs", "--root", str(storage / "root"), "--runroot", str(storage / "run")]
        with (evidence / "pull.log").open("w") as log:
            subprocess.run(podman + ["pull", "--authfile", str(auth), pin["image"]],
                           stdout=log, stderr=subprocess.STDOUT, check=True, timeout=1200)
        inspected = subprocess.check_output(podman + ["image", "inspect", pin["image"]], text=True, timeout=30)
        (evidence / "image-inspect.json").write_text(inspected)
        command = podman + ["run", "--rm", "--interactive", "--user=0", "--pull=never", "--read-only", "--network=none",
                            "--cgroup-parent=/" + str(cgroup.relative_to("/sys/fs/cgroup")),
                            "--cap-drop=ALL", "--security-opt=no-new-privileges", "--pids-limit=64",
                            "--memory=512m", "--memory-swap=512m", "--cpus=0.5",
                            "--entrypoint=/usr/bin/python3", pin["image"], "-"]
        guest_script = (root / "image/hyprland/guest_inventory.py").read_text()
        collect_inventory(command, guest_script, evidence / "inventory.json")
        result = {"schema": 1, "base": pin, "signature_verified_before_pull": True,
                  "inventory_completed": True, "guest_script_sha256": hashlib.sha256(guest_script.encode()).hexdigest(), "network_inside_inventory": "none",
                  "source_commit": os.environ["GITHUB_SHA"], "os_qualified": False,
                  "scope": "Input discovery only; no new packages, compositor build, signing or publication"}
        result["podman_version"] = subprocess.check_output(["podman", "--version"], text=True).strip()
        (evidence / "result.json").write_text(json.dumps(result, indent=2) + "\n")
    finally:
        final = {name: (cgroup / name).read_text().strip() for name in (*names, "memory.peak", "memory.events", "cpu.stat")}
        (evidence / "cgroup-final.json").write_text(json.dumps(final, indent=2) + "\n")
        require((all(final[name] == value for name, value in limits.items())), 'Validation failed: all((final[name] == value for name, value in limits.items()))')


if __name__ == "__main__":
    main()
