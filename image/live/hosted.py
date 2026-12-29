"""Bounded live-media work on a disposable hosted runner."""
import json
import os
from pathlib import Path
import shutil
import sys

from image.boot.inputs import require_desktop_image
from image.boot.preflight import validate_loaded_image
from image.evidence_retention import retain_bounded_path
from image.launcher.probes.bounded_process import run_bounded
from image.live.contract import validate_packages, validate_preparation
from image.toolchain.reuse import digest, unique_json


def main():
    if (os.environ.get("GITHUB_ACTIONS") != "true"
            or os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted"
            or os.geteuid() != 0 or len(sys.argv) != 2 or sys.argv[1] not in {"discover", "build"}):
        raise SystemExit("Use the disposable hosted live-media unit")
    phase = sys.argv[1]
    root = Path.cwd().resolve()
    process = Path("/sys/fs/cgroup") / Path(
        Path("/proc/self/cgroup").read_text().strip().split("::", 1)[1]).relative_to("/")
    group = process.parent
    limits = {name: (group/name).read_text().strip()
              for name in ("memory.max", "memory.swap.max", "cpu.max", "pids.max")}
    if (process.name != "supervisor" or not group.name.startswith("symbi-live-")
            or (group/"cgroup.procs").read_text().strip()
            or limits != {"memory.max": str((4 if phase == "discover" else 6)*1024**3), "memory.swap.max": "0",
                          "cpu.max": "200000 100000", "pids.max": "256"}):
        raise ValueError("Live-media hosted resource bounds differ")
    (group/"cgroup.subtree_control").write_text("+cpu +memory +pids")
    cache = root/".cache"
    evidence = cache/"live-evidence"
    evidence.mkdir(parents=True, exist_ok=True)
    record = {"schema": 1, "passed": False, "os_qualified": False,
              "source_commit": os.environ["GITHUB_SHA"], "phase": phase,
              "limits": limits, "commands": []}
    def save():
        (evidence/"result.json").write_text(json.dumps(record, indent=2)+"\n")
    def run(name, command, timeout=120, check=True):
        record["active_command"] = name
        save()
        print("Live media: " + name, flush=True)
        result = run_bounded(command, evidence/(name+"-stdout.log"),
                             evidence/(name+"-stderr.log"), timeout, 1024**2)
        record["commands"].append({"name": name, "exit_code": result.returncode})
        record.pop("active_command", None)
        save()
        if check:
            result.check_returncode()
        return result
    podman = None
    output = cache/("live-packages" if phase == "discover" else "live-output")
    try:
        lock = unique_json((root/"image/desktop-images.lock.json").read_bytes())
        base = unique_json((root/"image/base-images.json").read_bytes())
        manifest = require_desktop_image(lock, base, "generic")
        prepared = unique_json((cache/"atomic-image-evidence/prepare.json").read_bytes())
        validate_preparation(prepared, record["source_commit"],
                             digest(root/"image/desktop-images.lock.json"), manifest["archive"])
        archive = cache/"atomic-image-inputs"/manifest["archive"]["name"]
        if (archive.is_symlink() or not archive.is_file()
                or archive.stat().st_size != manifest["archive"]["bytes"]
                or digest(archive) != manifest["archive"]["sha256"]):
            raise ValueError("Prepared desktop archive changed")
        if shutil.disk_usage(cache).free < (24 if phase == "discover" else 60)*1024**3:
            raise ValueError("Insufficient free space for the selected hosted live-media phase")
        inputs, storage = cache/"live-inputs", cache/"live-storage"
        for path in (inputs, storage, output):
            path.mkdir(mode=0o700)
        paths = {
            "resolve_packages.py": "image/hyprland/resolve_packages.py",
            "guest_inventory.py": "image/hyprland/guest_inventory.py",
            "build-requirements.json": "image/live/requirements.json",
            "fedora-package-trust.json": "image/hyprland/fedora-package-trust.json",
            "fedora-45-primary.asc": "image/hyprland/keys/fedora-45-primary.asc",
            "dnf.conf": "image/hyprland/package-dnf.conf",
            "repos/fedora-build.repo": "image/hyprland/fedora-build.repo",
        }
        bindings = {}
        for name, relative in paths.items():
            source, target = root/relative, inputs/name
            if source.is_symlink() or source.resolve() != source:
                raise ValueError("Linked live-media input")
            target.parent.mkdir(exist_ok=True)
            shutil.copyfile(source, target)
            bindings[name] = digest(target)
        trust = unique_json((inputs/"fedora-package-trust.json").read_bytes())
        repo_pin = unique_json((root/"image/hyprland/package-repository-inputs.json").read_bytes())
        if (bindings["fedora-45-primary.asc"] != trust["key"]["sha256"]
                or bindings["repos/fedora-build.repo"] != repo_pin["selected_configuration_sha256"]):
            raise ValueError("Fedora discovery trust inputs changed")
        requirements = unique_json((inputs/"build-requirements.json").read_bytes())
        runroot = Path("/run")/group.name.removesuffix(".service")
        runroot.mkdir(mode=0o700)
        podman = ["podman", "--cgroup-manager=cgroupfs", "--root", str(storage/"root"),
                  "--runroot", str(runroot)]
        run("load-image", podman+["load", "--input", str(archive)], 1800)
        image_id = manifest["archive"]["image_id"]
        loaded = validate_loaded_image(unique_json(
            run("inspect-image", podman+["image", "inspect", image_id]).stdout), image_id)
        record.update(image_id=image_id, image_digest=loaded["Digest"],
                      image_archive=manifest["archive"], input_bindings=bindings)
        if phase == "build":
            from image.live.build import build
            build(root, group, podman, image_id, archive, storage, inputs, output, run, record)
            record["passed"] = True
            return
        run("resolve-signed-packages", podman+[
            "run", "--rm", "--name=symbi-live-discovery", "--pull=never",
            "--read-only", "--user=0", "--network=bridge", "--cap-drop=ALL",
            "--security-opt=no-new-privileges", "--memory=2g", "--memory-swap=2g",
            "--cpus=1", "--pids-limit=128",
            "--cgroup-parent=/"+str(group.relative_to("/sys/fs/cgroup")),
            "--mount", f"type=bind,src={inputs},dst=/inputs,ro",
            "--mount", f"type=bind,src={output},dst=/output",
            "--env=PYTHONDONTWRITEBYTECODE=1", "--env=LANG=C.UTF-8",
            "--entrypoint=/usr/bin/python3", image_id, "/inputs/resolve_packages.py"], 1800)
        result = unique_json((output/"evidence/result.json").read_bytes())
        rows = validate_packages(result, requirements, trust["key"]["fingerprint"])
        for row in rows:
            path = output/"rpms"/row["filename"]
            if (path.is_symlink() or not path.is_file()
                    or path.stat().st_size != row["bytes"] or digest(path) != row["sha256"]):
                raise ValueError("Discovered RPM changed before retention")
        shutil.copyfile(output/"evidence/result.json", output/"manifest.json")
        record.update(passed=True, packages=len(rows), package_bytes=sum(r["bytes"] for r in rows),
                      package_manifest_sha256=digest(output/"manifest.json"))
    except Exception as error:
        record["failure"] = type(error).__name__+": "+str(error)
        raise
    finally:
        try:
            if podman:
                for name in ("discovery", "root", "source", "signer", "boot"):
                    run("cleanup-"+name, podman+["rm", "--force", "--ignore", "symbi-live-"+name], check=False)
            if phase == "discover":
                retain_bounded_path(output/"evidence", evidence/"guest", max_files=4096,
                                    max_directories=32, max_depth=4, max_file_bytes=8*1024**2,
                                    max_total_bytes=64*1024**2, file_mode=0o600,
                                    directory_mode=0o700, missing_ok=not record["passed"])
        finally:
            (cache/"live-private/test-passphrase").unlink(missing_ok=True)
            record["cgroup_final"] = {name: (group/name).read_text().strip()
                                      for name in (*limits, "memory.peak", "memory.events", "cpu.stat")}
            save()


if __name__ == "__main__":
    main()
