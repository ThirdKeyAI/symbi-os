"""Compile the managed Tolaria candidate on its authenticated Fedora base."""
from contextlib import chdir
import json
import os
from pathlib import Path
import tomllib

from image.default_apps.source_build import extract_regular_source
from image.desktop.files import inventory, release_file_cache
from image.evidence_retention import retain_bounded_path
from image.hyprland.build_inputs import unpack_rpms
from image.hyprland.inventory import require_subject
from image.launcher.probes.bounded_process import run_bounded
from image.tolaria.build_inputs import load_build_inputs, require_lock_removal
from image.tolaria.compiler_profile import identity, reject_outside_peer, render
from image.tolaria.inputs import digest, inspect_source, inspect_pnpm, require_patched_tree
from image.tolaria.intake import download
from image.toolchain.bootstrap_cosign import bootstrap
from image.toolchain.reuse import unique_json


def main():
    if (os.geteuid() != 0 or os.environ.get("GITHUB_ACTIONS") != "true"
            or os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted"):
        raise SystemExit("Use the disposable hosted Tolaria resource unit")
    root = Path.cwd()
    process = Path("/sys/fs/cgroup") / Path(Path("/proc/self/cgroup").read_text().strip().split("::", 1)[1]).relative_to("/")
    group = process.parent
    if process.name != "supervisor" or not group.name.startswith("symbi-tolaria-build-"):
        raise ValueError("Unexpected Tolaria controller cgroup")
    limits = {n: (group / n).read_text().strip()
              for n in ("memory.max", "memory.swap.max", "cpu.max", "pids.max")}
    if limits != {"memory.max": "8589934592", "memory.swap.max": "0", "cpu.max": "200000 100000", "pids.max": "256"}:
        raise ValueError("Unexpected Tolaria controller limits")
    mem = dict(line.split(":", 1) for line in Path("/proc/meminfo").read_text().splitlines())
    if int(mem["MemAvailable"].split()[0]) < 10 * 1024**2:
        raise ValueError("Hosted runner lacks Tolaria build headroom")
    evidence = root / ".cache/tolaria-build-evidence"
    evidence.mkdir(parents=True, exist_ok=True)
    private = root / ".cache/tolaria-build-private"
    private.mkdir(mode=0o755)
    work = private / "work"
    work.mkdir(mode=0o755)
    storage = private / "storage"
    storage.mkdir(mode=0o700)
    runroot = Path("/run") / ("stb-" + os.environ["GITHUB_RUN_ID"])
    runroot.mkdir(mode=0o700)
    podman = ["podman", "--cgroup-manager=cgroupfs", "--root", str(storage), "--runroot", str(runroot)]
    record = {"schema": 1, "passed": False, "compiled": False, "os_qualified": False,
              "source_commit": os.environ["GITHUB_SHA"], "limits": limits, "commands": [], "containers": {}}
    discovery_value = os.environ.get("SYMBI_TOLARIA_LOCK_DISCOVERY", "false")
    if discovery_value not in ("true", "false"):
        raise ValueError("Unexpected Tolaria discovery mode")
    discovery = discovery_value == "true"
    record["lock_discovery_only"] = discovery
    profile_loaded = False
    profile_path = private / "compiler.apparmor"

    def save():
        (evidence / "result.json").write_text(json.dumps(record, indent=2) + "\n")

    def run(name, argv, timeout=600, check=True, directory=root):
        record["active_command"] = name
        save()
        with chdir(directory):
            result = run_bounded(argv, evidence / (name + "-stdout.log"),
                                 evidence / (name + "-stderr.log"), timeout, 1024**2)
        record["commands"].append({"name": name, "exit_code": result.returncode})
        del record["active_command"]
        save()
        if check:
            result.check_returncode()
        return result

    def remove(name):
        record["containers"][name] = {"removed": False, "absent": False}
        run(name + "-security-label", podman + ["inspect", "--format", "{{.AppArmorProfile}}", name], check=False)
        removed = run(name + "-remove", podman + ["rm", "--force", "--ignore", name], check=False)
        absent = run(name + "-absent", podman + ["container", "exists", name], check=False)
        record["containers"][name] = {"removed": removed.returncode == 0, "absent": absent.returncode == 1}
        if not all(record["containers"][name].values()):
            raise ValueError("Tolaria build container cleanup failed")

    try:
        required = {"cpu", "memory", "pids"}
        if ((group / "cgroup.procs").read_text().strip()
                or not required.issubset((group / "cgroup.controllers").read_text().split())):
            raise ValueError("Tolaria requires an empty parent with delegated resource controllers")
        (group / "cgroup.subtree_control").write_text("+cpu +memory +pids")
        if not required.issubset((group / "cgroup.subtree_control").read_text().split()):
            raise ValueError("Tolaria child resource controllers were not enabled")
        template = (root / "image/tolaria/compiler.apparmor").read_text()
        profile_name, profile = render(template, os.environ["GITHUB_RUN_ID"], os.environ["GITHUB_RUN_ATTEMPT"])
        profile_path.write_text(profile)
        profile_path.chmod(0o600)
        record["compiler_profile"] = identity(template, profile_name, profile)
        run("compiler-profile-load", ["/usr/sbin/apparmor_parser", "--add", "--skip-cache", str(profile_path)], 30)
        profile_loaded = True
        record["compiler_profile"]["outside_peer_control"] = unique_json(reject_outside_peer(run, profile_name))
        save()
        pins, settings, rpm_lock = load_build_inputs(root)
        base = unique_json((root / "image/base-images.json").read_bytes())["variants"]["generic"]
        record["base"] = base["image"]
        record["build_inputs_sha256"] = digest(root / "image/tolaria/build-inputs.json")
        unpack_rpms(root / ".cache/tolaria-build-rpms.zip", rpm_lock, private / "packages")
        release_file_cache(private / "packages")
        for name, pin, hosts in (("source", pins["source"], {"github.com", "codeload.github.com"}),
                                 ("pnpm", pins["pnpm"], {"registry.npmjs.org"})):
            target = private / (name + ".tar.gz")
            download(pin["url"], target, pin["bytes"], pin["sha256"], hosts)
            if name == "source":
                inspect_source(target, pins)
            else:
                inspect_pnpm(target, pins)
            extract_regular_source(target, work / name, pins["source"]["root"] if name == "source" else "package", {})
        source = work / "source"
        before = tomllib.loads((source / "src-tauri/Cargo.lock").read_text())["package"]
        for index, path in enumerate((pins["downstream_patch"]["path"], settings["lock_patch"]["path"])):
            run("patch-" + str(index), ["patch", "--batch", "--forward", "--fuzz=0", "-p1", "-i", str(root / path)], directory=source)
        require_patched_tree(source, pins)
        cargo_lock = source / "src-tauri/Cargo.lock"
        if digest(cargo_lock) != settings["lock_patch"]["after_sha256"]:
            raise ValueError("Tolaria patched lock differs")
        record["removed_updater_dependencies"] = require_lock_removal(before, tomllib.loads(cargo_lock.read_text())["package"])
        cosign = bootstrap(root, evidence)
        checked = run("base-signature", [str(cosign), "verify", "--key", str(root / base["public_key"]), "--output", "json", base["image"]], 180)
        require_subject(unique_json(checked.stdout), base["image"])
        auth = private / "auth.json"
        auth.write_text('{"auths": {}}\n')
        run("pull-base", podman + ["pull", "--authfile", str(auth), base["image"]], 1200)
        common = ["--pull=never", "--http-proxy=false", "--security-opt=no-new-privileges", "--cap-drop=ALL",
                  "--security-opt=apparmor=" + profile_name, "--env=SYMBI_COMPILER_PROFILE=" + profile_name,
                  "--cgroup-parent=/" + str(group.relative_to("/sys/fs/cgroup")),
                  "--mount", f"type=bind,src={root},dst=/controller,ro",
                  "--mount", f"type=bind,src={private / 'packages'},dst=/packages,ro",
                  "--mount", f"type=bind,src={work},dst=/work",
                  "--cpus=2", "--pids-limit=192", "--env=PYTHONPATH=/controller", "--env=PYTHONDONTWRITEBYTECODE=1",
                  "--env=LANG=C.UTF-8", "--env=HOME=/work/home", "--env=CARGO_HOME=/work/cargo", "--env=CARGO_TARGET_DIR=/work/target",
                  "--env=CARGO_BUILD_JOBS=1", "--env=CARGO_INCREMENTAL=0", "--env=CARGO_PROFILE_RELEASE_DEBUG=0",
                  "--env=RUST_TEST_THREADS=1", "--env=RAYON_NUM_THREADS=1", "--env=CMAKE_BUILD_PARALLEL_LEVEL=1",
                  "--env=NUM_JOBS=1", "--env=MAKEFLAGS=-j1", "--env=NODE_OPTIONS=--max-old-space-size=3072",
                  "--env=GIT_CONFIG_NOSYSTEM=1", "--env=GIT_CONFIG_GLOBAL=/dev/null", "--env=CI=true"]
        compiler = "localhost/symbi-tolaria-compiler:" + os.environ["GITHUB_RUN_ID"]
        name = "symbi-tolaria-install"
        record["containers"][name] = {"removed": False, "absent": False}
        try:
            run("compiler-install", podman + ["run", "--name=" + name, *common, "--network=none", "--user=0",
                "--cap-add=CHOWN,DAC_OVERRIDE,FOWNER,FSETID,SETGID,SETUID,SETFCAP", "--memory=2g", "--memory-swap=2g",
                "--entrypoint=/usr/bin/python3", base["image"], "-m", "image.tolaria.build_guest", "install"], 1200)
            run("compiler-snapshot", podman + ["commit", name, compiler], 600)
        finally:
            remove(name)
        for phase in (("discover-lock",) if discovery else ("fetch", "build")):
            name = "symbi-tolaria-" + phase
            record["containers"][name] = {"removed": False, "absent": False}
            memory = "6g" if phase == "build" else "2g"
            network = "none" if phase == "build" else "slirp4netns:allow_host_loopback=false,enable_ipv6=false"
            try:
                run("application-" + phase, podman + ["run", "--name=" + name, *common,
                    "--network=" + network, "--user=10001:10001", "--read-only", "--tmpfs=/tmp:rw,nosuid,nodev,size=512m",
                    "--memory=" + memory, "--memory-swap=" + memory, "--entrypoint=/usr/bin/python3",
                    compiler, "-m", "image.tolaria.build_guest", phase], 4200 if phase == "build" else 3600)
            finally:
                remove(name)
            retained_receipt = evidence / (phase + "-receipt.json")
            retain_bounded_path(work / "evidence" / (phase + ".json"), retained_receipt,
                max_files=1, max_directories=1, max_depth=1,
                max_file_bytes=1024**2, max_total_bytes=1024**2, file_mode=0o644)
            receipt = unique_json(retained_receipt.read_bytes())
            if receipt.get("passed") is not True or receipt.get("os_qualified") is not False:
                raise ValueError("Tolaria build phase did not pass")
            release_file_cache(work)
        if discovery:
            record["lock_proposal"] = retain_bounded_path(
                work / "lock-proposal", root / ".cache/tolaria-lock-proposal",
                max_files=3, max_directories=1, max_depth=1,
                max_file_bytes=1024**2, max_total_bytes=2 * 1024**2,
                file_mode=0o644, directory_mode=0o755)
        else:
            payload = root / ".cache/tolaria-build-payload"
            retain_bounded_path(work / "payload", payload,
                max_files=1024, max_directories=128, max_depth=8,
                max_file_bytes=256 * 1024**2, max_total_bytes=512 * 1024**2,
                file_mode=0o644, directory_mode=0o755)
            (payload / "tolaria").chmod(0o755)
            files = inventory(payload)
            if (len(files) > 1024 or any("target" in path.split("/") or "node_modules" in path.split("/") for path in files)
                    or sum(row.get("bytes", 0) for row in files.values()) > 512 * 1024**2):
                raise ValueError("Tolaria payload exceeds its closed build boundary")
            manifest = {"schema": 1, "compiled": True, "os_qualified": False, "security_qualified": False,
                        "source_commit": record["source_commit"], "source_revision": pins["release"]["source_commit"],
                        "source_pins_sha256": settings["source_pins_sha256"], "build_inputs_sha256": record["build_inputs_sha256"],
                        "cargo_lock_sha256": settings["lock_patch"]["after_sha256"], "base": base["image"], "files": files,
                        "scope": "Managed application build candidate; image-loader, desktop behavior, provenance and release qualification remain pending"}
            (payload / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
            record["compiled"] = True
        record["passed"] = True
    finally:
        try:
            record["guest_evidence"] = retain_bounded_path(work / "evidence", evidence / "guest",
                max_files=512, max_directories=1, max_depth=1,
                max_file_bytes=1024**2, max_total_bytes=64 * 1024**2,
                file_mode=0o644, directory_mode=0o755, missing_ok=True)
        except (OSError, ValueError):
            record["passed"] = False
            raise
        finally:
            if profile_loaded:
                if all(all(state.values()) for state in record["containers"].values()):
                    unloaded = run("compiler-profile-unload", ["/usr/sbin/apparmor_parser", "--remove", "--skip-cache", str(profile_path)], 30, check=False)
                    record["compiler_profile"]["unloaded"] = unloaded.returncode == 0
                    if unloaded.returncode != 0:
                        record["passed"] = False
                else:
                    # Never remove confinement from a container that might still run.
                    record["compiler_profile"]["unloaded"] = False
                    record["passed"] = False
            record["cgroup_final"] = {n: (group / n).read_text().strip()
                                      for n in (*limits, "memory.peak", "memory.events", "cpu.stat")}
            events = dict(line.split() for line in record["cgroup_final"]["memory.events"].splitlines())
            if any(events.get(n) != "0" for n in ("oom", "oom_kill", "oom_group_kill")):
                record["passed"] = False
            save()
    if not record["passed"]:
        raise ValueError("Tolaria hosted build did not pass")


if __name__ == "__main__":
    main()
