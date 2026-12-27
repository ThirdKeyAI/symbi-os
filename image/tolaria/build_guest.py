"""Install reviewed compiler RPMs, fetch locked inputs, then build offline."""
from contextlib import chdir
import json
import os
from pathlib import Path
import shutil
import sys

from image.launcher.probes.bounded_process import run_bounded
from image.tolaria.build_inputs import load_build_inputs
from image.tolaria.inputs import digest, require_patched_tree
from image.hyprland.resolve_packages import require_keyring, require_verified_rpm


def main():
    phase = sys.argv[1]
    if phase not in ("install", "fetch", "build", "discover-lock") or not Path("/run/.containerenv").is_file():
        raise SystemExit("Use the disposable Tolaria build container")
    if os.getuid() != (0 if phase == "install" else 10001):
        raise ValueError("Unexpected Tolaria builder identity")
    root, work = Path("/controller"), Path("/work")
    pins, settings, lock = load_build_inputs(root)
    evidence = work / "evidence"
    evidence.mkdir(exist_ok=True)
    source = work / "source"
    record = {"schema": 1, "phase": phase, "passed": False, "os_qualified": False,
              "commands": [], "source_revision": pins["release"]["source_commit"]}
    group = Path("/sys/fs/cgroup") / Path(Path("/proc/self/cgroup").read_text().strip().split("::", 1)[1]).relative_to("/")
    limits = {n: (group / n).read_text().strip()
              for n in ("memory.max", "memory.swap.max", "cpu.max", "pids.max")}
    expected = {"memory.max": str((6 if phase == "build" else 2) * 1024**3),
                "memory.swap.max": "0", "cpu.max": "200000 100000", "pids.max": "192"}
    if limits != expected:
        raise ValueError("Unexpected Tolaria compiler limits")
    record["limits"] = limits

    def save():
        (evidence / (phase + ".json")).write_text(json.dumps(record, indent=2) + "\n")

    def run(name, argv, directory=work, timeout=600):
        record["active_command"] = name
        save()
        with chdir(directory):
            result = run_bounded(argv, evidence / (name + "-stdout.log"),
                                 evidence / (name + "-stderr.log"), timeout, 1024**2)
        record["commands"].append({"name": name, "exit_code": result.returncode})
        del record["active_command"]
        save()
        result.check_returncode()
        return result.stdout

    try:
        if phase == "install":
            key = root / "image/hyprland/keys/fedora-45-primary.asc"
            if digest(key) != lock["key"]["sha256"]:
                raise ValueError("Fedora key changed")
            for name in ("keyring", "rpmdb", "empty-repos"):
                (work / name).mkdir(mode=0o700)
            rpmkeys = ["rpmkeys", "--define", "_keyring fs", "--define", "_keyringpath /work/keyring",
                       "--dbpath", "/work/rpmdb", "--define", "_pkgverify_level all"]
            run("import-key", rpmkeys + ["--import", str(key)])
            require_keyring(run("keyring", rpmkeys + ["--list"]), lock["key"]["fingerprint"])
            packages = []
            for i, row in enumerate(lock["packages"]):
                path = Path("/packages/rpms") / row["filename"]
                if (path.is_symlink() or path.stat().st_size != row["bytes"] or digest(path) != row["sha256"]):
                    raise ValueError("Compiler RPM bytes changed")
                output = run(f"rpm-{i:03}-signature", rpmkeys + ["--checksig", "--verbose", str(path)])
                require_verified_rpm(0, output, lock["key"]["fingerprint"])
                packages.append(str(path))
            run("install-rpms", ["dnf5", "--assumeyes", "--disable-plugin=*",
                                "--setopt=reposdir=/work/empty-repos", "--setopt=localpkg_gpgcheck=True",
                                "--setopt=install_weak_deps=False", "install", "--", *packages], timeout=900)
            run("build-account", ["useradd", "--uid", "10001", "--user-group", "--no-create-home",
                                  "--home-dir", "/work/home", "--shell", "/bin/bash", "symbi-build"])
            for name in ("home", "cargo", "target", "pnpm-store"):
                (work / name).mkdir(mode=0o700)
            for path in [work, *work.rglob("*")]:
                if path.is_symlink():
                    raise ValueError("Unexpected link before dependency installation")
                os.chown(path, 10001, 10001)
        else:
            require_patched_tree(source, pins)
            cargo_lock = source / "src-tauri/Cargo.lock"
            npm_lock = source / "pnpm-lock.yaml"
            expected_npm = pins["required_files"]["pnpm-lock.yaml"]["sha256"]
            if digest(cargo_lock) != settings["lock_patch"]["after_sha256"] or digest(npm_lock) != expected_npm:
                raise ValueError("Patched dependency locks changed")
            rust = run(phase + "-rustc", ["rustc", "--version"])
            node = run(phase + "-node", ["node", "--version"]).strip()
            if not rust.startswith("rustc " + settings["rust_version"] + " ") or node != settings["node_version"]:
                raise ValueError("Compiler versions differ from the reviewed signed RPMs")
            pnpm = ["node", "/work/pnpm/bin/pnpm.cjs"]
            names = [json.loads((source / "package.json").read_text())["name"],
                     json.loads((source / "mcp-server/package.json").read_text())["name"]]
            install = pnpm + ["--filter", names[0] + "...", "--filter", names[1], "install",
                              "--frozen-lockfile", "--ignore-scripts", "--store-dir", "/work/pnpm-store"]
            if phase == "discover-lock":
                # This resolves a proposal only. No application is compiled or
                # selected; the production fetch below keeps --locked.
                proposal = work / "lock-proposal"
                proposal.mkdir()
                shutil.copyfile(cargo_lock, proposal / "before.lock")
                run("cargo-lock-discovery", ["cargo", "fetch"], source / "src-tauri", 1200)
                shutil.copyfile(cargo_lock, proposal / "Cargo.lock")
                (proposal / "proposal.json").write_text(json.dumps({
                    "schema": 1, "compiled": False, "selected": False,
                    "before_sha256": settings["lock_patch"]["after_sha256"],
                    "candidate_sha256": digest(cargo_lock),
                    "source_revision": pins["release"]["source_commit"],
                    "rust_version": settings["rust_version"],
                }, indent=2) + "\n")
                record["lock_discovery_only"] = True
            elif phase == "fetch":
                run("cargo-fetch", ["cargo", "fetch", "--locked"], source / "src-tauri", 1200)
                run("pnpm-fetch", install, source, 1500)
            else:
                run("native-environment", ["python3", "-m", "image.tolaria.process_probe", "native-probe",
                    "python3", "-m", "image.tolaria.environment_probe"], source, 240)
                run("pnpm-offline-install", install + ["--offline"], source, 600)
                for name in ("build", "bundle-mcp", "agent-docs"):
                    run("frontend-" + name, pnpm + ["run", name], source, 1800)
                run("rust-build", ["cargo", "build", "--release", "--locked", "--offline", "--bin", "tolaria"], source / "src-tauri", 4200)
                run("rust-test-compile", ["cargo", "test", "--release", "--locked", "--offline", "--lib", "--no-run"], source / "src-tauri", 900)
                run("rust-tests", ["python3", "-m", "image.tolaria.process_probe", "rust-test-detail",
                    "cargo", "test", "--release", "--locked", "--offline", "--lib", "--", "--test-threads=1", "--nocapture"], source / "src-tauri", 1900)
                run("frontend-tests", pnpm + ["exec", "vitest", "run", "--maxWorkers=1", "--no-file-parallelism"], source, 1800)
                payload = work / "payload"
                payload.mkdir()
                binary = work / "target/release/tolaria"
                if binary.is_symlink() or not 0 < binary.stat().st_size < 256 * 1024**2:
                    raise ValueError("Unexpected compiled Tolaria binary")
                shutil.copyfile(binary, payload / "tolaria")
                (payload / "tolaria").chmod(0o755)
                for name in ("LICENSE", "src-tauri/icons/128x128.png"):
                    dest = payload / Path(name).name
                    shutil.copyfile(source / name, dest)
                    dest.chmod(0o644)
                shutil.copytree(source / "src-tauri/resources", payload / "resources", symlinks=True)
                for path in payload.rglob("*"):
                    if path.is_symlink() or (not path.is_file() and not path.is_dir()):
                        raise ValueError("Tolaria payload contains a link or special file")
                    path.chmod(0o755 if path.is_dir() or path.name == "tolaria" else 0o644)
                run("compiled-loader", ["ldd", str(binary)])
            require_patched_tree(source, pins)
            if ((phase != "discover-lock" and digest(cargo_lock) != settings["lock_patch"]["after_sha256"])
                    or digest(npm_lock) != expected_npm):
                raise ValueError("The build changed a reviewed dependency lock")
        record["passed"] = True
    finally:
        record["cgroup_final"] = {n: (group / n).read_text().strip()
                                   for n in (*limits, "memory.peak", "memory.events", "cpu.stat")}
        events = dict(line.split() for line in record["cgroup_final"]["memory.events"].splitlines())
        if any(events.get(n) != "0" for n in ("oom", "oom_kill", "oom_group_kill")):
            record["passed"] = False
        save()
    if not record["passed"]:
        raise ValueError("Tolaria build resource checks failed")


if __name__ == "__main__":
    main()
