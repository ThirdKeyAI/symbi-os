"""Build the three pinned terminal applications; never install into an image here.

Fetch and offline compilation run in separate hosted resource units. Outputs are
development candidates until authenticated provenance and image checks pass.
"""
import argparse
from contextlib import chdir
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import tarfile

from image.default_apps.inputs import inspect_archive, load_inputs
from image.default_apps.intake import download
from image.launcher.probes.bounded_process import run_bounded


RUST = "1.100.0"


def digest(path):
    with Path(path).open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def source_plan():
    pins = load_inputs()
    return {
        name: {"package": app["build"]["package"], "binary": name,
               "source": app["source"], "revision": app["revision"],
               "version": app["version"]}
        for name, app in pins["applications"].items()
    }


def require_lock(path, expected):
    path = Path(path)
    if path.is_symlink() or not path.is_file() or digest(path) != expected:
        raise ValueError("Application Cargo.lock differs from the reviewed source")


def build_directory(repository, value):
    path = Path(value)
    repository = Path(repository).resolve()
    if (not path.is_absolute() or path.resolve() != path
            or path.is_relative_to(repository) or repository.is_relative_to(path)
            or re.fullmatch(r"symbi-default-app-build-[0-9]+-[0-9]+", path.name) is None):
        raise ValueError("Application builds require a private directory outside the OS Cargo workspace")
    return path


def extract_regular_source(archive, destination, root_name, omitted_links):
    """Extract inventoried source, without materializing any archive link."""
    destination = Path(destination)
    destination.mkdir(mode=0o700)
    seen = set()
    total = 0
    with tarfile.open(archive, "r|gz") as bundle:
        for item in bundle:
            name = item.name.removeprefix("./")
            parts = PurePosixPath(name).parts
            if (not parts or parts[0] != root_name or name in seen
                    or name != "/".join(parts) or ".." in parts
                    or "\\" in name or item.mode & 0o7000 or item.issparse()):
                raise ValueError("Unsafe application source member")
            seen.add(name)
            if len(seen) > 8192:
                raise ValueError("Application source inventory exceeds its bound")
            relative = "/".join(parts[1:])
            if item.issym() and omitted_links.get(relative) == item.linkname:
                continue
            if not item.isdir() and not item.isfile():
                raise ValueError("Unexpected application source link or special file")
            total += item.size
            if item.size < 0 or total > 128 * 1024**2:
                raise ValueError("Application source exceeds its byte bound")
            target = destination.joinpath(*parts[1:])
            if item.isdir():
                if item.size:
                    raise ValueError("Application source directory has a body")
                target.mkdir(parents=True, exist_ok=True)
            else:
                target.parent.mkdir(parents=True, exist_ok=True)
                with bundle.extractfile(item) as source, target.open("xb") as output:
                    shutil.copyfileobj(source, output, length=65536)
                if target.stat().st_size != item.size:
                    raise ValueError("Application source was truncated")
                target.chmod(0o755 if item.mode & 0o111 else 0o644)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("phase", choices=("fetch", "build"))
    args = parser.parse_args()
    if (os.geteuid() == 0 or os.environ.get("GITHUB_ACTIONS") != "true"
            or os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted"):
        raise SystemExit("Use the bounded unprivileged hosted application builder")
    root = Path.cwd()
    work = build_directory(root, os.environ["SYMBI_APP_BUILD_ROOT"])
    evidence = work / "evidence"
    evidence.mkdir(parents=True, exist_ok=True)
    group = Path("/sys/fs/cgroup") / Path(
        Path("/proc/self/cgroup").read_text().strip().split("::", 1)[1]).relative_to("/")
    limits = {n: (group / n).read_text().strip()
              for n in ("memory.max", "memory.swap.max", "cpu.max", "pids.max")}
    expected = {"memory.max": str((2 if args.phase == "fetch" else 6) * 1024**3),
                "memory.swap.max": "0", "cpu.max": "200000 100000", "pids.max": "256"}
    if not group.name.startswith("symbi-default-app-build-") or limits != expected:
        raise ValueError("Unexpected application build resource limits")
    record = {"schema": 1, "phase": args.phase, "passed": False,
              "source_commit": os.environ["GITHUB_SHA"], "limits": limits,
              "source_inputs_sha256": digest(root / "image/default_apps/source-inputs.json"),
              "compiled": False, "image_installed": False, "os_qualified": False,
              "security_qualified": False, "commands": [], "applications": {}}

    def save():
        (evidence / (args.phase + ".json")).write_text(json.dumps(record, indent=2) + "\n")

    def run(name, argv, cwd, timeout=600):
        record["active_command"] = name
        save()
        with chdir(cwd):
            result = run_bounded(argv, evidence / (name + "-stdout.log"),
                                 evidence / (name + "-stderr.log"), timeout, 1024**2)
        record["commands"].append({"name": name, "exit_code": result.returncode})
        del record["active_command"]
        save()
        result.check_returncode()
        return result.stdout

    try:
        pins = load_inputs()
        if args.phase == "build":
            fetched = json.loads((evidence / "fetch.json").read_text())
            if (fetched.get("passed") is not True
                    or fetched.get("source_commit") != record["source_commit"]
                    or fetched.get("source_inputs_sha256") != record["source_inputs_sha256"]):
                raise ValueError("Missing exact successful dependency-fetch receipt")
        for name, app in pins["applications"].items():
            pin = app["source"]
            source = work / name
            lock_hash = pin["required_files"]["Cargo.lock"]["sha256"]
            if args.phase == "fetch":
                archive = work / (name + ".tar.gz")
                download(pin["url"], archive, pin["bytes"], pin["sha256"])
                inspect_archive(archive, app)
                extract_regular_source(archive, source, pin["root"], pin.get("links", {}))
                require_lock(source / "Cargo.lock", lock_hash)
                run(name + "-fetch", ["cargo", "+" + RUST, "fetch", "--locked"], source, 900)
            else:
                require_lock(source / "Cargo.lock", lock_hash)
                package = app["build"]["package"]
                run(name + "-build", ["cargo", "+" + RUST, "build", "--release", "--locked",
                                      "--offline", "--package", package, "--bin", name], source, 3600)
                run(name + "-tests", ["cargo", "+" + RUST, "test", "--release", "--locked",
                                      "--offline", "--package", package, "--", "--test-threads=1"], source, 2400)
                binary = Path(os.environ["CARGO_TARGET_DIR"]) / "release" / name
                version = run(name + "-version", [str(binary), "--version"], source, 30)
                out = work / "output" / name
                out.mkdir(parents=True)
                shutil.copyfile(binary, out / name)
                (out / name).chmod(0o755)
                files = {name: {"bytes": binary.stat().st_size, "sha256": digest(binary), "mode": 493}}
                for asset in ("LICENSE", "LICENSE-ICONS", "NOTICE", "assets/yazi.desktop",
                              "packaging/tootles.desktop", "packaging/tootles.1"):
                    if asset not in pin["required_files"]:
                        continue
                    path = source / asset
                    expected_asset = pin["required_files"][asset]
                    if path.is_symlink() or path.stat().st_size != expected_asset["bytes"] or digest(path) != expected_asset["sha256"]:
                        raise ValueError("Source-backed application asset changed")
                    dest = out / asset
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copyfile(path, dest)
                    dest.chmod(0o644)
                    files[asset] = {**expected_asset, "mode": 420}
                if name == "glum":
                    for asset, options in (("glum.1", ["--generate-man"]),
                                           ("glum.bash", ["--generate-completions", "bash"]),
                                           ("_glum", ["--generate-completions", "zsh"]),
                                           ("glum.fish", ["--generate-completions", "fish"])):
                        raw = run("glum-assets-" + asset.replace(".", "-"), [str(binary), *options], source, 30)
                        dest = out / asset
                        dest.write_text(raw)
                        dest.chmod(0o644)
                        files[asset] = {"bytes": dest.stat().st_size, "sha256": digest(dest), "mode": 420}
                record["applications"][name] = {
                    "revision": app["revision"], "version": app["version"],
                    "source_archive_sha256": pin["sha256"], "cargo_lock_sha256": lock_hash,
                    "version_output": version.strip(), "files": files}
            require_lock(source / "Cargo.lock", lock_hash)
        record["compiled"] = args.phase == "build"
        record["passed"] = True
    finally:
        final = {n: (group / n).read_text().strip()
                 for n in (*limits, "memory.peak", "memory.events", "cpu.stat")}
        record["cgroup_final"] = final
        events = dict(line.split() for line in final["memory.events"].splitlines())
        if (any(final[n] != v for n, v in expected.items())
                or any(events.get(n) != "0" for n in ("oom", "oom_kill", "oom_group_kill"))):
            record["passed"] = False
        save()
    if not record["passed"]:
        raise ValueError("Application builder failed its resource checks")
    if args.phase == "build":
        (work / "output/manifest.json").write_text(json.dumps(record, indent=2) + "\n")


if __name__ == "__main__":
    main()
