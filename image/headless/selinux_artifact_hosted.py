#!/usr/bin/env python3
"""Run the reviewed headless SELinux build in bounded hosted isolation.

This controller authenticates the retained package artifact and signed base,
executes the two offline build passes, retains both candidates, and proves that
the private OCI store was removed.  It does not select an artifact for an image
or make an OS, compatibility, or release qualification claim.
"""
import copy
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import time

from image.atomic.selinux import artifact
from image.headless import selinux_artifact_build as build
from image.headless import selinux_package_inputs as package_inputs
from image.headless import verify_base


PROFILE = "headless-selinux-artifact-hosted-observation"
STORAGE_PROFILE = "headless-selinux-artifact"
EVIDENCE_RELATIVE = Path(".cache/headless-selinux-artifact-evidence")
INPUT_RELATIVE = Path(".cache/headless-selinux-artifact-input")
CANDIDATE_RELATIVE = Path(".cache/headless-selinux-artifact-candidates")
OUTER_LIMITS = {
    "memory.max": "4294967296",
    "memory.swap.max": "0",
    "cpu.max": "100000 100000",
    "pids.max": "256",
}
POST_UNIT_LIMITS = {
    "memory.max": "268435456",
    "memory.swap.max": "0",
    "cpu.max": "50000 100000",
    "pids.max": "64",
}
WORK_DEADLINE_SECONDS = 39 * 60
CLEANUP_DEADLINE_SECONDS = 5 * 60
PRIMARY_RUNTIME_SECONDS = 45 * 60
SCOPE = (
    "Authenticated signed-base preparation and two independent offline "
    "SELinux artifact observations; both candidates remain unselected and "
    "non-consumable with no image, OS, compatibility, or release qualification"
)
FAILURE_CLAIMS = (
    "base_signature_verified", "package_input_authenticated",
    "build_executed", "artifacts_produced", "candidates_retained",
    "selected", "consumable", "compatibility_verified", "os_qualified",
    "release_qualified",
)


def _require(condition, message):
    if not condition:
        raise ValueError(message)


def _private_storage_root(storage,
                          observer=build._private_storage_observation):
    """Bind the offline engine to the exact verified storage mount."""
    _require(isinstance(storage, dict),
             "hosted SELinux storage result is malformed")
    mountpoint = storage.get("mountpoint")
    _require(isinstance(mountpoint, Path) and mountpoint.is_absolute(),
             "hosted SELinux storage mountpoint is malformed")
    descriptor = build._open_directory(mountpoint)
    try:
        os.fchmod(descriptor, 0o700)
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    observation = observer(mountpoint)
    _require(isinstance(observation, dict)
             and observation.get("path") == str(mountpoint),
             "hosted SELinux storage observation changed")
    return mountpoint, observation


def _direct_directory(path, *, empty=False):
    path = Path(path)
    info = path.lstat()
    _require(not path.is_symlink() and stat.S_ISDIR(info.st_mode)
             and path.resolve(strict=True) == path.absolute(),
             "hosted SELinux directory must be direct")
    if empty:
        _require(not any(path.iterdir()),
                 "hosted SELinux directory must start empty")
    return {
        "device": info.st_dev, "inode": info.st_ino,
        "mode": stat.S_IMODE(info.st_mode), "uid": info.st_uid,
        "gid": info.st_gid,
    }


def _write_exclusive(path, value, mode=0o600):
    raw = artifact.canonical_bytes(value)
    descriptor = os.open(
        path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC
        | os.O_NOFOLLOW, mode)
    try:
        view = memoryview(raw)
        while view:
            written = os.write(descriptor, view)
            _require(written > 0, "hosted evidence write made no progress")
            view = view[written:]
        os.fchmod(descriptor, mode)
        os.fsync(descriptor)
        observed = os.fstat(descriptor)
        _require(stat.S_ISREG(observed.st_mode) and observed.st_nlink == 1
                 and observed.st_size == len(raw)
                 and stat.S_IMODE(observed.st_mode) == mode,
                 "hosted evidence controls changed")
    finally:
        os.close(descriptor)


def _hosted_identity(root, *, post_unit=False):
    run_id = os.environ.get("GITHUB_RUN_ID", "")
    attempt = os.environ.get("GITHUB_RUN_ATTEMPT", "")
    source_commit = os.environ.get("GITHUB_SHA", "")
    _require(os.geteuid() == 0
             and os.environ.get("GITHUB_ACTIONS") == "true"
             and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted"
             and os.environ.get("GITHUB_EVENT_NAME") == "workflow_dispatch"
             and os.environ.get("GITHUB_REPOSITORY") ==
             "ThirdKeyAI/symbi-os"
             and os.environ.get("RUNNER_OS") == "Linux"
             and os.environ.get("RUNNER_ARCH") == "X64"
             and re.fullmatch(r"[0-9]{1,32}", run_id)
             and re.fullmatch(r"[0-9]{1,8}", attempt)
             and re.fullmatch(r"[a-f0-9]{40}", source_commit),
             "unexpected hosted SELinux execution identity")
    checkout = subprocess.run(
        ["/usr/bin/git", "rev-parse", "HEAD"], cwd=root,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True,
        timeout=15).stdout.decode("ascii", "strict").strip()
    _require(checkout == source_commit,
             "hosted checkout differs from the requested revision")
    cgroup_line = Path("/proc/self/cgroup").read_text().strip()
    _require(cgroup_line.startswith("0::/"),
             "hosted SELinux execution lacks cgroup v2")
    process = Path("/sys/fs/cgroup") / Path(
        cgroup_line[3:].removeprefix("/"))
    group = process.parent
    expected_name = "symbi-headless-selinux-" + run_id + "-" + attempt
    expected_limits = POST_UNIT_LIMITS if post_unit else OUTER_LIMITS
    if post_unit:
        expected_name += "-cleanup"
    limits = {
        name: (group / name).read_text().strip() for name in expected_limits
    }
    _require(process.name == "supervisor"
             and group.name == expected_name + ".service"
             and not (group / "cgroup.procs").read_text().strip()
             and limits == expected_limits,
             "unexpected hosted SELinux cgroup identity or limits")
    return {
        "run_id": run_id, "run_attempt": attempt,
        "source_commit": source_commit, "unit": expected_name,
        "limits": limits, "cgroup": group,
    }


def _resource_observation(group):
    fields = (
        "memory.current", "memory.peak", "memory.events",
        "memory.swap.current", "cpu.stat",
    )
    return {name: (Path(group) / name).read_text().strip()
            for name in fields}


def _limit_observation(group):
    return {name: (Path(group) / name).read_text().strip()
            for name in OUTER_LIMITS}


def _no_oom_or_swap(observation):
    try:
        _require(set(observation) == {
            "memory.current", "memory.peak", "memory.events",
            "memory.swap.current", "cpu.stat",
        } and observation["memory.current"].isdigit()
          and observation["memory.peak"].isdigit()
          and int(observation["memory.peak"]) > 0
          and bool(observation["cpu.stat"]),
          "hosted resource observation is incomplete")
        events = dict(
            line.split() for line in observation["memory.events"].splitlines())
        return (observation["memory.swap.current"] == "0"
                and all(events.get(name) == "0" for name in (
                    "oom", "oom_kill", "oom_group_kill")))
    except (KeyError, ValueError):
        return False


def _run(command, timeout, evidence, name, *, environment=None,
         maximum=2 * 1024**2):
    observed = verify_base.bounded_run(
        command, timeout, evidence, name, maximum=maximum, env=environment)
    record = verify_base.save_output(observed)
    observed.check_returncode()
    return observed, record


def _unique_json(raw, label):
    try:
        return artifact.unique_json(raw)
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as error:
        raise ValueError("malformed hosted " + label + " output") from error


def prepare_authenticated_base(root, private_storage, workspace, evidence,
                               setup, engine, environment):
    """Authenticate and load only the reviewed child into the private store."""
    lock = package_inputs.load_lock(root)
    selection = package_inputs.build_selection(lock, root=root)
    config, pin, key = verify_base.load_candidate(root)
    state = verify_base.require_candidate_state(config)
    _require(state in (verify_base.AUTHENTICATED, verify_base.VERIFIED)
             and pin["image"] == selection["base"]["index"],
             "reviewed SELinux build base is not publisher authenticated")
    contract, _, _ = verify_base.load_contract(root)
    from image.toolchain.bootstrap_cosign import bootstrap
    cosign = bootstrap(root, evidence)
    before = verify_base.verify_exact(
        cosign, key, pin["image"], evidence,
        "base-signature-before-pull")
    manifest_result, manifest_record = _run(
        [*engine, "manifest", "inspect", "--authfile",
         str(build._private_engine_paths(private_storage)["auth"]),
         "--tls-verify=true", pin["image"]],
        120, evidence, "base-index-manifest", environment=environment,
        maximum=8 * 1024**2)
    selected = verify_base.select_child_manifest(
        _unique_json(manifest_result.stdout_bytes(), "base manifest"),
        pin["image"], contract["platform"])
    expected_child = selection["base"]["child"]
    _require(expected_child == pin["image"].split("@", 1)[0] + "@"
             + selected["child_digest"],
             "signed base index no longer selects the reviewed child")
    _, pull_record = _run(
        [*engine, "pull", "--authfile",
         str(build._private_engine_paths(private_storage)["auth"]),
         "--tls-verify=true", "--platform=linux/amd64", expected_child],
        720, evidence, "base-child-pull", environment=environment,
        maximum=4 * 1024**2)
    inspect_result, inspect_record = _run(
        [*engine, "image", "inspect", expected_child], 30, evidence,
        "base-child-inspect", environment=environment,
        maximum=4 * 1024**2)
    inspect_rows = _unique_json(
        inspect_result.stdout_bytes(), "base inspect")
    _require(isinstance(inspect_rows, list) and len(inspect_rows) == 1,
             "private store contains ambiguous base inspection output")
    image_id = build._validate_base_inspect(
        inspect_rows[0], expected_child)
    images_result, images_record = _run(
        [*engine, "image", "ls", "--all", "--quiet", "--no-trunc"],
        30, evidence, "base-image-inventory", environment=environment)
    images = build._line_id_inventory(
        images_result.stdout_bytes(), images=True)
    _require(images == [image_id],
             "private store does not contain exactly the reviewed base")
    after = verify_base.verify_exact(
        cosign, key, pin["image"], evidence,
        "base-signature-after-pull")
    build._revalidate_private_engine(
        setup, private_storage,
        build._private_storage_observation(private_storage), workspace)
    return {
        "schema": 1,
        "index": pin["image"], "child": expected_child,
        "selected_manifest": selected, "image_id": image_id,
        "signature_before_pull": before,
        "manifest": manifest_record, "pull": pull_record,
        "inspect": inspect_record, "images": images_record,
        "signature_after_pull": after,
        "publisher_authenticated": True,
        "compatibility_verified": False,
        "os_qualified": False,
    }


def _copy_candidate(source, destination, expected):
    _require(source.is_dir() and not source.is_symlink()
             and not destination.exists() and not destination.is_symlink(),
             "hosted candidate path boundary changed")
    destination.mkdir(mode=0o700)
    for name, binding in sorted(expected.items()):
        source_path = source / name
        source_info = source_path.lstat()
        _require(not source_path.is_symlink()
                 and stat.S_ISREG(source_info.st_mode)
                 and source_info.st_nlink == 1
                 and source_info.st_size == binding["bytes"]
                 and stat.S_IMODE(source_info.st_mode)
                 == int(binding["mode"], 8),
                 "hosted candidate source controls changed")
        source_fd = os.open(
            source_path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
        target_fd = os.open(
            destination / name,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC
            | os.O_NOFOLLOW, int(binding["mode"], 8))
        digest = hashlib.sha256()
        count = 0
        try:
            opened = os.fstat(source_fd)
            _require(build._identity(opened) == build._identity(source_info),
                     "hosted candidate changed while opening")
            while True:
                chunk = os.read(source_fd, 1024 * 1024)
                if not chunk:
                    break
                count += len(chunk)
                _require(count <= binding["bytes"],
                         "hosted candidate grew while copying")
                digest.update(chunk)
                view = memoryview(chunk)
                while view:
                    written = os.write(target_fd, view)
                    _require(written > 0,
                             "hosted candidate copy made no progress")
                    view = view[written:]
            os.fchmod(target_fd, int(binding["mode"], 8))
            os.fsync(target_fd)
            target_info = os.fstat(target_fd)
            _require(count == binding["bytes"]
                     and digest.hexdigest() == binding["sha256"]
                     and build._identity(os.fstat(source_fd))
                     == build._identity(opened)
                     and target_info.st_size == binding["bytes"]
                     and target_info.st_nlink == 1
                     and stat.S_IMODE(target_info.st_mode)
                     == int(binding["mode"], 8),
                     "hosted candidate bytes changed while copying")
        finally:
            os.close(target_fd)
            os.close(source_fd)
    os.chmod(destination, 0o555)
    descriptor = build._open_directory(destination.absolute())
    try:
        _require(build._artifact_identities_at(descriptor) == expected,
                 "retained hosted candidate differs from its manifest")
    finally:
        os.close(descriptor)


def publish_candidates(workspace, destination, manifest):
    """Retain both observed payloads without selecting either one."""
    _require(manifest.get("profile") == build.BUILD_PROFILE
             and manifest.get("status") ==
             "verified-offline-build-candidate"
             and manifest.get("scope") == build.BUILD_SCOPE
             and manifest.get("host_execution", {}).get("verified") is True
             and manifest.get("semantic_comparison") == {
                 "modules": 2, "identical": True,
                 "contract_verified": True,
             }
             and manifest.get("selected") is False
             and manifest.get("consumable") is False
             and manifest.get("os_qualified") is False
             and manifest.get("release_qualified") is False
             and manifest.get("byte_comparison") == {
                 "directories": 2, "byte_identical": True,
                 "independent_builds_verified": True,
             }, "hosted SELinux manifest widened its claims")
    _require(not destination.exists() and not destination.is_symlink(),
             "hosted candidate destination must start absent")
    destination.mkdir(mode=0o700)
    for pass_name in build.PASS_NAMES:
        _copy_candidate(
            workspace / pass_name / "payload",
            destination / pass_name, manifest["artifacts"])
    _write_exclusive(destination / "candidate-manifest.json", manifest, 0o644)
    os.chmod(destination, 0o555)
    return {
        "passes": list(build.PASS_NAMES),
        "artifacts": copy.deepcopy(manifest["artifacts"]),
        "selected": False, "consumable": False,
    }


def final_gate(result, resources):
    return (
        "failure" not in result and "cleanup_failure" not in result
        and result.get("limits") == OUTER_LIMITS
        and result.get("limits_final") == OUTER_LIMITS
        and result.get("base_signature_verified") is True
        and result.get("package_input_authenticated") is True
        and result.get("build_executed") is True
        and result.get("artifacts_produced") is True
        and result.get("candidates_retained") is True
        and result.get("private_engine_cleanup_confirmed") is True
        and result.get("storage_teardown_confirmed") is True
        and result.get("backing_absent") is True
        and result.get("selected") is False
        and result.get("consumable") is False
        and result.get("compatibility_verified") is False
        and result.get("os_qualified") is False
        and result.get("release_qualified") is False
        and _no_oom_or_swap(resources)
    )


def post_unit_cleanup(root):
    """Audit that the exact private backing did not survive the primary unit."""
    identity = _hosted_identity(root, post_unit=True)
    evidence = root / EVIDENCE_RELATIVE
    _direct_directory(evidence)
    profile = verify_base.STORAGE_PROFILES[STORAGE_PROFILE]
    backing = root / ".cache" / profile["backing"]
    mountpoint = Path("/run") / (
        profile["mount_prefix"] + identity["run_id"] + "-"
        + identity["run_attempt"])
    mount_row, mount_record = verify_base._find_mount(
        mountpoint, evidence, "post-unit-storage-mount", must_exist=False)
    loops, loop_record = verify_base.associated_loops(
        backing, evidence, "post-unit-storage-loops")
    result = {
        "schema": 1, "profile": PROFILE,
        "mount_absent": mount_row is None,
        "loops_absent": not loops,
        "mountpoint_absent": not mountpoint.exists()
        and not mountpoint.is_symlink(),
        "backing_absent": not backing.exists() and not backing.is_symlink(),
        "mount_record": mount_record, "loop_record": loop_record,
    }
    result["passed"] = all(result[name] is True for name in (
        "mount_absent", "loops_absent", "mountpoint_absent",
        "backing_absent"))
    _write_exclusive(evidence / "post-unit-cleanup.json", result)
    _require(result["passed"],
             "hosted SELinux private storage survived its primary unit")
    return result


def run_hosted(root):
    root = Path(root).resolve(strict=True)
    _require(root == Path.cwd().absolute() and not Path.cwd().is_symlink(),
             "hosted SELinux repository root must be direct")
    identity = _hosted_identity(root)
    package_inputs.load_lock(root)
    started = time.monotonic()
    work_deadline = started + WORK_DEADLINE_SECONDS
    outer_deadline = started + PRIMARY_RUNTIME_SECONDS
    verify_base._COMMAND_DEADLINE = work_deadline
    evidence = root / EVIDENCE_RELATIVE
    inputs = root / INPUT_RELATIVE
    candidates = root / CANDIDATE_RELATIVE
    _direct_directory(evidence, empty=True)
    _direct_directory(inputs)
    _require(not candidates.exists() and not candidates.is_symlink(),
             "hosted candidate output must start absent")
    result = {
        "schema": 1, "profile": PROFILE, "passed": False,
        "scope": SCOPE, "source_commit": identity["source_commit"],
        "run_id": int(identity["run_id"]),
        "run_attempt": int(identity["run_attempt"]),
        "limits": identity["limits"],
        "base_signature_verified": False,
        "package_input_authenticated": False,
        "build_executed": False, "artifacts_produced": False,
        "candidates_retained": False,
        "private_engine_cleanup_confirmed": False,
        "storage_teardown_confirmed": False, "backing_absent": False,
        "selected": False, "consumable": False,
        "compatibility_verified": False, "os_qualified": False,
        "release_qualified": False,
    }
    storage = None
    engine = None
    environment = None
    primary_error = None
    cleanup_error = None
    try:
        result["mount_namespace"] = verify_base.privatize_mount_namespace(
            evidence)
        result["storage_tools"] = verify_base.host_storage_tool_identities(
            evidence)
        storage = verify_base.create_storage(
            root, evidence, identity["run_id"], identity["run_attempt"],
            profile=STORAGE_PROFILE)
        result["storage"] = {
            "profile": storage["profile"],
            "backing": str(storage["backing"]),
            "backing_identity": storage["backing_identity"],
            "filesystem_uuid": storage["filesystem_uuid"],
            "mountpoint": str(storage["mountpoint"]),
            "loop": str(storage["loop"]),
            "capacity_bytes": storage["capacity_bytes"],
            "ceiling_bytes": verify_base.STORAGE_BYTES,
            "records": storage["records"],
        }
        private_storage, storage_observation = _private_storage_root(storage)
        workspace = private_storage / "workspace"
        workspace.mkdir(mode=0o700)
        setup = build._prepare_private_engine(
            private_storage, storage_observation, workspace)
        engine = build._private_engine_args(
            private_storage, ["/usr/bin/podman"])
        environment = build._host_environment(private_storage)
        intake = private_storage / "intake"
        intake_record = build.consume_selected_archive(
            root, inputs / "candidate.zip",
            build._read_unique_json_file(inputs / "run.json"),
            build._read_unique_json_file(inputs / "artifact.json"), intake)
        result["package_input_authenticated"] = True
        _write_exclusive(evidence / "package-intake.json", intake_record)
        base_record = prepare_authenticated_base(
            root, private_storage, workspace, evidence, setup, engine,
            environment)
        result["base_signature_verified"] = True
        _write_exclusive(evidence / "base-preparation.json", base_record)
        _require(work_deadline - time.monotonic() >= build.HOST_TOTAL_TIMEOUT,
                 "insufficient bounded time for both offline build passes")
        manifest = build.run_two_pass_build(
            root, intake, workspace, private_storage, intake_record)
        result["build_executed"] = True
        result["artifacts_produced"] = True
        _write_exclusive(evidence / "candidate-manifest.json", manifest)
        result["candidate_output"] = publish_candidates(
            workspace, candidates, manifest)
        result["candidates_retained"] = True
    except build.HostCommandFailure as error:
        primary_error = error
        result["failure"] = build.validate_host_command_failure(error.record)
        for name in FAILURE_CLAIMS:
            result[name] = False
    except BaseException as error:
        primary_error = error
        result["failure"] = type(error).__name__ + ": " + str(error)
    finally:
        verify_base._COMMAND_DEADLINE = min(
            outer_deadline - 60,
            time.monotonic() + CLEANUP_DEADLINE_SECONDS)
        if storage is not None:
            if engine is not None and environment is not None:
                try:
                    result["private_engine_cleanup"] = (
                        verify_base.cleanup_private_store(
                            engine, environment,
                            "symbi-headless-selinux-artifact", evidence))
                    result["private_engine_cleanup_confirmed"] = True
                except BaseException as error:
                    cleanup_error = error
                    result["private_engine_cleanup_failure"] = (
                        type(error).__name__ + ": " + str(error))
            try:
                result["storage_teardown"] = verify_base.teardown_storage(
                    storage, evidence,
                    result["private_engine_cleanup_confirmed"])
                result["storage_teardown_confirmed"] = (
                    result["storage_teardown"].get("teardown_confirmed")
                    is True)
                result["backing_absent"] = (
                    not storage["backing"].exists()
                    and not storage["backing"].is_symlink())
            except BaseException as error:
                cleanup_error = cleanup_error or error
                result["storage_teardown_failure"] = (
                    type(error).__name__ + ": " + str(error))
        result["limits_final"] = _limit_observation(identity["cgroup"])
        result["resources"] = _resource_observation(identity["cgroup"])
        result["passed"] = final_gate(result, result["resources"])
        if cleanup_error is not None:
            result["cleanup_failure"] = (
                type(cleanup_error).__name__ + ": " + str(cleanup_error))
        _write_exclusive(evidence / "result.json", result)
    if primary_error is not None:
        raise primary_error
    if cleanup_error is not None:
        raise cleanup_error
    _require(result["passed"], "hosted SELinux artifact gate failed")
    return result


def main(argv=None):
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--post-unit-cleanup", action="store_true")
    arguments = parser.parse_args(argv)
    root = Path.cwd().resolve(strict=True)
    if arguments.post_unit_cleanup:
        post_unit_cleanup(root)
    else:
        run_hosted(root)


if __name__ == "__main__":
    main()
