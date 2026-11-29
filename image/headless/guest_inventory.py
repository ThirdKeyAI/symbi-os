#!/usr/bin/env python3
"""Inventory one authenticated headless base without changing or networking it."""
import base64
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import selectors
import shlex
import signal
import stat
import subprocess
import sys
import tempfile
import time


LIMITS = {"memory.max": "536870912", "memory.swap.max": "0",
          "cpu.max": "50000 100000", "pids.max": "64"}
MAX_COMMAND = 256 * 1024
MAX_PACKAGES = 10000
MAX_SESSION_ENTRIES = 128
CAPABILITY_FIELDS = ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb")
COMMAND_ENV = {"PATH": "/usr/sbin:/usr/bin", "LANG": "C.UTF-8",
               "LC_ALL": "C.UTF-8", "NO_COLOR": "1"}


def unique_json(data):
    def pairs(rows):
        value = {}
        for key, item in rows:
            if key in value:
                raise ValueError("duplicate JSON key: " + key)
            value[key] = item
        return value
    return json.loads(data, object_pairs_hook=pairs)


def sha256(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def file_identity(name, executable=False, maximum=1024**3, direct=False):
    path = Path(name)
    if not path.is_absolute():
        return {"present": False}
    if direct:
        try:
            direct_info = path.lstat()
        except FileNotFoundError:
            return {"present": False}
        if path.is_symlink() or not stat.S_ISREG(direct_info.st_mode):
            return {"present": True, "usable": False}
    elif not path.exists():
        return {"present": False}
    resolved = path.resolve(strict=True)
    if direct and resolved != path:
        return {"present": True, "usable": False}
    info = direct_info if direct else resolved.stat()
    if (not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= maximum
            or executable and not os.access(path, os.X_OK)):
        return {"present": True, "usable": False}
    return {"present": True, "usable": True, "path": str(path),
            "resolved": str(resolved), "bytes": info.st_size,
            "sha256": sha256(resolved), "mode": stat.S_IMODE(info.st_mode)}


def forbidden_session_entries(names):
    """List direct session entries and unsafe contracted directory roots."""
    findings = []
    for name in names:
        path = Path(name)
        try:
            info = path.lstat()
        except FileNotFoundError:
            continue
        except OSError:
            findings.append(name)
            continue
        if not stat.S_ISDIR(info.st_mode):
            findings.append(name)
            continue
        try:
            with os.scandir(path) as entries:
                for entry in entries:
                    findings.append(str(path / entry.name))
                    if len(findings) > MAX_SESSION_ENTRIES:
                        raise ValueError("desktop session inventory exceeds bound")
        except OSError:
            findings.append(name)
    return sorted(set(findings))


def settings(path):
    if path.is_symlink() or not path.is_file() or path.stat().st_size > 65536:
        raise ValueError("invalid bounded configuration: " + str(path))
    result = {}
    for raw in path.read_text().splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        key, separator, value = line.partition("=")
        tokens = shlex.split(value, comments=True) if separator else []
        if not separator or key in result or len(tokens) != 1:
            raise ValueError("ambiguous configuration: " + str(path))
        result[key] = tokens[0]
    return result


def _kill_group(process):
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired as error:
        raise ValueError("guest command process group did not terminate") from error


def run(command, timeout=30, maximum=MAX_COMMAND):
    """Concurrently stream both outputs and kill the group at the first bound."""
    if (not isinstance(command, list) or not command
            or any(type(item) is not str or not item for item in command)
            or type(timeout) is not int or not 0 < timeout <= 180
            or type(maximum) is not int or not 0 < maximum <= 6 * 1024**2):
        raise ValueError("invalid guest command contract")
    started = time.monotonic()
    with tempfile.TemporaryFile("w+b") as stdout_file, \
            tempfile.TemporaryFile("w+b") as stderr_file:
        process = subprocess.Popen(command, stdin=subprocess.DEVNULL,
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                   env=COMMAND_ENV, start_new_session=True,
                                   close_fds=True)
        streams = {process.stdout: (stdout_file, "stdout"),
                   process.stderr: (stderr_file, "stderr")}
        counts = {"stdout": 0, "stderr": 0}
        selector = selectors.DefaultSelector()
        failure = None
        deadline = started + timeout
        try:
            for stream in streams:
                os.set_blocking(stream.fileno(), False)
                selector.register(stream, selectors.EVENT_READ)
            while selector.get_map():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    failure = "timeout"
                    _kill_group(process)
                    break
                for key, _ in selector.select(min(remaining, 0.25)):
                    stream = key.fileobj
                    destination, label = streams[stream]
                    try:
                        chunk = os.read(stream.fileno(), 65536)
                    except BlockingIOError:
                        continue
                    if not chunk:
                        selector.unregister(stream)
                        stream.close()
                        continue
                    available = maximum - counts[label]
                    if len(chunk) > available:
                        if available:
                            destination.write(chunk[:available])
                            counts[label] += available
                        failure = label + "-limit"
                        _kill_group(process)
                        break
                    destination.write(chunk)
                    counts[label] += len(chunk)
                if failure is not None:
                    break
        except BaseException:
            if process.poll() is None:
                _kill_group(process)
            raise
        finally:
            selector.close()
            for stream in streams:
                if not stream.closed:
                    stream.close()
        if process.poll() is None:
            try:
                process.wait(timeout=max(0.1, deadline - time.monotonic()))
            except subprocess.TimeoutExpired:
                failure = failure or "timeout"
                _kill_group(process)
        stdout_file.seek(0)
        stderr_file.seek(0)
        stdout_bytes = stdout_file.read()
        stderr_bytes = stderr_file.read()
    if failure is not None:
        diagnostic = {"command": command, "failure": failure,
                      "stdout_base64": base64.b64encode(stdout_bytes).decode("ascii"),
                      "stderr_base64": base64.b64encode(stderr_bytes).decode("ascii")}
        print(json.dumps(diagnostic, sort_keys=True), file=sys.stderr, flush=True)
        raise ValueError("guest command failed its " + failure + " bound: "
                         + json.dumps(command))
    stdout = stdout_bytes.decode("utf-8", errors="strict")
    stderr = stderr_bytes.decode("utf-8", errors="strict")
    return {"command": command, "exit_code": process.returncode,
            "stdout": stdout, "stderr": stderr,
            "duration_ms": int((time.monotonic() - started) * 1000)}


def require_contract(value):
    expected = {"schema", "profile", "platform", "os_release", "required_tools",
                "build_only_tools", "build_only_paths", "bootc", "selinux",
                "forbidden_desktop", "ssh_host_private_key_glob"}
    if (not isinstance(value, dict) or set(value) != expected or value.get("schema") != 1
            or value.get("profile") != "headless"
            or value.get("platform") != {"os": "linux", "architecture": "amd64"}):
        raise ValueError("unexpected headless base contract")
    paths = (value["required_tools"] + value["build_only_tools"]
             + value["build_only_paths"])
    if (not all(type(name) is str and name.startswith("/") and ".." not in Path(name).parts
                for name in paths)):
        raise ValueError("contract paths must be absolute")
    return value


def package_inventory():
    command = ["/usr/bin/rpm", "-qa", "--qf",
               "%{NAME}\t%{EPOCHNUM}\t%{VERSION}\t%{RELEASE}\t%{ARCH}\\n"]
    observed = run(command, 90, 5 * 1024**2)
    if observed["exit_code"] != 0:
        raise ValueError("complete RPM inventory failed")
    rows = observed["stdout"].splitlines()
    if (not 0 < len(rows) <= MAX_PACKAGES or len(rows) != len(set(rows))
            or any(len(row.encode()) > 4096 or len(row.split("\t")) != 5 for row in rows)):
        raise ValueError("malformed or unbounded RPM inventory")
    rows = sorted(rows)
    canonical = ("\n".join(rows) + "\n").encode()
    if len(canonical) > 4 * 1024**2:
        raise ValueError("RPM inventory exceeded evidence bound")
    return {"count": len(rows), "sha256": hashlib.sha256(canonical).hexdigest(),
            "entries": rows, "command": command,
            "duration_ms": observed["duration_ms"]}


def main():
    if (os.geteuid() != 10001 or os.getegid() != 10001
            or not Path("/run/.containerenv").exists()):
        raise SystemExit("Use the unprivileged hosted headless inventory container")
    if len(sys.argv) != 2:
        raise SystemExit("Expected one mounted base contract")
    contract_path = Path(sys.argv[1])
    if (contract_path.is_symlink() or not contract_path.is_file()
            or not 0 < contract_path.stat().st_size <= 32768):
        raise ValueError("invalid mounted base contract")
    contract = require_contract(unique_json(contract_path.read_text()))
    group = Path("/sys/fs/cgroup") / Path(
        Path("/proc/self/cgroup").read_text().strip().split("::", 1)[1]).relative_to("/")
    limits = {name: (group / name).read_text().strip() for name in LIMITS}
    status = dict(row.split(":", 1) for row in Path("/proc/self/status").read_text().splitlines()
                  if ":" in row)
    capabilities = {name: status[name].strip() for name in CAPABILITY_FIELDS}
    isolation = {"uid": os.geteuid(), "gid": os.getegid(),
                 "groups": sorted(os.getgroups()),
                 "limits": limits, "capabilities": capabilities,
                 "no_new_privileges": status["NoNewPrivs"].strip(),
                 "root_readonly": bool(os.statvfs("/").f_flag & os.ST_RDONLY),
                 "interfaces": sorted(path.name for path in Path("/sys/class/net").iterdir())}
    if (limits != LIMITS or isolation["groups"] not in ([], [10001])
            or any(value != "0" * 16 for value in capabilities.values())
            or isolation["no_new_privileges"] != "1" or not isolation["root_readonly"]
            or isolation["interfaces"] != ["lo"]):
        raise ValueError("headless inventory isolation changed: "
                         + json.dumps(isolation, sort_keys=True, separators=(",", ":")))

    blockers = []
    machine = platform.machine()
    observed_platform = {"os": "linux" if sys.platform.startswith("linux") else sys.platform,
                         "architecture": "amd64" if machine == "x86_64" else machine}
    if observed_platform != contract["platform"]:
        blockers.append("platform")
    release = platform.freedesktop_os_release()
    expected_release = contract["os_release"]
    for name in ("ID", "VERSION_ID", "VARIANT_ID", "IMAGE_ID"):
        if release.get(name) != expected_release[name]:
            blockers.append("os-release:" + name)
    if not set(expected_release["ID_LIKE_contains"]).issubset(
            set(release.get("ID_LIKE", "").split())):
        blockers.append("os-release:ID_LIKE")

    tools = {name: file_identity(name, executable=True)
             for name in contract["required_tools"] + contract["build_only_tools"]}
    paths = {name: file_identity(name) for name in contract["build_only_paths"]}
    for name, identity in {**tools, **paths}.items():
        if identity.get("usable") is not True:
            blockers.append("required-input:" + name)

    bootc = {"commands": []}
    if tools["/usr/bin/bootc"].get("usable") is True:
        commands = (["/usr/bin/bootc", "--version"],
                    ["/usr/bin/bootc", "install", "print-configuration"],
                    ["/usr/bin/bootc", "install", "print-configuration", "--all"],
                    ["/usr/bin/bootc", "install", "to-disk", "--help"],
                    ["/usr/bin/bootc", "container", "lint", "--help"])
        for index, command in enumerate(commands):
            observed = run(list(command), 30)
            if index in (1, 2) and observed["exit_code"] == 0:
                unique_json(observed["stdout"])
                observed["stdout_json_unique"] = True
            bootc["commands"].append(observed)
        if any(item["exit_code"] != 0 for item in bootc["commands"]):
            blockers.append("bootc-command")
        help_text = bootc["commands"][3]["stdout"]
        bootc["install_options"] = sorted(set(re.findall(r"--[a-z][a-z0-9-]*", help_text)))
        if not set(contract["bootc"]["install_options"]).issubset(bootc["install_options"]):
            blockers.append("bootc-install-options")
    else:
        bootc["install_options"] = []

    target = Path(contract["bootc"]["target_path"])
    default_candidates = [Path("/etc/systemd/system/default.target"),
                          Path("/usr/lib/systemd/system/default.target")]
    default = next((path for path in default_candidates if path.exists() or path.is_symlink()), None)
    target_identity = file_identity(str(target))
    default_resolved = str(default.resolve(strict=True)) if default else None
    target_result = {"target": target_identity,
                     "default_path": str(default) if default else None,
                     "default_resolved": default_resolved,
                     "default_target": contract["bootc"]["default_target"] if default else None}
    if (target_identity.get("usable") is not True
            or default_resolved != target_identity.get("resolved")):
        blockers.append("default-target")

    selinux_contract = contract["selinux"]
    selinux_config = settings(Path(selinux_contract["config_path"]))
    if any(selinux_config.get(key) != value for key, value in selinux_contract["config"].items()):
        blockers.append("selinux-config")
    policy_paths = sorted(Path("/").glob(selinux_contract["policy_glob"].removeprefix("/")))
    policies = [file_identity(str(path), maximum=128 * 1024**2, direct=True)
                for path in policy_paths]
    if len(policies) != 1 or policies[0].get("usable") is not True:
        blockers.append("selinux-policy")
    context = run(["/usr/sbin/matchpathcon", "-n", "/usr/bin/bootc"], 30)
    fields = context["stdout"].strip().split(":") if context["exit_code"] == 0 else []
    if len(fields) < 3 or fields[2] != selinux_contract["bootc_exec_type"]:
        blockers.append("bootc-selinux-type")

    forbidden = contract["forbidden_desktop"]
    executables = sorted(str(Path(directory) / name) for directory in forbidden["search_directories"]
                         for name in forbidden["executable_names"]
                         if (Path(directory) / name).exists())
    sessions = forbidden_session_entries(forbidden["session_directories"])
    if executables:
        blockers.append("desktop-executables")
    if sessions:
        blockers.append("desktop-sessions")
    host_files = sorted(str(path) for path in Path("/").glob(
        contract["ssh_host_private_key_glob"].removeprefix("/")) if not path.name.endswith(".pub"))
    if host_files:
        blockers.append("ssh-host-private-keys")

    packages = package_inventory()
    final = {name: (group / name).read_text().strip()
             for name in ("memory.peak", "memory.events", "cpu.stat")}
    events = dict(line.split() for line in final["memory.events"].splitlines())
    if any(events.get(name) != "0" for name in ("oom", "oom_kill", "oom_group_kill")):
        raise ValueError("headless inventory encountered OOM pressure")
    report = {"schema": 1, "profile": "headless", "platform": observed_platform,
              "os_release": release, "isolation": isolation, "tools": tools,
              "build_only_paths": paths, "bootc": bootc, "default_target": target_result,
              "selinux": {"config": selinux_config, "policies": policies,
                          "bootc_context": context},
              "forbidden_desktop": {"executables": executables, "session_directories": sessions},
              "ssh_host_private_keys": host_files, "rpm_inventory": packages,
              "compatibility_blockers": sorted(set(blockers)),
              "contract_satisfied": not blockers, "resource_final": final,
              "os_qualified": False,
              "scope": "Read-only exact-base compatibility inventory; no build, boot, image or release qualification"}
    encoded = json.dumps(report, sort_keys=True)
    if len(encoded.encode()) > 6 * 1024**2:
        raise ValueError("headless inventory report exceeded evidence bound")
    print(encoded)


if __name__ == "__main__":
    main()
