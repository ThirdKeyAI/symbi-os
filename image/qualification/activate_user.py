#!/usr/bin/env python3
"""Activate one prepared user manager through a narrowly bounded PID1 client."""
import grp
import os
from pathlib import Path
import pwd
import stat
import subprocess
import sys


NAME = "symbi-qual"
UID = 10001
STATE = Path("/var/lib/symbi-qualification")
HOME = STATE / "home"
EVIDENCE = STATE / "evidence"
RUNTIME = Path("/run/user/10001")
LINGER_DIRECTORY = Path("/var/lib/systemd/linger")
LINGER = LINGER_DIRECTORY / NAME
SYSTEMCTL = "/usr/bin/systemctl"
COMMAND_ENV = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"}
MAX_COMMAND_OUTPUT = 4096


def require(condition, message):
    if not condition:
        raise ValueError(message)


def _directory(path, uid, gid, mode):
    info = Path(path).lstat()
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == uid and info.st_gid == gid
            and stat.S_IMODE(info.st_mode) == mode,
            "prepared qualification directory is unsafe")


def validate_prepared_state():
    """Revalidate every persistent object before asking PID1 to start anything."""
    require(os.geteuid() == 0 and not Path("/run/.containerenv").exists()
            and Path("/sys/class/dmi/id/product_name").read_text().strip()
            == "Symbi-Hosted-Landlock-Probe",
            "user activation is restricted to the disposable hosted probe")
    user = pwd.getpwnam(NAME)
    group = grp.getgrnam(NAME)
    require(user.pw_uid == UID and user.pw_gid == UID and group.gr_gid == UID
            and user.pw_name == NAME and group.gr_name == NAME and not group.gr_mem
            and user.pw_dir == str(HOME) and user.pw_shell == "/usr/sbin/nologin",
            "prepared qualification identity changed")
    _directory(STATE, 0, 0, 0o755)
    _directory(HOME, UID, UID, 0o700)
    _directory(EVIDENCE, UID, UID, 0o700)
    linger_directory = LINGER_DIRECTORY.lstat()
    require(stat.S_ISDIR(linger_directory.st_mode)
            and linger_directory.st_uid == 0 and linger_directory.st_gid == 0
            and not linger_directory.st_mode & 0o022,
            "qualification linger directory is unsafe")
    linger = LINGER.lstat()
    require(stat.S_ISREG(linger.st_mode) and linger.st_uid == 0 and linger.st_gid == 0
            and linger.st_nlink == 1 and linger.st_size == 0
            and stat.S_IMODE(linger.st_mode) == 0o644,
            "qualification linger marker is unsafe")


def observe_runtime():
    try:
        info = RUNTIME.lstat()
    except FileNotFoundError:
        return None
    return {
        "device": info.st_dev,
        "inode": info.st_ino,
        "mode": info.st_mode,
        "uid": info.st_uid,
        "gid": info.st_gid,
        "links": info.st_nlink,
    }


def validate_runtime(runtime):
    keys = {"device", "inode", "mode", "uid", "gid", "links"}
    require(isinstance(runtime, dict) and set(runtime) == keys
            and all(type(runtime[name]) is int for name in keys)
            and stat.S_ISDIR(runtime["mode"])
            and stat.S_IMODE(runtime["mode"]) == 0o700
            and runtime["uid"] == UID and runtime["gid"] == UID
            and runtime["device"] >= 0 and runtime["inode"] > 0
            and runtime["links"] >= 2,
            "qualification user runtime directory is unsafe")
    return runtime


def _runtime_identity(runtime):
    return tuple(runtime[name] for name in ("device", "inode", "mode", "uid", "gid"))


def _systemctl(arguments, failure, runner, *, timeout):
    command = [SYSTEMCTL, *arguments]
    completed = runner(
        command, stdin=subprocess.DEVNULL, capture_output=True, timeout=timeout,
        env=COMMAND_ENV,
    )
    require(type(completed.returncode) is int
            and isinstance(completed.stdout, bytes)
            and isinstance(completed.stderr, bytes),
            "invalid bounded systemctl result")
    require(len(completed.stdout) <= MAX_COMMAND_OUTPUT
            and len(completed.stderr) <= MAX_COMMAND_OUTPUT,
            "systemctl output exceeded its bound")
    require(completed.returncode == 0, failure)
    return completed


def activate_user_manager(runner=subprocess.run, observe_runtime=None):
    """Start only the fixed runtime and user units, then bind their runtime path."""
    observe = globals()["observe_runtime"] if observe_runtime is None else observe_runtime
    require(observe() is None, "qualification user runtime directory must be absent")
    _systemctl(["start", "user-runtime-dir@10001.service"],
               "qualification user runtime service failed", runner, timeout=30)
    before = validate_runtime(observe())
    _systemctl(["start", "user@10001.service"],
               "qualification user manager failed", runner, timeout=120)
    active = _systemctl(["is-active", "user@10001.service"],
                        "qualification user manager is inactive", runner, timeout=10)
    require(active.stdout == b"active\n" and active.stderr == b"",
            "qualification user manager returned an unexpected state")
    after = validate_runtime(observe())
    require(_runtime_identity(before) == _runtime_identity(after),
            "qualification user runtime directory changed during activation")
    return after


def main():
    require(len(sys.argv) == 1, "user activation accepts no arguments")
    validate_prepared_state()
    activate_user_manager()


if __name__ == "__main__":
    main()
