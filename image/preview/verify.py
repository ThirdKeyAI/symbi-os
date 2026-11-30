"""Observe only SDDM and the exact UID-1000 Hyprland process."""
import errno
import grp
import hashlib
import json
import os
from pathlib import Path
import pwd
import re
import select
import stat
import subprocess
import sys
import time


USERNAME = "symbi-preview"
EXPECTED_HYPRLAND = "/usr/lib/symbi/hyprland/bin/Hyprland"
CHANNEL = Path("/dev/virtio-ports/org.symbi.preview")
SCOPE = (
    "HIGHLY EXPERIMENTAL offline desktop preview; no release, signature, "
    "security, containment, update, rollback, Landlock or container qualification"
)
QUALIFICATION = {
    "os_qualified": False, "release_qualified": False,
    "signature_qualified": False, "security_qualified": False,
    "containment_qualified": False, "update_qualified": False,
    "rollback_qualified": False, "landlock_qualified": False,
    "container_qualified": False,
}


def digest(path):
    with Path(path).open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def unique_json(raw):
    def unique(pairs):
        value = {}
        for key, item in pairs:
            if key in value:
                raise ValueError("Duplicate JSON key")
            value[key] = item
        return value
    value = json.loads(raw, object_pairs_hook=unique)
    if not isinstance(value, dict):
        raise ValueError("Expected one JSON object")
    return value


def run(command, *, check=True, timeout=5):
    result = subprocess.run(
        command, stdin=subprocess.DEVNULL, capture_output=True, text=True,
        timeout=timeout, env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C.UTF-8"},
    )
    if len(result.stdout.encode()) > 64 * 1024 or len(result.stderr.encode()) > 64 * 1024:
        raise ValueError("Desktop-preview observation exceeded its output bound")
    if check:
        result.check_returncode()
    return result


def hyprland_pids():
    observed = []
    if os.geteuid() != 0:
        raise ValueError("Desktop-preview process observation must start as root")
    # Hardened /proc policies allow the fixture user to inspect its own processes.
    # Retain the saved root identity only long enough to restore it after the scan.
    os.seteuid(1000)
    try:
        for entry in Path("/proc").iterdir():
            if not entry.name.isdecimal():
                continue
            try:
                status = (entry / "status").read_text()
                line = next(
                    item for item in status.splitlines() if item.startswith("Uid:")
                )
                uids = tuple(int(value) for value in line.split()[1:])
                executable = os.readlink(entry / "exe")
            except (FileNotFoundError, PermissionError, ProcessLookupError,
                    StopIteration, ValueError):
                continue
            if (uids == (1000, 1000, 1000, 1000)
                    and executable == EXPECTED_HYPRLAND):
                observed.append(int(entry.name))
    finally:
        os.seteuid(0)
    return sorted(set(observed))


def write_report(raw, deadline):
    if not 0 < len(raw) <= 64 * 1024:
        raise ValueError("Desktop-preview report is empty or oversized")
    channel = os.fspath(CHANNEL)
    info = os.lstat(channel)
    if stat.S_ISLNK(info.st_mode):
        target = os.readlink(channel)
        match = re.fullmatch(r"\.\./(vport[0-9]+p[0-9]+)", target)
        if match is None:
            raise ValueError("Preview report channel link changed")
        channel = os.fspath(Path("/dev") / match.group(1))
    elif not stat.S_ISCHR(info.st_mode):
        raise ValueError("Preview report channel is not a character device")
    descriptor = os.open(
        channel, os.O_WRONLY | os.O_NONBLOCK | os.O_CLOEXEC | os.O_NOFOLLOW,
    )
    try:
        if not stat.S_ISCHR(os.fstat(descriptor).st_mode):
            raise ValueError("Preview report descriptor changed")
        poller = select.poll()
        poller.register(descriptor, select.POLLOUT | select.POLLERR | select.POLLHUP)
        written = 0
        while written < len(raw):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("Preview report write timed out")
            events = poller.poll(max(1, int(remaining * 1000)))
            if not events or any(mask & (select.POLLERR | select.POLLHUP) for _, mask in events):
                raise ValueError("Preview report channel closed")
            try:
                count = os.write(descriptor, raw[written:])
            except BlockingIOError as error:
                if error.errno in {errno.EAGAIN, errno.EWOULDBLOCK}:
                    continue
                raise
            if count <= 0:
                raise ValueError("Preview report write made no progress")
            written += count
    finally:
        os.close(descriptor)


def main():
    expected_path = Path(sys.argv[1]) if len(sys.argv) == 2 else Path("/")
    product = Path("/sys/class/dmi/id/product_name").read_text().strip()
    if (os.geteuid() != 0 or product != "Symbi-Desktop-Preview"
            or Path("/run/.containerenv").exists() or len(sys.argv) != 2):
        raise SystemExit("Use only the offline disposable desktop-preview guest")
    info = expected_path.lstat()
    if (not stat.S_ISREG(info.st_mode) or expected_path.is_symlink()
            or info.st_uid != 0 or not 0 < info.st_size <= 128 * 1024):
        raise ValueError("Invalid desktop-preview invocation binding")
    expected = unique_json(expected_path.read_bytes())
    if (not re.fullmatch(r"[0-9a-f]{32}", expected.get("nonce", ""))
            or expected.get("username") != USERNAME
            or not isinstance(expected.get("source_binding"), dict)):
        raise ValueError("Incomplete desktop-preview invocation binding")
    state_path = Path("/run/symbi-preview-provision.json")
    state_info = state_path.lstat()
    if (not stat.S_ISREG(state_info.st_mode) or state_path.is_symlink()
            or state_info.st_uid != 0 or stat.S_IMODE(state_info.st_mode) != 0o600
            or not 0 < state_info.st_size <= 128 * 1024):
        raise ValueError("Missing desktop-preview provisioning receipt")
    state = unique_json(state_path.read_bytes())
    if (state != {
            "schema": 1, "nonce": expected["nonce"],
            "source_binding": expected["source_binding"],
            "expected_sha256": digest(expected_path),
            "autologin_sha256": expected["sddm_config_sha256"],
            "uid": 1000, "account_locked": True,
    }):
        raise ValueError("Desktop-preview provisioning receipt changed")
    deadline = time.monotonic() + 360
    pids = []
    sddm_active = False
    while time.monotonic() < deadline:
        sddm_active = run(
            ["/usr/bin/systemctl", "is-active", "sddm.service"], check=False,
        ).returncode == 0
        pids = hyprland_pids()
        if sddm_active and pids:
            break
        time.sleep(2)
    if not sddm_active or not pids:
        raise TimeoutError("SDDM and UID-1000 Hyprland did not become active")
    account = pwd.getpwnam(USERNAME)
    fixture_group = grp.getgrnam(USERNAME)
    wheel = grp.getgrnam("wheel")
    group_ids = os.getgrouplist(USERNAME, account.pw_gid)
    password = run(["/usr/bin/passwd", "-S", USERNAME]).stdout.split()
    ssh = Path(account.pw_dir) / ".ssh"
    fixture_user = {
        "name": USERNAME, "uid": account.pw_uid,
        "password_locked": len(password) >= 2 and password[1] in {"L", "LK"},
        "non_admin": wheel.gr_gid not in group_ids and USERNAME not in wheel.gr_mem,
        "authorized_keys_absent": not ssh.exists() and not ssh.is_symlink(),
    }
    if (account.pw_uid != 1000 or account.pw_gid != fixture_group.gr_gid
            or fixture_group.gr_mem or fixture_user != {
                "name": USERNAME, "uid": 1000, "password_locked": True,
                "non_admin": True, "authorized_keys_absent": True,
            }):
        raise ValueError("Desktop-preview account is not locked and non-administrative")
    autologin = Path("/etc/sddm.conf.d/90-symbi-desktop-preview.conf")
    if digest(autologin) != expected.get("sddm_config_sha256"):
        raise ValueError("Desktop-preview SDDM configuration changed")
    report = {
        "schema": 1, "nonce": expected["nonce"],
        "source_binding": expected["source_binding"],
        "probe_sha256": digest(Path(__file__)),
        "expected_sha256": digest(expected_path),
        "preview_passed": True, "guest_booted": True,
        "sddm_active": True, "hyprland_uid_1000": True,
        "network_interfaces": sorted(path.name for path in Path("/sys/class/net").iterdir()),
        "fixture_user": fixture_user, "hyprland_pids": pids,
        "qualification": QUALIFICATION, "scope": SCOPE,
    }
    if report["network_interfaces"] != ["lo"]:
        raise ValueError("Desktop-preview guest gained a network device")
    raw = (json.dumps(report, sort_keys=True) + "\n").encode()
    write_report(raw, time.monotonic() + 15)


if __name__ == "__main__":
    main()
