"""Observe only SDDM and the exact UID-1000 Hyprland process."""
import grp
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import pwd
import re
import stat
import subprocess
import sys
import time


USERNAME = "symbi-preview"
PREVIEW_UJUST = b'''#!/bin/sh
if [ "$#" -ge 1 ] && [ "$1" = "update-system" ]; then
    printf '%s\n' \\
        'Symbi OS HIGHLY EXPERIMENTAL desktop preview updates are unavailable.' \\
        'Download a newer preview image to update.'
    exit 0
fi
exec /usr/bin/ujust "$@"
'''
EXPECTED_HYPRLAND = "/usr/lib/symbi/hyprland/bin/Hyprland"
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


def process_is_hyprland(entry):
    """Observe one exact-UID process, with a bounded hardened-/proc fallback."""
    entry = Path(entry)
    try:
        status = (entry / "status").read_text()
        if len(status.encode()) > 64 * 1024:
            return False
        line = next(item for item in status.splitlines() if item.startswith("Uid:"))
        uids = tuple(int(value) for value in line.split()[1:])
    except (FileNotFoundError, PermissionError, ProcessLookupError,
            StopIteration, ValueError, OSError):
        return False
    if uids != (1000, 1000, 1000, 1000):
        return False
    try:
        return os.readlink(entry / "exe") == EXPECTED_HYPRLAND
    except PermissionError:
        try:
            # Linux comm is TASK_COMM_LEN-bounded and read with a trailing newline.
            return (entry / "comm").read_bytes() == b"Hyprland\n"
        except (FileNotFoundError, PermissionError, ProcessLookupError, OSError):
            return False
    except (FileNotFoundError, ProcessLookupError, OSError):
        return False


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
            if process_is_hyprland(entry):
                observed.append(int(entry.name))
    finally:
        os.seteuid(0)
    return sorted(set(observed))


def readiness_failure_code(sddm_active, pids):
    """Map the final desktop observation to one closed diagnostic code."""
    if type(sddm_active) is not bool or not isinstance(pids, list):
        raise ValueError("Invalid desktop-preview readiness observation")
    if not sddm_active and not pids:
        return "desktop-not-observed"
    if not sddm_active:
        return "sddm-not-active"
    if not pids:
        return "hyprland-not-observed"
    return None


def preview_ujust_is_exact(path=Path("/usr/local/bin/ujust"), *,
                           expected_uid=0, expected_gid=0):
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
    except (OSError, ValueError):
        return False
    try:
        before = os.fstat(descriptor)
        payload = os.read(descriptor, len(PREVIEW_UJUST) + 1)
        after = os.fstat(descriptor)
        before_identity = (
            before.st_dev, before.st_ino, before.st_mode, before.st_nlink,
            before.st_uid, before.st_gid, before.st_size,
        )
        after_identity = (
            after.st_dev, after.st_ino, after.st_mode, after.st_nlink,
            after.st_uid, after.st_gid, after.st_size,
        )
        return (
            before_identity == after_identity
            and stat.S_ISREG(before.st_mode) and before.st_nlink == 1
            and before.st_uid == expected_uid and before.st_gid == expected_gid
            and stat.S_IMODE(before.st_mode) == 0o755
            and before.st_size == len(PREVIEW_UJUST) and payload == PREVIEW_UJUST
        )
    finally:
        os.close(descriptor)


def _load_reporter(path):
    spec = importlib.util.spec_from_file_location("symbi_preview_guest_report", path)
    if spec is None or spec.loader is None:
        raise ValueError("Desktop-preview report writer is unavailable")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def main():
    expected_path = Path(sys.argv[1]) if len(sys.argv) == 3 else Path("/")
    writer_path = Path(sys.argv[2]) if len(sys.argv) == 3 else Path("/")
    product = Path("/sys/class/dmi/id/product_name").read_text().strip()
    if (os.geteuid() != 0 or product != "Symbi-Desktop-Preview"
            or Path("/run/.containerenv").exists() or len(sys.argv) != 3):
        raise SystemExit("Use only the offline disposable desktop-preview guest")
    reporter = _load_reporter(writer_path)
    binding = reporter.load_binding(
        expected_path, Path(__file__), writer_path, "verifier")
    code = "provision-input"
    attempted_report = False
    try:
        info = expected_path.lstat()
        if (not stat.S_ISREG(info.st_mode) or expected_path.is_symlink()
                or info.st_uid != 0 or info.st_nlink != 1
                or not 0 < info.st_size <= 128 * 1024):
            raise ValueError("Invalid desktop-preview invocation binding")
        expected = unique_json(expected_path.read_bytes())
        if (not re.fullmatch(r"[0-9a-f]{32}", expected.get("nonce", ""))
                or expected.get("username") != USERNAME
                or not isinstance(expected.get("source_binding"), dict)):
            raise ValueError("Incomplete desktop-preview invocation binding")
        state_path = Path("/run/symbi-preview-provision.json")
        state_info = state_path.lstat()
        if (not stat.S_ISREG(state_info.st_mode) or state_path.is_symlink()
                or state_info.st_uid != 0 or state_info.st_nlink != 1
                or stat.S_IMODE(state_info.st_mode) != 0o600
                or not 0 < state_info.st_size <= 128 * 1024):
            raise ValueError("Missing desktop-preview provisioning receipt")
        state = unique_json(state_path.read_bytes())
        if (state != {
                "schema": 1, "nonce": expected["nonce"],
                "source_binding": expected["source_binding"],
                "expected_sha256": digest(expected_path),
                "autologin_sha256": expected["sddm_config_sha256"],
                "uid": 1000, "account_locked": True,
                "hyprland_launcher_validated": True,
                "preview_ujust_sha256": hashlib.sha256(PREVIEW_UJUST).hexdigest(),
        }):
            raise ValueError("Desktop-preview provisioning receipt changed")
        code = "desktop-not-observed"
        deadline = time.monotonic() + 360
        pids = []
        sddm_active = False
        while time.monotonic() < deadline:
            sddm_active = run(
                ["/usr/bin/systemctl", "is-active", "sddm.service"], check=False,
            ).returncode == 0
            pids = hyprland_pids()
            code = readiness_failure_code(sddm_active, pids) or "desktop-not-observed"
            if sddm_active and pids:
                break
            time.sleep(2)
        code = readiness_failure_code(sddm_active, pids)
        if code is not None:
            raise TimeoutError("SDDM and UID-1000 Hyprland did not become active")
        code = "account-policy"
        if not preview_ujust_is_exact():
            raise ValueError("Desktop-preview update command changed")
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
            raise ValueError(
                "Desktop-preview account is not locked and non-administrative")
        code = "sddm-policy"
        autologin = Path("/etc/sddm.conf.d/90-symbi-desktop-preview.conf")
        if digest(autologin) != expected.get("sddm_config_sha256"):
            raise ValueError("Desktop-preview SDDM configuration changed")
        code = "network-policy"
        network_interfaces = sorted(
            path.name for path in Path("/sys/class/net").iterdir())
        if network_interfaces != ["lo"]:
            raise ValueError("Desktop-preview guest gained a network device")
        report = reporter.frame(binding, "success", {
            "preview_passed": True, "guest_booted": True,
            "sddm_active": True, "hyprland_uid_1000": True,
            "network_interfaces": network_interfaces,
            "fixture_user": fixture_user, "hyprland_pids": pids,
            "qualification": QUALIFICATION, "scope": SCOPE,
        })
        attempted_report = True
        reporter.write_frame(report, time.monotonic() + 15)
    except Exception:
        if not attempted_report:
            if code not in reporter.FAILURE_CODES["verifier"]:
                code = "unexpected"
            try:
                reporter.emit_failure(binding, code, time.monotonic() + 15)
            except Exception:
                pass
        raise


if __name__ == "__main__":
    main()
