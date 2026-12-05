"""Provision one locked, disposable UID-1000 desktop-preview account."""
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
HYPRLAND_LINK = "../lib/symbi/hyprland/bin/Hyprland"
SDDM_CONFIGURATION = """# HIGHLY EXPERIMENTAL disposable desktop preview only.
# The locked account has no password, key, or administrative group.
[Autologin]
User=symbi-preview
Session=symbi.desktop
Relogin=true
"""
SYSTEMCTL_OFFLINE = (
    "/usr/bin/systemctl", "--root=/", "--no-reload", "--quiet",
)
SELECT_GRAPHICAL_TARGET_COMMAND = (
    *SYSTEMCTL_OFFLINE, "set-default", "graphical.target",
)
ENABLE_DISPLAY_MANAGER_COMMAND = (
    *SYSTEMCTL_OFFLINE, "enable", "--force", "sddm.service",
)
PREVIEW_UJUST = b'''#!/bin/sh
if [ "$#" -ge 1 ] && [ "$1" = "update-system" ]; then
    printf '%s\n' \\
        'Symbi OS HIGHLY EXPERIMENTAL desktop preview updates are unavailable.' \\
        'Download a newer preview image to update.'
    exit 0
fi
exec /usr/bin/ujust "$@"
'''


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


def run(command):
    result = subprocess.run(
        command, stdin=subprocess.DEVNULL, capture_output=True, text=True,
        timeout=30, env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C.UTF-8"},
    )
    if len(result.stdout.encode()) > 64 * 1024 or len(result.stderr.encode()) > 64 * 1024:
        raise ValueError("Preview provisioning output exceeded its bound")
    result.check_returncode()


def validate_hyprland_launcher(root=Path("/"), *, expected_uid=0, expected_gid=0):
    """Require the reviewed launcher and a root-owned executable target."""
    if (type(expected_uid) is not int or expected_uid < 0
            or type(expected_gid) is not int or expected_gid < 0):
        raise ValueError("Invalid Hyprland launcher owner")
    root = Path(root)
    launcher = root / "usr/bin/Hyprland"
    target = root / "usr/lib/symbi/hyprland/bin/Hyprland"
    launcher_info = launcher.lstat()
    target_info = target.lstat()
    link = os.readlink(launcher)
    candidate = (launcher.parent / link).resolve(strict=True)
    if (not stat.S_ISLNK(launcher_info.st_mode) or launcher_info.st_nlink != 1
            or launcher_info.st_uid != expected_uid
            or launcher_info.st_gid != expected_gid
            or link != HYPRLAND_LINK or Path(link).is_absolute()
            or candidate != target.resolve(strict=True)
            or not stat.S_ISREG(target_info.st_mode)
            or target.is_symlink() or target_info.st_uid != expected_uid
            or target_info.st_gid != expected_gid or target_info.st_mode & 0o022
            or target_info.st_mode & 0o111 != 0o111):
        raise ValueError("Hyprland launcher binding changed")
    return True


def install_preview_ujust(root=Path("/")):
    """Shadow only the inherited preview updater; preserve every other recipe."""
    target = Path(root) / "usr/local/bin/ujust"
    target.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    with target.open("xb") as stream:
        stream.write(PREVIEW_UJUST)
    target.chmod(0o755)
    return target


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
        expected_path, Path(__file__), writer_path, "provisioner")
    code = "provision-input"
    try:
        info = expected_path.lstat()
        if (not stat.S_ISREG(info.st_mode) or expected_path.is_symlink()
                or info.st_uid != 0 or info.st_nlink != 1
                or not 0 < info.st_size <= 128 * 1024):
            raise ValueError("Invalid desktop-preview invocation binding")
        expected = unique_json(expected_path.read_bytes())
        if (not re.fullmatch(r"[0-9a-f]{32}", expected.get("nonce", ""))
                or expected.get("username") != USERNAME
                or not isinstance(expected.get("source_binding"), dict)
                or expected.get("sddm_config_sha256") != hashlib.sha256(
                    SDDM_CONFIGURATION.encode()).hexdigest()):
            raise ValueError("Incomplete desktop-preview invocation binding")
        for path in (
            Path("/usr/bin/sddm"), Path("/usr/lib/systemd/system/sddm.service"),
            Path("/usr/share/wayland-sessions/symbi.desktop"),
        ):
            if not path.is_file():
                raise ValueError("Required preview desktop entry is absent")
        validate_hyprland_launcher()
        code = "network-policy"
        if sorted(path.name for path in Path("/sys/class/net").iterdir()) != ["lo"]:
            raise ValueError("Desktop-preview guest gained a network device")
        code = "provision-account"
        try:
            pwd.getpwnam(USERNAME)
        except KeyError:
            pass
        else:
            raise ValueError("Desktop-preview account already exists")
        if any(entry.pw_uid == 1000 for entry in pwd.getpwall()):
            raise ValueError("UID 1000 is already allocated")
        run([
            "/usr/sbin/useradd", "--uid", "1000", "--user-group", "--create-home",
            "--shell", "/bin/bash", "--comment",
            "HIGHLY EXPERIMENTAL desktop preview", USERNAME,
        ])
        run(["/usr/sbin/usermod", "--lock", USERNAME])
        install_preview_ujust()
        code = "sddm-policy"
        autologin = Path("/etc/sddm.conf.d/90-symbi-desktop-preview.conf")
        autologin.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
        with autologin.open("x") as stream:
            stream.write(SDDM_CONFIGURATION)
        autologin.chmod(0o644)
        run(SELECT_GRAPHICAL_TARGET_COMMAND)
        run(ENABLE_DISPLAY_MANAGER_COMMAND)
        state = {
            "schema": 1, "nonce": expected["nonce"],
            "source_binding": expected["source_binding"],
            "expected_sha256": digest(expected_path),
            "autologin_sha256": digest(autologin),
            "uid": 1000, "account_locked": True,
            "hyprland_launcher_validated": True,
            "preview_ujust_sha256": hashlib.sha256(PREVIEW_UJUST).hexdigest(),
        }
        target = Path("/run/symbi-preview-provision.json")
        target.write_text(json.dumps(state, sort_keys=True) + "\n")
        target.chmod(0o600)
    except Exception:
        if code not in reporter.FAILURE_CODES["provisioner"]:
            code = "unexpected"
        try:
            reporter.emit_failure(binding, code, time.monotonic() + 15)
        except Exception:
            pass
        raise


if __name__ == "__main__":
    main()
