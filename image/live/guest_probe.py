"""Transient disposable-VM observer; this file is not installed in live media."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import time


def main():
    if Path("/sys/class/dmi/id/product_name").read_text().strip() != "Symbi-Live-Smoke":
        raise SystemExit("Use only the disposable live-media VM")
    expected = json.loads(Path(sys.argv[1]).read_text())
    result = {"schema": 1, "nonce": expected["nonce"], "passed": False,
              "source_commit": expected["source_commit"], "checks": {}}
    def read(command):
        return subprocess.run(command, check=True, capture_output=True,
                              text=True, timeout=15).stdout.strip()
    checks = result["checks"]
    try:
        deadline = time.monotonic()+300
        while time.monotonic() < deadline:
            active = subprocess.run(["systemctl", "is-active", "sddm"], capture_output=True).returncode == 0
            # The hardened /proc mount deliberately hides other principals.
            # Observe the live user's processes with that same identity.
            pids = subprocess.run(["runuser", "--user", "symbi-live", "--",
                                   "pgrep", "-u", "1000", "-x", "Hyprland"],
                                  capture_output=True, timeout=10).stdout.split()
            if active and pids:
                break
            time.sleep(2)
        checks["hyprland"] = bool(active and pids)
        checks["uefi"] = Path("/sys/firmware/efi").is_dir()
        checks["selinux_enforcing"] = read(["getenforce"]) == "Enforcing"
        checks["live_boot"] = "rd.live.image" in Path("/proc/cmdline").read_text().split()
        checks["no_internal_disk_mount"] = not any("/dev/vda" in line for line in Path("/proc/self/mountinfo").read_text().splitlines())
        checks["kitty_font"] = "JetBrainsMono" in read(["fc-match", "--format=%{family}", "JetBrainsMono Nerd Font"])
        checks["desktop_settings"] = all((Path("/home/symbi-live/.config")/name).is_file()
                                        for name in ("kitty/kitty.conf", "hypr/bindings.lua"))
        checks["source_manifest"] = hashlib.sha256(Path(
            "/run/initramfs/live/InstallOS/source/manifest.json").read_bytes()).hexdigest() == expected["image_digest"].split(":")[1]
        checks["branding"] = 'NAME="Symbi OS"' in Path("/usr/lib/os-release").read_text()
        if all(checks.values()) and expected.get("installer_interface") is True:
            credentials = Path(sys.argv[1]).parent
            spec = importlib.util.spec_from_file_location("installer_probe", credentials/"symbi-live-installer.py")
            probe = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(probe)
            observed, diagnostic = probe.exercise()
            checks.update(observed)
            if diagnostic:
                result["installer_diagnostic"] = diagnostic
        if all(checks.values()) and expected.get("persistence_phase") in {"first", "second"}:
            credentials = Path(sys.argv[1]).parent
            spec = importlib.util.spec_from_file_location("persistence_probe", credentials/"symbi-live-persistence.py")
            probe = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(probe)
            checks.update(probe.exercise(credentials, expected["persistence_phase"]))
        result["passed"] = all(checks.values())
    except Exception as error:
        result["failure"] = type(error).__name__+": "+str(error)
    if not result["passed"]:
        diagnostic = subprocess.run(["journalctl", "-b", "--no-pager", "-n", "35",
                                     "-u", "symbi-live-session", "-u", "sddm"],
                                    capture_output=True, text=True, timeout=15)
        result["desktop_diagnostic"] = diagnostic.stdout[-2500:]
    raw = (json.dumps(result)+"\n").encode()
    if len(raw) > 8192:
        raise ValueError("Live probe output exceeds bound")
    channel = Path("/dev/virtio-ports/org.symbi.live").resolve(strict=True)
    descriptor = os.open(channel, os.O_WRONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    try:
        if os.write(descriptor, raw) != len(raw):
            raise ValueError("Incomplete live probe frame")
    finally:
        os.close(descriptor)
    time.sleep(10)
    if not result["passed"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
