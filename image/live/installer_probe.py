"""Open the real installer without selecting or changing any storage target."""
import os
from pathlib import Path
import signal
import subprocess
import time


def exercise():
    if Path("/sys/class/dmi/id/product_name").read_text().strip() != "Symbi-Live-Smoke":
        raise ValueError("Installer observer is restricted to its disposable VM")
    path = Path("/run/symbi-installer-observation.log")
    checks = {"installer_backend": False, "installer_browser_unprivileged": False,
              "installer_keeps_selinux_enforcing": False}
    with path.open("xb") as log:
        child = subprocess.Popen(["/usr/libexec/symbi-live-installer"], stdout=log, stderr=log,
                                 stdin=subprocess.DEVNULL, start_new_session=True)
        try:
            deadline = time.monotonic()+180
            while time.monotonic() < deadline and child.poll() is None:
                if path.stat().st_size > 1024**2:
                    raise ValueError("Installer startup diagnostic exceeded its bound")
                backend = subprocess.run(["systemctl", "is-active", "webui-cockpit-ws"],
                                         capture_output=True, timeout=10).returncode == 0
                browser = subprocess.run(["runuser", "--user", "symbi-live", "--", "pgrep",
                                          "-u", "1000", "-x", "firefox"],
                                         capture_output=True, timeout=10).returncode == 0
                checks["installer_backend"] = backend and Path("/run/anaconda/anaconda.conf").is_file()
                checks["installer_browser_unprivileged"] = browser
                if checks["installer_backend"] and browser:
                    break
                time.sleep(2)
            checks["installer_keeps_selinux_enforcing"] = subprocess.run(
                ["getenforce"], capture_output=True, text=True, check=True, timeout=10).stdout.strip() == "Enforcing"
        finally:
            if child.poll() is None:
                os.killpg(child.pid, signal.SIGTERM)
                try:
                    child.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    os.killpg(child.pid, signal.SIGKILL)
                    child.wait(timeout=10)
    if not all(checks.values()):
        with path.open("rb") as stream:
            stream.seek(max(0, path.stat().st_size-3000))
            diagnostic = stream.read(3000).decode(errors="replace")
        return checks, diagnostic
    return checks, None
