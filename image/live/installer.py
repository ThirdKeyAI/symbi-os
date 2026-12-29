#!/usr/bin/python3
"""Launch the maintained installer with a fixed local source and live disk exclusion."""
import json
import os
from pathlib import Path
import re
import subprocess
import sys


def media_disk(tree, source):
    """Find one physical parent of the actual mounted boot medium."""
    matches = []
    def visit(node, parent=None):
        if node.get("type") == "disk":
            parent = node
        if node.get("path") == source and parent is not None:
            matches.append(parent)
        for child in node.get("children", []):
            visit(child, parent)
    for node in tree.get("blockdevices", []):
        visit(node)
    if len(matches) != 1:
        raise ValueError("Cannot identify exactly one live-media parent disk")
    name = matches[0].get("name", "")
    if not re.fullmatch(r"(?:sd[a-z]+|vd[a-z]+|nvme[0-9]+n[0-9]+|mmcblk[0-9]+)", name):
        raise ValueError("Unsupported live-media parent disk identity")
    return name


def main():
    if sys.argv[1:]:
        raise SystemExit("The live installer accepts no extra commands or options")
    if os.geteuid() != 0:
        os.execv("/usr/bin/pkexec", ["pkexec", "/usr/libexec/symbi-live-installer"])
    if ("rd.live.image" not in Path("/proc/cmdline").read_text().split()
            or not Path("/run/initramfs/live/InstallOS/source/manifest.json").is_file()):
        raise SystemExit("Boot the Symbi OS live USB before starting its installer")
    os.environ.clear()
    os.environ.update(PATH="/usr/sbin:/usr/bin:/sbin:/bin", HOME="/root", LANG="C.UTF-8")
    def read(command):
        result = subprocess.run(command, capture_output=True, text=True, check=True, timeout=15)
        if len(result.stdout) > 1024*1024:
            raise ValueError("Unexpected device inventory size")
        return result.stdout
    source = read(["findmnt", "--noheadings", "--output", "SOURCE", "--target", "/run/initramfs/live"]).strip()
    source = str(Path(source).resolve(strict=True))
    tree = json.loads(read(["lsblk", "--json", "--output", "NAME,PATH,TYPE"]))
    # Optical media cannot be installation targets; a USB disk must be excluded.
    if not re.fullmatch(r"/dev/sr[0-9]+", source):
        excluded = "ignoredisk --drives="+media_disk(tree, source)+"\n"
    else:
        excluded = ""
    base = Path("/usr/share/symbi/live/interactive-defaults.ks").read_text()
    Path("/usr/share/anaconda/interactive-defaults.ks").write_text(base+excluded)
    # Obtain only the local live user's display variables, never their PATH,
    # Python import paths, command overrides or installer update arguments.
    environment = read(["runuser", "--user", "symbi-live", "--", "env",
                        "XDG_RUNTIME_DIR=/run/user/1000", "systemctl", "--user", "show-environment"])
    display = {}
    for line in environment.splitlines():
        key, separator, value = line.partition("=")
        if separator and key in {"WAYLAND_DISPLAY", "DISPLAY"}:
            if not re.fullmatch(r"[A-Za-z0-9_./:-]{1,128}", value):
                raise ValueError("Unexpected local display identity")
            display[key] = value
    os.environ.update(display)
    os.environ.update(XDG_RUNTIME_DIR="/run/user/1000", XDG_SESSION_TYPE="wayland")
    if Path("/usr/share/cockpit/anaconda-webui").is_dir():
        # The browser remains the unprivileged live user's process. The fixed
        # upstream frontend waits for Anaconda's backend-ready indication.
        environment = dict(os.environ, PKEXEC_UID="1000")
        subprocess.Popen(["/usr/libexec/anaconda/webui-desktop", "-t", "live"],
                         env=environment, start_new_session=True)
    os.execv("/usr/sbin/anaconda", ["anaconda", "--liveinst", "--graphical", "--profile=symbi"])


if __name__ == "__main__":
    main()
