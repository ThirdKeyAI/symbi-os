"""Authenticate frozen RPMs and prepare a live-only container, entirely offline."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import shutil
import sys

from resolve_packages import require_keyring, require_verified_rpm
from rootfs import configure, stage_efi


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def run(command, timeout=120):
    print("live build:", command[0], flush=True)
    result = subprocess.run(command, stdin=subprocess.DEVNULL,
                            capture_output=True, text=True, timeout=timeout)
    if result.returncode:
        print(result.stdout[-8192:]+result.stderr[-8192:], flush=True)
    result.check_returncode()
    return result


def main():
    if (os.geteuid() != 0 or not Path("/run/.containerenv").exists()
            or sorted(p.name for p in Path("/sys/class/net").iterdir()) != ["lo"]):
        raise SystemExit("Use the offline live-only build container")
    inputs, output = Path("/inputs"), Path("/output")
    lock = json.loads((inputs/"packages.lock.json").read_text())
    trust = json.loads((inputs/"fedora-package-trust.json").read_text())
    key = inputs/"fedora-45-primary.asc"
    if digest(key) != trust["key"]["sha256"]:
        raise ValueError("Fedora public key changed")
    for name in ("keyring", "rpmdb"):
        (output/name).mkdir(mode=0o700)
    rpmkeys = ["rpmkeys", "--define", "_keyring fs", "--define", "_keyringpath /output/keyring",
               "--dbpath", "/output/rpmdb", "--define", "_pkgverify_level all"]
    run(rpmkeys+["--import", str(key)])
    require_keyring(run(rpmkeys+["--list"]).stdout, trust["key"]["fingerprint"])
    packages = []
    for row in lock["packages"]:
        name = row["filename"]
        if Path(name).name != name:
            raise ValueError("Invalid frozen RPM name")
        path = inputs/"rpms"/name
        if (path.is_symlink() or path.stat().st_size != row["bytes"]
                or digest(path) != row["sha256"]):
            raise ValueError("Frozen RPM payload changed")
        result = run(rpmkeys+["--checksig", "--verbose", str(path)])
        require_verified_rpm(result.returncode, result.stdout, trust["key"]["fingerprint"])
        packages.append(str(path))
    run(["dnf5", "--assumeyes", "--disable-plugin=*", "--disablerepo=*",
         "--setopt=install_weak_deps=0", "--setopt=localpkg_gpgcheck=1",
         "--setopt=logdir=/output/dnf-log", "--setopt=cachedir=/output/dnf-cache",
         "install", "--", *packages], 1200)
    if sys.argv[1:] == ["--storage-tools-only"]:
        return
    if sys.argv[1:]:
        raise ValueError("Unexpected live-root preparation options")
    # Populate the system cache on native hardware, before the disposable
    # session has to discover hundreds of MiB of fonts under emulation.
    run(["fc-cache", "--system-only", "--force"], 300)
    if "JetBrainsMono Nerd Font" not in run(["fc-match", "--format=%{family}", "monospace"]).stdout:
        raise ValueError("Live fontconfig does not select the reviewed Nerd Font")
    configure(Path("/"))
    stage_efi(Path("/"), output/"iso")
    # Keep the source policy local to the live environment; the separately
    # embedded original OS retains its exact release/update trust configuration.
    shutil.copyfile(inputs/"install-policy.json", "/etc/containers/policy.json")
    shutil.copyfile(inputs/"interactive-defaults.ks", "/usr/share/symbi/live/interactive-defaults.ks")
    shutil.copyfile(inputs/"installer.py", "/usr/libexec/symbi-live-installer")
    Path("/usr/libexec/symbi-live-installer").chmod(0o755)
    shutil.copyfile(inputs/"installer.policy", "/usr/share/polkit-1/actions/org.symbiont.live.install.policy")
    shutil.copyfile(inputs/"installer.desktop", "/usr/share/applications/symbi-install.desktop")
    shutil.copyfile(inputs/"persistence.py", "/usr/libexec/symbi-persistence")
    Path("/usr/libexec/symbi-persistence").chmod(0o755)
    shutil.copyfile(inputs/"persistence.policy", "/usr/share/polkit-1/actions/org.symbiont.live.persistence.policy")
    shutil.copyfile(inputs/"persistence.desktop", "/usr/share/applications/symbi-persistence.desktop")
    shutil.copyfile(inputs/"usb.py", "/usr/share/symbi/live/usb.py")
    shutil.copyfile(inputs/"welcome.py", "/usr/libexec/symbi-live-welcome")
    Path("/usr/libexec/symbi-live-welcome").chmod(0o755)
    desktop = Path("/usr/libexec/symbi-launch-desktop-services")
    text = desktop.read_text()
    marker = "exec /usr/bin/waybar\n"
    if text.count(marker) != 1:
        raise ValueError("Expected reviewed desktop service launcher")
    desktop.write_text(text.replace(marker, "/usr/libexec/symbi-live-welcome &\n"+marker))
    # Do not expose the upstream liveinst entry point: it accepts update scripts
    # and temporarily disables SELinux. Our fixed launcher does neither.
    for path in (Path("/usr/share/polkit-1/actions/org.fedoraproject.pkexec.liveinst.policy"),
                 Path("/usr/share/applications/liveinst.desktop")):
        path.unlink(missing_ok=True)
    files = list(Path("/usr/lib64").glob("python*/site-packages/pyanaconda/modules/payloads/payload/rpm_ostree/installation.py"))
    if len(files) != 1:
        raise ValueError("Expected one maintained Anaconda bootc integration")
    text = files[0].read_text()
    if digest(files[0]) != "4ec0f7bf8030db24ea4d09696531bc55609787b8f7b571812059d3a0115a7166":
        raise ValueError("Anaconda integration differs from the reviewed signed RPM")
    marker = 'bootc_args = [\n            "install",\n            "to-filesystem",\n'
    if text.count(marker) != 1:
        raise ValueError("Review the selected Anaconda source verification call")
    files[0].write_text(text.replace(marker, marker+'            "--enforce-container-sigpolicy",\n'))
    run(["systemctl", "--root=/", "--no-reload", "enable", "--force", "symbi-live-session.service", "sddm.service"])
    run(["systemctl", "--root=/", "--no-reload", "set-default", "graphical.target"])
    kernels = list(Path("/usr/lib/modules").glob("*/vmlinuz"))
    if len(kernels) != 1:
        raise ValueError("Expected the original single image-owned kernel")
    kernel = kernels[0].parent.name
    run(["dracut", "--force", "--reproducible", "--no-hostonly", "--zstd",
         "--add", "dmsquash-live plymouth", "--kver", kernel, "/output/initramfs.img"], 1200)
    modules = run(["lsinitrd", "-m", "/output/initramfs.img"]).stdout
    if "dmsquash-live" not in modules or "plymouth" not in modules:
        raise ValueError("Live initramfs modules absent")
    (output/"kernel.json").write_text(json.dumps({"version": kernel,
        "sha256": digest(kernels[0]), "initramfs_sha256": digest(output/"initramfs.img")})+"\n")


if __name__ == "__main__":
    main()
