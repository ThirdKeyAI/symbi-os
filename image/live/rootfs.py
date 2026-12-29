"""Live-only configuration; never applied to the embedded installation image."""
from pathlib import Path
import re


GRUB = '''set default=0
set timeout=8
insmod all_video
insmod gfxterm
insmod png
insmod part_gpt
insmod iso9660
search --no-floppy --set=root --label SYMBI_LIVE
if loadfont /boot/grub/fonts/unicode.pf2; then
  terminal_output gfxterm
  background_image /boot/grub/symbi.png
fi
set gfxpayload=keep
set color_normal=light-gray/black
set color_highlight=white/blue
menuentry 'Try Symbi OS — HIGHLY EXPERIMENTAL' {
  linux /boot/vmlinuz root=live:CDLABEL=SYMBI_LIVE rd.live.image rd.live.overlay.overlayfs=1 ro quiet rhgb selinux=1 enforcing=1
  initrd /boot/initramfs.img
}
menuentry 'Try Symbi OS — basic graphics' {
  linux /boot/vmlinuz root=live:CDLABEL=SYMBI_LIVE rd.live.image rd.live.overlay.overlayfs=1 ro quiet rhgb nomodeset selinux=1 enforcing=1
  initrd /boot/initramfs.img
}
menuentry 'Try Symbi OS — boot diagnostics' {
  linux /boot/vmlinuz root=live:CDLABEL=SYMBI_LIVE rd.live.image rd.live.overlay.overlayfs=1 ro selinux=1 enforcing=1 systemd.show_status=1
  initrd /boot/initramfs.img
}
'''

LIVE_SERVICE = '''[Unit]
Description=Prepare the disposable Symbi OS live session
ConditionKernelCommandLine=rd.live.image
Before=display-manager.service sddm.service
After=local-fs.target

[Service]
Type=oneshot
ExecStart=/usr/libexec/symbi-live-session
RemainAfterExit=yes

[Install]
WantedBy=graphical.target
'''

LIVE_SESSION = '''#!/usr/bin/bash
set -euo pipefail
[[ " $(cat /proc/cmdline) " == *" rd.live.image "* ]] || exit 1
[[ -d /run/initramfs/live ]] || exit 1
if ! id symbi-live >/dev/null 2>&1; then
  useradd --uid 1000 --create-home --shell /bin/bash --comment 'Symbi OS Live' symbi-live
  passwd --lock symbi-live
fi
[[ $(id -u symbi-live) == 1000 ]] || exit 1
install -d -m 0755 /etc/sddm.conf.d
cat >/etc/sddm.conf.d/90-symbi-live.conf <<'EOF'
[Autologin]
User=symbi-live
Session=symbi.desktop
Relogin=true
EOF
hostnamectl hostname symbi-os-live
restorecon -RF /home/symbi-live /etc/sddm.conf.d
'''


def brand_os_release(text):
    """Change presentation while keeping base IDs and update identities intact."""
    values = {"NAME": "Symbi OS", "PRETTY_NAME": "Symbi OS — HIGHLY EXPERIMENTAL"}
    for key, value in values.items():
        text, count = re.subn(r"^"+key+r"=.*$", key+'="'+value+'"', text, flags=re.M)
        if count != 1:
            raise ValueError("Ambiguous inherited OS display name")
    return text


def configure(root):
    root = Path(root)
    def write(relative, value, mode=0o644):
        target = root/relative
        target.parent.mkdir(parents=True, exist_ok=True)
        if target.is_symlink():
            raise ValueError("Refusing linked live overlay destination: "+relative)
        target.write_text(value)
        target.chmod(mode)

    # /etc/os-release may deliberately point to /usr/lib/os-release.
    release = root/"usr/lib/os-release"
    write("usr/lib/os-release", brand_os_release(release.read_text()))
    write("etc/hostname", "symbi-os-live\n")
    write("etc/motd", "Symbi OS — HIGHLY EXPERIMENTAL live desktop\n"
          "Based on Fedora and secureblue. Changes are temporary unless saved to an unlocked data volume.\n")
    write("usr/lib/systemd/system/symbi-live-session.service", LIVE_SERVICE)
    write("usr/libexec/symbi-live-session", LIVE_SESSION, 0o755)
    write("usr/share/symbi/live/grub.cfg", GRUB)
    write("etc/anaconda/profile.d/symbi.conf", '''[Profile]
profile_id = symbi

[Profile Detection]
os_id = secureblue

[Bootloader]
efi_dir = fedora

[Storage]
default_scheme = BTRFS
btrfs_compression = zstd:1
''')
    # Narrow live-media exception: its read-only root is SquashFS. Keep every
    # other module restriction and the installed image's original policy.
    modprobe = root/"usr/lib/modprobe.d/secureblue.conf"
    original = modprobe.read_text()
    lines = original.splitlines(keepends=True)
    matches = [line for line in lines if re.match(r"^\s*install\s+squashfs\s+", line)]
    if len(matches) != 1:
        raise ValueError("Expected one inherited SquashFS restriction")
    write("usr/lib/modprobe.d/secureblue.conf", "".join(line for line in lines if line not in matches))
    write("etc/dracut.conf.d/90-symbi-live.conf", '''hostonly="no"
add_dracutmodules+=" dmsquash-live plymouth "
add_drivers+=" squashfs overlay loop virtio_gpu amdgpu "
''')
    # No package/image updater operates on the temporary live root.
    systemd = root/"etc/systemd/system"
    systemd.mkdir(parents=True, exist_ok=True)
    for unit in ("rpm-ostreed-automatic.timer", "bootc-fetch-apply-updates.timer",
                 "update-system.timer", "bootloader-update.service", "cockpit.socket"):
        target = systemd/unit
        if target.exists() or target.is_symlink():
            target.unlink()
        target.symlink_to("/dev/null")


if __name__ == "__main__":
    import os
    if os.geteuid() != 0 or not Path("/run/.containerenv").exists():
        raise SystemExit("Use only the offline live-media build container")
    configure(Path("/"))
