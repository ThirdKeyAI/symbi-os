#!/usr/bin/env bash
# Build-container only. The recipe remains unavailable until base compatibility passes.
set -euo pipefail
[[ -e /run/.containerenv || -e /.dockerenv ]] || {
  printf 'Refusing to harden the host; run only inside the image build.\n' >&2
  exit 1
}
source /etc/os-release
[[ ${ID:-} == secureblue && " ${ID_LIKE:-} " == *" fedora "*
  && ${VERSION_ID:-} == 45
  && ${VARIANT_ID:-} == securecore-main-hardened
  && ${IMAGE_ID:-} == securecore-main-hardened ]] || {
  printf 'The selected Fedora CoreOS securecore family is required.\n' >&2
  exit 1
}
for executable in bootc python3 rpm semodule sesearch matchpathcon sshd gcc make; do
  command -v "$executable" >/dev/null
done
test -f /usr/share/selinux/devel/Makefile
for absent in Hyprland hyprctl waybar walker elephant foot; do
  ! command -v "$absent" >/dev/null
done
test ! -e /usr/share/wayland-sessions
test ! -e /usr/share/xsessions
/usr/bin/python3 /tmp/symbi-atomic-update-policy/install.py
rm -rf /tmp/symbi-atomic-update-policy
ln -sfn /usr/lib/systemd/system/multi-user.target /etc/systemd/system/default.target
sshd -t -f /etc/ssh/sshd_config
chmod 0644 /etc/ssh/sshd_config.d/40-symbi-headless.conf
chmod 0644 /usr/lib/systemd/system/sshd.service.d/40-symbi-provisioning.conf
