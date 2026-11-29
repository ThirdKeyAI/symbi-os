#!/usr/bin/env bash
# Build-container only. The recipe remains unavailable until base compatibility passes.
set -euo pipefail

reject_forbidden_desktop_executables() {
  local absent
  for absent in Hyprland hyprctl waybar walker elephant foot; do
    if command -v "$absent" >/dev/null 2>&1; then
      printf 'Forbidden desktop executable is present: %s\n' "$absent" >&2
      return 1
    fi
  done
}

main() {
  [[ -e /run/.containerenv || -e /.dockerenv ]] || {
    printf 'Refusing to harden the host; run only inside the image build.\n' >&2
    return 1
  }
  source /etc/os-release
  [[ ${ID:-} == secureblue && " ${ID_LIKE:-} " == *" fedora "*
    && ${VERSION_ID:-} == 45
    && ${VARIANT_ID:-} == securecore-main-hardened
    && ${IMAGE_ID:-} == securecore-main-hardened ]] || {
    printf 'The selected Fedora CoreOS securecore family is required.\n' >&2
    return 1
  }
  for executable in bootc python3 rpm semodule sesearch matchpathcon sshd ssh-keygen gcc make; do
    command -v "$executable" >/dev/null
  done
  test -f /usr/share/selinux/devel/Makefile
  reject_forbidden_desktop_executables
  for session_dir in /usr/share/wayland-sessions /usr/share/xsessions; do
    if [[ -e "$session_dir" || -L "$session_dir" ]]; then
      [[ -d "$session_dir" && ! -L "$session_dir" ]]
      session_entry=$(find "$session_dir" -mindepth 1 -maxdepth 1 -print -quit)
      [[ -z "$session_entry" ]]
    fi
  done
  /usr/bin/python3 /tmp/symbi-atomic-update-policy/install.py
  rm -rf /tmp/symbi-atomic-update-policy
  ln -sfn /usr/lib/systemd/system/multi-user.target /etc/systemd/system/default.target
  # The image contains no host private key.  Native activation runs both sshd
  # configuration modes only after Fedora's sshd-keygen.target has generated
  # and activation has validated the complete machine-key set.
  chmod 0644 /etc/ssh/sshd_config.d/00-symbi-headless.conf
  chmod 0644 /usr/lib/systemd/system/sshd.service.d/40-symbi-provisioning.conf
  chmod 0644 /usr/lib/systemd/system/sshd.socket.d/40-symbi-provisioning.conf
  chmod 0644 /usr/lib/systemd/system/sshd@.service.d/40-symbi-provisioning.conf
  chmod 0755 /usr/libexec/symbi-headless-activate
  chmod 0644 /usr/lib/systemd/system/symbi-headless-provision.service
}

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
  main "$@"
fi
