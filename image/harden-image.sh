#!/usr/bin/env bash
# Build-container only. No package/download changes are guessed before OQ-07.
set -euo pipefail
[[ -e /run/.containerenv || -e /.dockerenv ]] || {
  printf 'Refusing to harden the host; run only inside the image build.\n' >&2
  exit 1
}
source /etc/os-release
[[ $ID == fedora || ( $ID == secureblue && " ${ID_LIKE:-} " == *" fedora "* ) ]] || {
  printf 'Fedora or the selected Fedora-based secureblue family required.\n' >&2
  exit 1
}
# The selected immutable base must include these or a separately pinned RPM
# installation step must be reviewed. No silent network installation fallback.
for executable in Hyprland waybar walker foot bootc; do
  command -v "$executable" >/dev/null
done
for executable in gcc make semodule sesearch python3; do
  command -v "$executable" >/dev/null
done
test -x /usr/bin/matchpathcon
/usr/bin/python3 /tmp/symbi-atomic-update-policy/install.py
rm -rf /tmp/symbi-atomic-update-policy
# The selected base uses run0 and contains neither sudo nor visudo. Do not add
# sudo merely to validate an absent service. When sudo exists, require its real
# syntax checker; inspect any residual policy even when the executable is absent.
if command -v sudo >/dev/null; then
  command -v visudo >/dev/null
  visudo -c
fi
sudo_paths=()
for sudo_path in /etc/sudoers /etc/sudoers.d; do
  [[ ! -e "$sudo_path" && ! -L "$sudo_path" ]] || sudo_paths+=("$sudo_path")
done
if (( ${#sudo_paths[@]} )); then
  if sudo_matches=$(grep -rE '^[^#]*NOPASSWD[[:space:]]*:' "${sudo_paths[@]}"); then
    printf 'Passwordless sudo remains in base configuration:\n%s\n' "$sudo_matches" >&2
    exit 1
  else
    result=$?
    [[ $result == 1 ]] || exit "$result"
  fi
fi
# Removing the manager alone does not disable the compositor plugin API.
# A compositor build with loading disabled and a negative VM test remain gates.
rm -f /usr/bin/hyprpm
for unit in abrtd.service abrt-journal-core.service abrt-oops.service abrt-xorg.service; do
  ln -sfn /dev/null "/etc/systemd/system/$unit"
done
qualification_diagnostic=/usr/libexec/symbi-qualification-source-diagnostic.py
qualification_diagnostic_sha256=1b4a2c137b286b7f166140d7b4bc7b56b19160e93c41e4f7a8e318780fd74c81
[[ -f "$qualification_diagnostic" && ! -L "$qualification_diagnostic" ]] || {
  printf 'Fixed qualification source diagnostic is absent.\n' >&2
  exit 1
}
[[ $(sha256sum < "$qualification_diagnostic") == "$qualification_diagnostic_sha256  -" ]] || {
  printf 'Fixed qualification source diagnostic differs.\n' >&2
  exit 1
}
chmod 0755 /usr/libexec/symbi-seed-config /usr/libexec/symbi-desktop-session "$qualification_diagnostic"
chmod 0644 /etc/profile.d/symbi-privacy.sh
qualification_rule=/usr/lib/udev/rules.d/61-symbi-qualification-source.rules
qualification_rule_sha256=0158d5f15b022e0f7404a82283c0b878e04c79e117437ed3bf20f03e5cc79732
[[ -f "$qualification_rule" && ! -L "$qualification_rule" ]] || {
  printf 'Fixed qualification source-device rule is absent.\n' >&2
  exit 1
}
[[ $(sha256sum < "$qualification_rule") == "$qualification_rule_sha256  -" ]] || {
  printf 'Fixed qualification source-device rule differs.\n' >&2
  exit 1
}
chmod 0644 "$qualification_rule"
