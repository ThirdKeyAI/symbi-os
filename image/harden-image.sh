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
for executable in Hyprland waybar walker foot swaybg bootc; do
  command -v "$executable" >/dev/null
done
for executable in gcc make semodule sesearch python3 dracut lsinitrd modinfo plymouth-set-default-theme; do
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
qualification_diagnostic_sha256=e9e3aac553200a1fdfb5af9d5acb978420e145a7c951371800f572db830f6114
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
qualification_rule_sha256=ac586b90886abf9d85348199c99afc395935806babebfa29aaac797463c2139c
[[ -f "$qualification_rule" && ! -L "$qualification_rule" ]] || {
  printf 'Fixed qualification source-device rule is absent.\n' >&2
  exit 1
}
[[ $(sha256sum < "$qualification_rule") == "$qualification_rule_sha256  -" ]] || {
  printf 'Fixed qualification source-device rule differs.\n' >&2
  exit 1
}
chmod 0644 "$qualification_rule"

# Plymouth runs from the deployment's image-owned initramfs. Copy the signed
# base's animation frames into the Symbi-owned directory without replacing an
# RPM-owned file, then rebuild the one embedded kernel explicitly. A generic
# initramfs avoids coupling the installed OS to the hosted builder's hardware.
spinner_assets=/usr/share/plymouth/themes/spinner
symbi_theme=/usr/share/plymouth/themes/symbi
[[ -d "$spinner_assets" && ! -L "$spinner_assets" \
   && -d "$symbi_theme" && ! -L "$symbi_theme" ]] || {
  printf 'Plymouth source or Symbi theme directory is absent or linked.\n' >&2
  exit 1
}
asset_count=0
while IFS= read -r -d '' asset; do
  asset_size=$(stat -c %s -- "$asset")
  (( asset_size > 0 && asset_size <= 1048576 )) || {
    printf 'Plymouth animation asset is empty or oversized: %s\n' "$asset" >&2
    exit 1
  }
  install -o root -g root -m 0644 -- "$asset" "$symbi_theme/${asset##*/}"
  asset_count=$((asset_count + 1))
done < <(
  find "$spinner_assets" -maxdepth 1 -type f -name '*.png' \
    ! -name 'watermark.png' -print0
)
(( asset_count > 0 && asset_count <= 256 )) || {
  printf 'Plymouth animation asset count is outside its bound.\n' >&2
  exit 1
}
plymouth_mark="$symbi_theme/watermark.png"
plymouth_mark_sha256=b765aaf4ee15571068bf91b3baaa23118859f86c6594a878a414ee3162bd67ad
[[ -f "$plymouth_mark" && ! -L "$plymouth_mark" ]] || {
  printf 'Symbi Plymouth mark is absent or linked.\n' >&2
  exit 1
}
[[ $(sha256sum < "$plymouth_mark") == "$plymouth_mark_sha256  -" ]] || {
  printf 'Symbi Plymouth mark differs.\n' >&2
  exit 1
}
[[ $(plymouth-set-default-theme) == symbi ]] || {
  printf 'Symbi is not the selected image-owned Plymouth theme.\n' >&2
  exit 1
}
mapfile -d '' kernel_directories < <(
  find /usr/lib/modules -mindepth 1 -maxdepth 1 -type d -print0
)
(( ${#kernel_directories[@]} == 1 )) || {
  printf 'Expected exactly one image-owned kernel directory.\n' >&2
  exit 1
}
kernel_directory=${kernel_directories[0]}
kernel_version=${kernel_directory##*/}
initramfs="$kernel_directory/initramfs.img"
[[ -f "$kernel_directory/vmlinuz" && ! -L "$kernel_directory/vmlinuz" \
   && -f "$initramfs" && ! -L "$initramfs" ]] || {
  printf 'Image-owned kernel or initramfs is absent or linked.\n' >&2
  exit 1
}
dracut_tmp=/tmp/symbi-dracut
[[ ! -e "$dracut_tmp" && ! -L "$dracut_tmp" ]] || {
  printf 'Private dracut temporary directory already exists.\n' >&2
  exit 1
}
install -o root -g root -m 0700 -d "$dracut_tmp"
/usr/bin/dracut --force --no-hostonly --reproducible \
  --add plymouth \
  --add-drivers virtio_gpu \
  --tmpdir "$dracut_tmp" "$initramfs" "$kernel_version"
rm -rf -- "$dracut_tmp"

# A shutdown splash can use the root filesystem even when early boot lacks the
# renderer. Bind the generic initramfs to the Plymouth module and to the exact
# virtio GPU module closure described by this embedded kernel. Only virtio_gpu
# is requested explicitly above; dracut resolves its DRM dependencies.
if ! /usr/bin/lsinitrd -m "$initramfs" \
  | awk '$1 == "plymouth" { found = 1 } END { exit found ? 0 : 1 }'; then
  printf 'Regenerated initramfs omits the Plymouth dracut module.\n' >&2
  exit 1
fi

declare -A initramfs_modules_checked=()
require_initramfs_kernel_module() {
  local module_name=$1 module_path module_file expected actual dependencies dependency
  [[ -z ${initramfs_modules_checked[$module_name]+present} ]] || return 0
  initramfs_modules_checked[$module_name]=1

  module_path=$(modinfo -k "$kernel_version" -n "$module_name") || {
    printf 'Kernel module metadata is absent: %s\n' "$module_name" >&2
    exit 1
  }
  if [[ $module_path != builtin && $module_path != '(builtin)' ]]; then
    module_file=$(readlink -f -- "$module_path")
    [[ -f "$module_file" && $module_file == "$kernel_directory"/* ]] || {
      printf 'Kernel module resolves outside the embedded kernel: %s\n' \
        "$module_name" >&2
      exit 1
    }
    expected=$(sha256sum < "$module_file")
    actual=$(/usr/bin/lsinitrd --file "${module_file#/}" "$initramfs" | sha256sum)
    [[ $actual == "$expected" ]] || {
      printf 'Regenerated initramfs omits or changes kernel module: %s\n' \
        "$module_name" >&2
      exit 1
    }
  fi

  dependencies=$(modinfo -k "$kernel_version" -F depends "$module_name")
  while IFS= read -r dependency; do
    [[ -z $dependency ]] || require_initramfs_kernel_module "$dependency"
  done < <(tr ',' '\n' <<< "$dependencies")
}
require_initramfs_kernel_module virtio_gpu

require_initramfs_sha256() {
  local path=$1 expected=$2 actual
  actual=$(/usr/bin/lsinitrd --file "$path" "$initramfs" | sha256sum)
  [[ $actual == "$expected  -" ]] || {
    printf 'Regenerated initramfs content differs: %s\n' "$path" >&2
    exit 1
  }
}
require_initramfs_sha256 \
  usr/share/plymouth/themes/symbi/watermark.png "$plymouth_mark_sha256"
require_initramfs_sha256 \
  usr/share/plymouth/themes/symbi/symbi.plymouth \
  08025602b2125518a33ba8ca6603930627db8ca17bf81910799418f3c7a4a559
require_initramfs_sha256 \
  usr/share/plymouth/plymouthd.defaults \
  c6ffc92cb826e9efc90d695281335b54cad4cca30d129bf3e23dfaf12b6b557b
