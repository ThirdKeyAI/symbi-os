#!/usr/bin/bash
# Runs only inside the offline hosted live-media builder with private /output.
set -euo pipefail
[[ -e /run/.containerenv && $(id -u) == 0 && $# == 0 ]] || exit 1
[[ -f /output/squashfs.img && -f /output/initramfs.img ]] || exit 1
iso=/output/iso
mkdir -p "$iso/boot/grub" "$iso/EFI/BOOT" "$iso/EFI/fedora" "$iso/LiveOS"
mkdir -p "$iso/boot/grub/fonts"
font=/usr/share/grub/unicode.pf2
[[ -f $font ]] || font=/boot/grub2/fonts/unicode.pf2
cp -- "$font" "$iso/boot/grub/fonts/unicode.pf2"
cp /usr/share/backgrounds/symbi-os/symbiont-tokyo-night.png "$iso/boot/grub/symbi.png"
mapfile -t kernels < <(find /usr/lib/modules -mindepth 2 -maxdepth 2 -type f -name vmlinuz)
[[ ${#kernels[@]} == 1 ]] || exit 1
cp -- "${kernels[0]}" "$iso/boot/vmlinuz"
cp -- /output/initramfs.img "$iso/boot/initramfs.img"
mv -- /output/squashfs.img "$iso/LiveOS/squashfs.img"
cp /usr/share/symbi/live/grub.cfg "$iso/boot/grub/grub.cfg"
efi=/boot/efi/EFI/fedora
for name in shimx64.efi grubx64.efi mmx64.efi; do
  [[ -f "$efi/$name" && ! -L "$efi/$name" ]] || exit 1
  cp -- "$efi/$name" "$iso/EFI/BOOT/$name"
done
cp "$efi/shimx64.efi" "$iso/EFI/BOOT/BOOTX64.EFI"
cp /usr/share/symbi/live/grub.cfg "$iso/EFI/BOOT/grub.cfg"
cp /usr/share/symbi/live/grub.cfg "$iso/EFI/fedora/grub.cfg"
grub2-mkimage -O i386-pc-eltorito -d /usr/lib/grub/i386-pc \
  -o "$iso/boot/eltorito.img" -p /boot/grub biosdisk iso9660 normal \
  configfile search search_label part_gpt all_video linux gfxterm font png gzio
truncate -s 32M /output/efiboot.img
mkfs.fat -n SYMBI_EFI /output/efiboot.img
mcopy -i /output/efiboot.img -s "$iso/EFI" ::/
xorriso -as mkisofs -R -J -joliet-long -V SYMBI_LIVE -iso-level 3 \
  -partition_offset 16 -appended_part_as_gpt \
  -append_partition 2 C12A7328-F81F-11D2-BA4B-00A0C93EC93B /output/efiboot.img \
  -iso_mbr_part_type EBD0A0A2-B9E5-4433-87C0-68B6B72699C7 \
  -c boot.cat --boot-catalog-hide -b boot/eltorito.img \
  -no-emul-boot -boot-load-size 4 -boot-info-table --grub2-boot-info \
  --grub2-mbr /usr/lib/grub/i386-pc/boot_hybrid.img \
  -eltorito-alt-boot -e --interval:appended_partition_2:all:: -no-emul-boot \
  -o /output/symbi-os-experimental-live.iso "$iso"
xorriso -indev /output/symbi-os-experimental-live.iso -report_el_torito plain
