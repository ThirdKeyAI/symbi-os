# HIGHLY EXPERIMENTAL desktop preview

This is the shortest hosted path from the selected generic development OCI to a
downloadable graphical qcow2. It exists for hands-on desktop feedback while the
full appliance and OS qualification work continues.

The manual `HIGHLY EXPERIMENTAL desktop preview` workflow verifies the selected
artifact's exact ID, API-reported size, SHA-256, producer run/source commit,
embedded manifest and OCI archive. It does not consume
`image/atomic/preflight.lock.json`. The already verified archive then enters the
shared offline bootc installer machinery with an ephemeral CI-only signing key.
That key authenticates the local transfer only and makes no release-signature
claim.

The guest has no virtual NIC. A transient boot fixture creates the locked,
non-administrative `symbi-preview` account at UID 1000, configures SDDM autologin,
and waits only for:

- `sddm.service` to be active; and
- the exact `/usr/lib/symbi/hyprland/bin/Hyprland` executable to run with all four
  Linux UID fields equal to 1000.

The guest gets eight minutes to complete and power off. Its surrounding boot
phase keeps a ten-minute cleanup margin. After a successful clean shutdown, the
producer compresses the disk as qcow2, runs `qemu-img check`, records the exact
byte length and SHA-256, and retains it for two days. Success and failure both
produce one compact source-bound receipt. Failure diagnostics are limited to a
fixed stage and exception class; raw guest and controller logs are not uploaded.

Every OS, release, signature, security, containment, update, rollback, Landlock
and container qualification flag is false. This path does not check the complete
package or file inventory, portals, Walker, update/rollback, native isolation, or
an independent second boot. It does not change the stricter interactive appliance
or qualification workflows.

After a successful hosted run, download
`highly-experimental-desktop-preview-generic`. Keep the qcow2 and its
`receipt.json` together. A local KVM launch can use:

```sh
qemu-system-x86_64 -machine q35 -enable-kvm -cpu host -m 4096 -smp 4 \
  -drive file=symbi-os-highly-experimental-desktop-preview.qcow2,format=qcow2,if=virtio \
  -device virtio-vga -device virtio-keyboard-pci -device virtio-tablet-pci \
  -device virtio-rng-pci -net none
```

Use it only with disposable data and accounts.
