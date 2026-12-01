# HIGHLY EXPERIMENTAL desktop preview

This is the shortest hosted path from the selected generic development OCI to a
downloadable graphical qcow2. It exists for hands-on desktop feedback while the
full appliance and OS qualification work continues.

Preview images built after the branding change use the image-owned Symbiont
Plymouth theme from kernel start through SDDM and select the shipped Symbiont
Tokyo Night wallpaper on the first desktop session. Plymouth does not control
the VM firmware screen before the kernel starts. The retained run documented
below predates those two visual defaults.

Hosted run `46709423228` passed this path at commit
`94a3e050b1240ee1bf469d99d3cc5af72b7f1412` and tree
`00e853ac7c0423d48cb00d2e826013384a18a510`. The no-NIC guest booted once,
the workflow accepted its bound report for active SDDM and Hyprland as UID 1000,
and the guest shut down cleanly before the source-bound qcow2 was retained. The
compact evidence is [retained here](../../docs/security/reports/P0-06-preview/46709423228/README.md).
This one hosted boot makes no qualification claim; every qualification flag
remains false.

The manual `HIGHLY EXPERIMENTAL desktop preview` workflow verifies the selected
artifact's exact ID, API-reported size, SHA-256, producer run/source commit,
embedded manifest and OCI archive. It does not consume
`image/atomic/preflight.lock.json`. The already verified archive then enters the
shared offline bootc installer machinery with an ephemeral CI-only signing key.
That key authenticates the local transfer only and makes no release-signature
claim.

The GitHub metadata response is capped at 1 MiB. The workflow validates its
artifact size, digest, run, source commit and repository before following the
allowlisted signed storage redirect. It never forwards the GitHub token to that
storage host. The ZIP is streamed through an exact lock-derived byte ceiling to
a private partial file, hashed, fsynced and published atomically; overflow,
truncation, timeout, cancellation or hash failure removes partial and final output.

The guest has no virtual NIC. A transient boot fixture creates the locked,
non-administrative `symbi-preview` account at UID 1000, configures SDDM autologin,
and waits only for:

- `sddm.service` to be active; and
- a Hyprland process with all four Linux UID fields equal to 1000. The observer
  requires the exact `/usr/lib/symbi/hyprland/bin/Hyprland` executable when
  `/proc/PID/exe` is readable. If hardened `/proc` hides that link, it accepts only
  the exact `Hyprland` command name after provisioning validates the reviewed
  root-owned launcher symlink and non-writable executable target.

The guest gets twelve minutes to complete and power off. QEMU starts paused while
the producer binds the private QMP socket to the direct child process, completes
the bounded greeting and capability handshake, and then resumes the x86/q35 guest.
On the hosted runner, QEMU exposes `virtio-vga-gl` through the same authenticated,
TCP-disabled Xvfb, SDL and software-GL route already exercised by the graphics
probe. Only the exact X socket and a private Xauthority cookie enter the offline
producer. The copied cookie is removed after the producer attempt. Software
rendering is fixed to llvmpipe with one LP and OpenMP worker; the existing
two-vCPU, 4 GiB producer, no-swap, 64-task and no-NIC limits remain in force.
Success requires the terminal QMP event `SHUTDOWN` with `guest=true` and
`reason=guest-shutdown`, followed by QEMU exit zero. Reset, reboot
(`guest-reset`), panic, watchdog, stop, malformed evidence, premature EOF and exit
without that event all fail closed. The normalized shutdown event is included in
the source-bound receipt. Its surrounding boot phase records a fourteen-minute
host budget. After that proven guest poweroff, the producer compresses the disk as
qcow2, runs `qemu-img check`, records the exact byte length and SHA-256, and
retains it for two days. Success and failure both produce one compact source-bound
receipt. The provisioner and observer can emit one canonical, 4 KiB maximum
failure frame containing only a fixed reporter and reporter-specific code. The
host binds it to the run nonce, selected source, expected input, reporter and
shared-writer hashes, then retains only `state`, `reporter` and `code` from a
closed vocabulary. Missing, empty, malformed and unbound reports remain distinct
fixed states. These frames are debugging hints from the disposable guest, not an
independent trust boundary: a compromised guest can forge them, while the binding
only prevents stale or cross-run attribution. Raw guest and controller logs,
exception text, commands, paths and environment values are not uploaded.
The verifier distinguishes `sddm-not-active`, `hyprland-not-observed`, and
`desktop-not-observed` when neither component is observed. The observable wording
does not claim that a process hidden by `/proc` policy is absent. The historical
`desktop-not-ready` code remains accepted only so retained prior evidence can be
validated.

The installer also retains the weak kernel argument
`systemd.wants=v.service`. This uses the hosted-proven installed-want mechanism
to make the transient verifier enter the final systemd transaction; the verifier
in turn requires the transient provisioner. Those two units exist only while the preview
producer supplies them through firmware. On later user boots the absent weak want
may be logged, while `graphical.target` continues. Do not add or inject another
unit named `v.service` into this disposable image. The persistent preview-only
want is an accepted limitation of this **HIGHLY EXPERIMENTAL** handoff and is not
permitted in a release or qualification artifact.

The outer hosted service uses `UMask=0077`. Worker-readable inputs do not rely on
the service default: the controller inventories direct regular files, verifies
their owner and link count, publishes only those files as `0644`, validates the
exact directory and file modes, and bind-mounts them read-only. Signer, preview,
and later boot inputs use this boundary; output directories and the per-run
Xauthority remain private.
Compact failures map only a fixed allowlist of controller operations to the closed
failure-stage vocabulary and never retain argv, paths, environment values, or log
text.

Both transient units power the guest off if systemd reports a service failure, so
missing credentials and early verifier failures do not consume the full deadline.
The host still requires a bound validated-success frame; a failure-triggered
poweroff cannot satisfy the preview gate. The twelve-minute guest deadline closes
the TCG budget around up to two minutes of provisioning, seven minutes of verifier
service time, report emission, and slow graphical boot.

Every OS, release, signature, security, containment, update, rollback, Landlock
and container qualification flag is false. This path does not check the complete
package or file inventory, portals, Walker, update/rollback, native isolation, or
an independent second boot. It does not change the stricter interactive appliance
or qualification workflows.

After a successful hosted run, download
`highly-experimental-desktop-preview-generic`. Keep the qcow2 and its
`receipt.json` together. A local KVM launch can use:

```sh
LIBGL_ALWAYS_SOFTWARE=1 GALLIUM_DRIVER=llvmpipe \
LP_NUM_THREADS=1 OMP_NUM_THREADS=1 \
qemu-system-x86_64 -machine q35 -enable-kvm -cpu host -m 4096 -smp 4 \
  -drive file=symbi-os-highly-experimental-desktop-preview.qcow2,format=qcow2,if=virtio \
  -device virtio-vga-gl -display sdl,gl=on \
  -device virtio-keyboard-pci -device virtio-tablet-pci \
  -device virtio-rng-pci -net none
```

That command needs local QEMU SDL, OpenGL, virglrenderer and Mesa software-renderer
support. Keep `-net none` for the disposable preview.

Use it only with disposable data and accounts.
