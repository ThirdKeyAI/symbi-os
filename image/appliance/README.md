# HIGHLY EXPERIMENTAL interactive appliance

This manual hosted producer prepares an **unsigned, HIGHLY EXPERIMENTAL, short-lived**
qcow2 so a human can evaluate the current graphical development image. It is not a
release image, a security-qualified OS, or a safe place for real data or accounts.

Candidates built after the branding change carry an image-owned Symbiont
Plymouth theme and Tokyo Night wallpaper. The bootc kernel-argument drop-in
enables the graphical splash while leaving the fixture serial console present,
and the image build verifies that its regenerated initramfs contains the exact
brand mark. The appliance installer also repeats those splash arguments and
requests early `virtio_gpu` loading for its virtual display. Plymouth begins with
the kernel; hardware or VM firmware shown
before that point remains outside this appliance.

The selected generic target is image run `46728112092` at
`81d099c4183228ebfcb39427d8a86cc9c629c41d`, artifact `15533213663`. Its
retained preparation, package inventory, and reviewed image summary are in the
repository. The combined image
lock also preserves the NVIDIA entry. Atomic preflight run `46755891276` passed at
exact source head `64c217d634475a3caa8a994c7b667af181110d12` and binds selected branded
image run `46728112092`, artifact `15533213663`, and manifest
`sha256:4e3908707f74959f4d06e6057c4593ee08d47448b08f9d2d9949d4568ae444e6`.
Its reviewed evidence artifact `15544863840` has SHA-256
`0f7329952549a52bbc9ebe771a6a1af0311b38667a7aed7df3357a22262056c5`.
That preflight satisfies the protected interactive-appliance workflow's exact
intake gate before capacity checks and download. The standalone `desktop-preview`
workflow remains independent of this selector. The read-only preflight did not
install, boot, update or roll back the image. Installation, boot, update,
rollback, signature, Landlock, containment, OS and release claims all remain
false. Hosted appliance runtime, independent reboot and a successful current
build remain outstanding.

No downloadable appliance has passed validation yet. Hosted run `46167625881` at
source commit `42db24b80ac04741fdced8dbce38e72ef45c7962` timed out while selecting the
graphical target and retained only bounded failure artifact `15272582324`
(`sha256:196e758ee3708a3cf88561470d6ce51caf5aca7371b64307b0849052b7a1984a`).
It published no qcow2. Its all-false receipt records zero swap and zero OOM kills
and confirms that cleanup removed every incomplete public output.

Hosted run `46171450135` at source commit
`c75f6ff00acd48d4c7fa1e622b9922d64320eedd` failed closed in the producer after
29 minutes 45 seconds and retained bounded failure artifact `15275305675`
(`sha256:058812eb90c73dbf0b7c7de362d55e3208b031c042f4b35613191112c290f11c`).
It published no qcow2 and every qualification claim remained false. The outer
unit used zero swap and systemd classified it as an ordinary process exit, not an
outer OOM kill. Its reported peak was exactly one 4 KiB page above the 5 GiB
limit. That accounting value alone is not an OOM determination: two earlier runs
reported the same one-page difference, and run `46167625881` retained zero inner
OOM, OOM-kill, and OOM-group-kill counters. Run `46171450135` retained no child
resource receipt, and the old path did not distinguish a missing, unreadable, or
invalid child result from a receipt rejected by its strict 4 GiB peak check.
Inner or descendant OOM behavior in this run therefore remains indeterminate.

Hosted run `46181581789` at source commit
`3682a0662ef26f9074ed206f4e07ea64dfd139de` reached a terminal outer-unit failure
after 42 minutes 45 seconds, but the wrapper could not retain its exact systemd and
cgroup record. It removed every uploadable appliance output, published no qcow2, and
produced no evidence artifact. That run supports neither an OOM nor a no-OOM conclusion.
The current wrapper classifies capture failures with a fixed enum. After a terminal
failure, it may retain one result-only receipt only after stop/reset reports the unit
absent and the expected cgroup path is gone. That receipt states
`systemd_evidence_available=false`, the bounded `capture_failure` reason, and
`oom_status=unknown`.

The producer consumes the exact retained generic OCI selected by
`image/desktop-images.lock.json`; the OCI bytes remain read-only and unchanged. The
controller requires at least 60 GiB free after preparation, then installs a separate
24 GiB disk with
`graphical.target`, then supplies two
provisioning units and their scripts through QEMU firmware credentials for that boot
only. Nothing adds those units or scripts to the production image or to the retained
disk.

Before any download, the workflow invokes the same retained-preflight validator as
the controller and requires a preflight selected by the current strict lock. It also
requires the 60 GiB controller floor plus the exact 4,430,184,332-byte retained ZIP
and a 1 GiB preparation margin after a matching preflight is selected. The nine
workflow steps have hard limits of 5, 1, 2, 20, 20, 215, 10, 10, and 30 minutes:
313 minutes total inside a 360-minute job, leaving 47
minutes of outer margin. The download's 30-second metadata and 900-second archive caps leave
4.5 minutes in its 20-minute step for hashing and wrapper work. The 20-minute
prepare step contains a 15-minute unit, and the
215-minute controller step contains a 200-minute unit. Its nested command maxima
total 168 minutes, leaving 32 minutes for controller work and cleanup. The wrapper
waits at most 202 minutes, leaving 13 minutes in the step before the evidence upload,
final public validation, and download upload.

The fixture creates `symbi-test` only on the appliance disk. The account is locked,
has no password, SSH key, or `wheel` membership, and enters `symbi.desktop` through a
clearly labelled SDDM autologin drop-in. The guest must observe SDDM, Hyprland,
Waybar, the Hyprland portal payload, and the complete first-login seed. Walker must
also be launched through a 512 MiB, zero-swap, one-CPU, 64-task transient user unit,
observed as `/usr/bin/walker`, receive an exact successful `systemctl stop`, and be
absent after that stop within fixed deadlines. QEMU supplies one binary systemd
credential whose exact drop-in starts the two fixture units only for the first boot.
The installer writes no fixture `systemd.wants` kernel argument, so provisioning
does not stage an `rpm-ostree` deployment to remove one. Persistent default-target
and display-manager selection uses client-side unit-file
operations only: `systemctl --root=/ --no-reload --quiet set-default
graphical.target` and `systemctl --root=/ --no-reload --quiet enable --force
sddm.service`. This boot already selects the graphical target through its bootc
kernel argument, and the ephemeral verifier unit directly wants and follows SDDM,
so no live-manager reload is required. Verification requires exact root-owned
aliases from `/etc/systemd/system` to the corresponding direct, root-owned,
non-writable regular units under `/usr/lib/systemd/system`. Symlinked or writable
directory ancestors, relative or chained aliases, broken links, vendor-unit
symlinks, and same-basename shadows are rejected. The guest then proves that
the exact root-owned drop-in is loaded from
`/run/systemd/generator.early/graphical.target.d/symbi-appliance.conf`, that no
other loaded drop-in names either fixture unit, and that no fixture unit, target
link, target drop-in, or credential was written to a persistent systemd or
credential-store root. The five provisioning
command deadlines total 60 seconds. Local work has a 30-second reserve and the
120-second unit deadline retains another 30-second margin. Provisioning, the
420-second verifier, 180 seconds of boot and success-only shutdown work, and a
480-second controller margin close exactly inside the first boot's 1,200-second deadline.
The verifier's monotonic application budget is 400 seconds: 260 for the graphical
session and portal, 55 for the exact fixed-command inventory, 70 for Walker's
launch and cleanup lifecycle, and 15 for local validation and report emission.
Every verifier subprocess has an explicit deadline clamped to that outer budget,
both graphical polls have finite attempt counts, and the unit retains 20 seconds
of service margin. Only the verifier unit's successful completion requests poweroff.
A verifier failure or timeout leaves QEMU running until the host rejects it at the
1,200-second controller deadline, including when the report channel received every
byte before a final deadline failure. The provisioner retains its prompt failure
poweroff; the verifier requires the provisioner to have succeeded, so that path
cannot produce a valid report. The verifier's separate 15-second stop bound and
successful shutdown are counted once in the 180-second orchestration allocation.

The producer compresses the provisioned disk with qcow2 compressed clusters. A
second isolated container mounts those exact bytes read-only, creates a fresh
overlay, boots with a virtio display plus QEMU USB keyboard and pointer, and
requires a nonblank QMP screenshot. That screenshot proves display output during an independent boot;
the first-boot guest report separately proves the graphical desktop components and
session. Hashes before and after that boot must match. Both hosted boots use
TCG multi-thread execution with an explicit two-CPU, one-socket, two-core topology
and have no NIC. The provisioning boot exposes only one virtio disk and leaves
firmware boot selection implicit. The independent reboot assigns boot index one
to its only virtio disk and uses QEMU's strict boot selection, so a missing or
unbootable retained disk fails instead of falling through to another firmware
device. Each container has an exact 4 GiB
memory limit, zero swap, two CPUs,
and 64 tasks. The exact 5 GiB outer transient unit leaves 1 GiB for
the controller and container monitor while preserving a hard zero-swap boundary.
This generic virtio/TCG gate does not exercise physical NVIDIA hardware.
Only then does `manifest.json` bind the source commit and Git tree, retained OCI
artifact, installed disk, qcow2 hash, retained screenshot, two-day expiry, and
offline launch command. The qcow2, manifest, and screenshot share the success-only
two-day download artifact. A separate seven-day evidence artifact keeps the exact
source-bound `reboot-result.json`, `manifest.json`, and `display.ppm` alongside the
bounded producer, reboot, controller, and outer-systemd records. The controller
accepts only that fixed success inventory, preserves the screenshot's 4 MiB limit,
and enforces a 32 MiB aggregate ceiling before enabling upload. The outer producer
runs in a named retained oneshot. Its numeric terminal status and resource facts are
captured while the unit is still loaded and synced to the evidence filesystem. The
wrapper then stops and resets the unit, requires both `LoadState=not-found` and the
expected control-group path to be gone, and validates the final evidence inventory
and contents only after no unit descendant can still write them. A failed full
capture, cleanup, swap, local outer-unit OOM, or final validation removes all prior
evidence and public output. The only capture-failure artifact is the result-only
terminal-failure receipt described below; it makes no outer-unit systemd or cgroup
claim and no OOM claim.
A failed run can retain exactly one all-false receipt plus the fixed-field systemd
record. When the appliance controller produced a receipt, the wrapper removes every
other output and validates that source-bound inner receipt. When the outer unit
started, reached a terminal failure, and produced a valid systemd record but no inner
evidence path, the wrapper can instead create a content-free outer receipt with a
fixed stage, failed-command class, cleanup result, and
`inner_evidence_available=false`.
If that terminal failure cannot be fully captured because systemd has already
cleared `ControlGroup`, the wrapper may preserve the sanitized inner controller
receipt only after consuming its exact source-bound, one-use cleanup receipt. The
result-only record is marked `systemd_evidence_available=false`,
`capture_failure=control-group-empty`, and `oom_status=unknown`; bounded child
resource, diagnostic, result-state, and container-status fields remain diagnostic
only. It contains no raw log, systemd record, qcow2, screenshot, or no-OOM claim.
The wrapper still requires successful stop/reset and confirmed absence of the unit
and expected cgroup before upload. A missing or invalid cleanup receipt, or any other
retainable capture-failure reason, deletes every inner, staging, public, and marker
output and retains only the content-free unknown-status outer receipt.
Failures before the unit starts or reaches an observed terminal failure, and any
failed cleanup or evidence validation, produce no
`interactive-appliance-evidence` artifact; their workflow logs remain available. An
explicitly mismatched control-group path is not eligible for this fallback because
absence of the expected path would not prove that the observed path is gone.
Immediately before the successful download upload,
a separate validator accepts only the qcow2, manifest, and screenshot, rehashes all
three, and cross-checks them against the seven-day evidence. The retained evidence
inventory is separately bounded and scanned for credential-like markers. Guest
checks prove that the fixture credentials and provisioning files are absent from
their enumerated persistent paths; compressed qcow2 bytes are not treated as a
searchable filesystem. The manifest expiry comes from the hosted workflow clock rather
than its own contents. A mismatch at this later check blocks the download. The
bounded evidence may already have uploaded and remains a record of the earlier
controller result; it is not proof that the rejected public bytes were delivered.
After the two-day artifact expires, the longer-lived evidence can still establish
what the independent reboot observed, but it cannot rehash the absent qcow2 bytes.

Exact-head run `46202937297` at `6bb26428f928968160b9c95ef85fdc2faaa45f47`
failed in the appliance producer and retained only an all-false, content-free outer
receipt because systemd had already cleared `ControlGroup`. It published no qcow2
and made no boot, systemd, cgroup, OOM, OS, signature, or release claim. The current
diagnostic change preserves the sanitized inner result for that one capture reason
only when the exact cleanup receipt is consumed and final unit/cgroup absence is
proven.

Exact-head run `46307941383` at
`ca0bcc33d3c1ef2a8dc62c4a4a4d1e8cda0eacd3` failed before the named producer
created its child result. Its retained all-false receipt records container exit 1,
`OOMKilled=false`, both child results missing, and complete local cleanup. Because
the outer unit's control group had already disappeared, outer OOM status remains
unknown. It published no qcow2. A missing child result must therefore remain
diagnosable without retaining the child's traceback. The producer now writes one
exclusive, 4 KiB-bounded marker for failures in the identity, cgroup-path, resource,
process, mount, network, or source-input checks. The marker contains only a fixed
phase and exception class. The controller binds that untrusted observation to its
exact source record and may retain it only after inspecting the named container and
proving the first remove-and-absence cleanup. Unsafe, malformed, or unbounded markers,
failed container inspection, and failed cleanup retain no such diagnostic.
An identity mismatch may intentionally leave no marker: the marker writer requires
the output directory to be owned by the producer's observed effective identity, so
an unexpected identity cannot write through the expected producer-owned output.
The controller then retains only the fixed missing-child state and its independently
observed container and cleanup receipts.

The diagnostic retry keeps the 5 GiB outer limit, 4 GiB child limits, and zero-swap
policy unchanged. Failure evidence assigns each child result one fixed state:
missing, unreadable, invalid schema, rejected resource receipt, accepted receipt,
or the exact one-page peak case. That last state is diagnostic only; successful
receipts still reject every peak above 4 GiB. Before resetting the outer unit, the
wrapper captures the exact bounded `cgroup.events` bytes before and after the
`memory.events` and `memory.events.local` reads. Both cgroup snapshots must be
identical, empty, and unfrozen. Hierarchical memory events may diagnose a child OOM,
but any local outer-unit OOM counter remains non-uploadable.
Before its existing explicit container removal and absence check, the controller
requires the named producer container to be exited and retains only its numeric
`State.ExitCode` and boolean `State.OOMKilled`. The diagnostic receipt is written
only after the first successful producer remove-and-absence check; the outer
controller repeats that cleanup before the unit can finish. Any failed full capture
removes all existing evidence; only the result-only fallback described above may
replace it. Any validation, cleanup, or absence-check failure removes the evidence
and cannot authorize an upload. Only after every outer cleanup completes does the
controller mint a source-bound, one-use cleanup receipt; the wrapper consumes it
before adopting inner evidence. A missing or malformed receipt blocks adoption of a
pre-existing inner receipt. The full-capture outer fallback remains limited to a terminal failed unit
that created no inner evidence path and whose wrapper-level capture and cleanup both
succeed. When the observed capture failure is an empty `ControlGroup`, a valid
source-bound cleanup receipt permits only the sanitized result-only inner diagnostic
described above; missing or invalid receipt bytes fall back to the content-free
unknown-status receipt. Other capture-unavailable fallbacks discard every existing
inner, staging, and public byte. Raw inspect output, logs, systemd records, and
arbitrary paths are not retained. The cleanup probe distinguishes unavailable, empty,
expected and mismatched control-group results. Any parsed nonempty path other than
the exact unit path blocks fallback even when terminal failure was already observed;
an explicit control-group mismatch remains artifact-free.

## Download and inspect a successful run

Use only a successful run of the `HIGHLY EXPERIMENTAL interactive appliance`
workflow at the reviewed commit. The success artifact expires after two days. The
manifest is unsigned, so its hashes check the downloaded files for internal
consistency; they do not turn the appliance into a signed or qualified image.
Inspect the run's `headSha`, conclusion, and workflow name before downloading:

```console
gh run view RUN_ID --repo ThirdKeyAI/symbi-os \
  --json status,conclusion,headSha,workflowName,url
gh run download RUN_ID --repo ThirdKeyAI/symbi-os \
  --name highly-experimental-interactive-appliance-generic \
  --dir symbi-appliance
cd symbi-appliance
```

The directory must contain `manifest.json`, `display.ppm`, and
`symbi-os-highly-experimental-generic.qcow2`. Validate the expiry, fixed safety
claims, screenshot, qcow2 size, and qcow2 hash before the first boot:

```console
python3 - <<'PY'
from datetime import datetime, timezone
from hashlib import file_digest
import json
from pathlib import Path

def require(condition, message):
    if not condition:
        raise SystemExit("validation failed: " + message)

manifest = json.loads(Path("manifest.json").read_text())
require(manifest["schema"] == 1, "unexpected manifest schema")
require(manifest["highly_experimental"] is True, "experimental marker missing")
require(manifest["passed"] is True, "appliance run did not pass")
require(manifest["signed"] is False, "unexpected signature claim")
require(manifest["network"] == "none", "network policy changed")
require(manifest["retention_days"] == 2, "retention window changed")
require(manifest["os_qualified"] is False, "unexpected OS qualification claim")
require(manifest["release_qualified"] is False, "unexpected release claim")
require(manifest["signature_qualified"] is False, "unexpected signature qualification")
expiry = datetime.fromisoformat(manifest["expires_at"].replace("Z", "+00:00"))
require(datetime.now(timezone.utc) < expiry, "artifact expired")

disk = manifest["disk"]
require(disk["name"] == "symbi-os-highly-experimental-generic.qcow2",
        "unexpected qcow2 filename")
require(disk["format"] == "qcow2", "unexpected disk format")
require(disk["virtual_bytes"] == 24 * 1024**3, "virtual disk size changed")
disk_path = Path(disk["name"])
require(disk_path.is_file() and not disk_path.is_symlink(), "unsafe qcow2 path")
screenshot = manifest["reboot"]["screenshot"]
screenshot_path = Path("display.ppm")
require(screenshot_path.is_file() and not screenshot_path.is_symlink(),
        "unsafe screenshot path")
require(disk_path.stat().st_size == disk["bytes"], "qcow2 byte count changed")
require(screenshot_path.stat().st_size == screenshot["bytes"],
        "screenshot byte count changed")
with disk_path.open("rb") as stream:
    disk_digest = file_digest(stream, "sha256").hexdigest()
with screenshot_path.open("rb") as stream:
    screenshot_digest = file_digest(stream, "sha256").hexdigest()
require(disk_digest == disk["sha256"], "qcow2 SHA-256 changed")
require(screenshot_digest == screenshot["sha256"], "screenshot SHA-256 changed")
print("validated", manifest["source_binding"]["source_commit"], manifest["expires_at"])
PY
```

Compare the printed source commit with the run's `headSha`. The downloaded qcow2 is
a compressed 24 GiB virtual disk. Reserve enough space for the download and up to
24 GiB for each writable copy or overlay as it grows.

## Preserve the downloaded bytes

QEMU opens the launch disk writable. Keep the verified download pristine and boot a
working copy:

```console
mkdir -m 700 run
cp --reflink=auto --sparse=always \
  symbi-os-highly-experimental-generic.qcow2 run/
cd run
```

Alternatively, keep the verified qcow2 read-only and create a disposable overlay.
Delete the overlay to reset the appliance:

```console
chmod a-w symbi-os-highly-experimental-generic.qcow2
mkdir -m 700 run
qemu-img create -f qcow2 -F qcow2 \
  -b "$(realpath symbi-os-highly-experimental-generic.qcow2)" \
  run/symbi-os-test.qcow2
```

Use `run/symbi-os-test.qcow2` in place of the fixed filename in the launch commands
below when using the overlay.

## Boot on a Linux host

The manifest's intended launch path requires an x86-64 Linux host, QEMU with its GTK
display frontend, permission to use `/dev/kvm`, 4 GiB of assignable memory, and four
virtual CPUs. From the directory containing the working copy, run:

```console
qemu-system-x86_64 -machine q35 -accel kvm -cpu host \
  -m 4096M -smp 4 -nodefaults -no-user-config -net none \
  -drive file=symbi-os-highly-experimental-generic.qcow2,format=qcow2,if=virtio \
  -device virtio-vga,id=symbi-display \
  -device qemu-xhci,id=symbi-xhci \
  -device usb-kbd,bus=symbi-xhci.0,id=symbi-keyboard \
  -device usb-tablet,bus=symbi-xhci.0,id=symbi-pointer \
  -device virtio-rng-pci,id=symbi-rng \
  -display gtk,gl=off,grab-on-hover=on
```

If KVM is unavailable, the slower TCG form is:

```console
qemu-system-x86_64 -machine q35 -accel tcg,thread=multi -cpu max \
  -m 4096M -smp cpus=2,sockets=1,cores=2,threads=1 \
  -nodefaults -no-user-config -net none \
  -drive file=symbi-os-highly-experimental-generic.qcow2,format=qcow2,if=virtio \
  -device virtio-vga,id=symbi-display \
  -device qemu-xhci,id=symbi-xhci \
  -device usb-kbd,bus=symbi-xhci.0,id=symbi-keyboard \
  -device usb-tablet,bus=symbi-xhci.0,id=symbi-pointer \
  -device virtio-rng-pci,id=symbi-rng \
  -display gtk,gl=off,grab-on-hover=on
```

### Send host shortcuts to the guest

The GTK frontend toggles its mouse-and-keyboard grab with `CTRL + ALT + G`.
The commands above also enable QEMU's `grab-on-hover` option so moving the
pointer into the VM asks GTK to grab keyboard input. Use `CTRL + ALT + G` to
toggle the grab explicitly when needed, and confirm QEMU shows input as grabbed
before testing shortcuts. Toggle it off and move the pointer outside the window
before returning to host applications.

A Hyprland host handles its own bindings before an ordinary application, so a
QEMU grab alone may not deliver guest `SUPER` shortcuts. The optional
[host passthrough submap](host-hyprland-vm-passthrough.conf) disables host
bindings while it is active. Review and copy that small snippet into the
**host's** Hyprland configuration only if needed; the repository never
installs it and it does not change the appliance. `SUPER + CTRL + Escape`
enters the submap and the same chord leaves it. Release QEMU with
`CTRL + ALT + G` before leaving the submap. If the host remains in the submap,
run `hyprctl dispatch submap reset` from another terminal in that Hyprland
session. A fresh TTY does not inherit the compositor instance. From a TTY, run
`hyprctl instances`, identify the intended host session, then pass its index or
signature explicitly, for example `hyprctl -i 0 dispatch submap reset`.

The hosted producer independently reboots the retained bytes under headless TCG and
checks a screenshot. It does not exercise either human GTK launch command above, a
KVM boot, or a graphical VM-manager import. A default VM-manager import may add a
virtual NIC and is outside this offline handoff. Keep `-net none`; the appliance has
no network access, and the gate makes no claim about a network-enabled variant.

## What the session provides

SDDM automatically starts `symbi.desktop` as `symbi-test`; there is no credential to
enter. The account is locked, has no password or SSH key, and is not in `wheel`.
Consequently, text-console login as `symbi-test`, password-based screen unlock, SSH
login, and administrative package changes are unavailable. SDDM is configured to
autologin again after logout. If the automatic session cannot start, close or reboot
the VM; there is no password recovery path. Never store real data or accounts in
this disk.

This retained image exercises Hyprland, Waybar, Walker, the Hyprland portal, and the
seeded Tokyo Night defaults. `SUPER + SPACE` opens Walker, `SUPER + Return` opens
Foot, and the implemented window and workspace bindings are available. Foot and
Thunar come from the selected base. Kitty is not installed; its seeded profile is
inactive. Tolaria, Yazi, Glum, Tootles, MPlayer, and mpv are not in this retained
image. Browser, file-manager, editor, lock-screen, system-menu, screenshot, recording,
clipboard, Tmux, and Tolaria shortcuts are reserved no-ops in this slice. The VM has
no virtual NIC, audio device, shared folder, or host-GPU passthrough. It does not
exercise physical NVIDIA hardware.

The strict preflight lock names run `46755891276`, which binds selected branded
image run `46728112092`, source `81d099c4183228ebfcb39427d8a86cc9c629c41d`,
artifact `15533213663` and its exact manifest. The current head therefore passes
the exact pre-download binding gate; capacity and the remaining runtime gates
still apply. The separate `desktop-preview` workflow can still produce a hands-on
qcow2. No current appliance build has succeeded; ordinary pushes and pull
requests never schedule the protected workflow. A controller failure before the
evidence upload can retain only a bounded all-false receipt and the systemd record
after the wrapper validates both files. If the appliance controller produced the receipt, it
contains a fixed stage, source commit/tree, local cleanup, exact cgroup
receipts, and any source-bound child-result diagnostic. That diagnostic is limited to
the child-result type, a fixed producer phase and process status, byte counts for the
approved QEMU and serial logs, explicitly untrusted allowlisted observations of
lifecycle sentinels and traceback classes from bare output or the exact fixed
systemd console identifiers, and bounded guest-report state/size
metadata. Log-derived observations are diagnostic hints only and cannot satisfy a
gate or qualification claim. No private-input digest, log text, result message, or
arbitrary excerpt is retained. Missing, empty, linked,
hard-linked, special, unreadable, changing, and oversized inputs receive fixed refusal
states. If the terminal outer unit produced no inner evidence, the wrapper may instead
create the content-free outer receipt described above. If full systemd/cgroup capture
is unavailable because `ControlGroup` is empty, an exact consumed cleanup receipt may
retain only the sanitized inner `result.json`; it is marked
`systemd_evidence_available=false`, `capture_failure=control-group-empty`, and
`oom_status=unknown`. Without that receipt, or for another retainable capture reason,
the wrapper removes every inner, stage, public, and marker output and retains the
content-free outer result. Both paths require successful stop/reset and confirmed
unit and cgroup absence. Neither carries a raw log, systemd result, outer-unit cgroup
receipt, or no-OOM claim. The sanitized inner result may retain its already bounded
child-resource cgroup diagnostics, which cannot satisfy the outer-unit gate. A failure before unit start
or before a terminal failure is observed, a local outer-unit OOM, or any failure to
clean up or validate the allowed inventory retains no appliance evidence artifact.
A later public revalidation failure
blocks the qcow2 while the already uploaded diagnostic evidence can remain. The
qcow2 upload is the final,
success-gated workflow step, so an earlier failure cannot publish it. Artifact
service behavior after a failure inside that final upload remains controlled by the
hosting platform.

Run `46615241247` at `d144b4e8a4f08e8e4f3641aaad37d5cf99bf3db2`
reached first-boot timeout after input validation and raw conversion. Its all-false
artifact `15473271177` contains no child result, qcow2, or reboot claim, so the prior
parent observation cannot distinguish a disconnected lifecycle socket from an empty,
active, overflowing, or failed reader. On the diagnostic rerun, a failed first boot
emits one fixed state after the bounded reader closes: `disconnected`,
`connected-empty`, `connected-data`, `overflow`, or `reader-error`. Reader error has
precedence over overflow, which has precedence over buffered data, an empty
connection, and no connection. The parent parser rejects malformed or duplicate
markers, surrounding whitespace, field/marker mismatches, and cross-log conflicts.
It retains the state only when the child result is missing. A legacy parent
diagnostic without the field remains valid only when neither retained log inventory
contains a lifecycle-state marker. It never retains
captured bytes, their count, a socket path, or authority to satisfy a boot or release
gate. The 4 GiB child limit, 5 GiB outer limit, zero swap, timeouts, and all success
conditions remain unchanged.

Provisioning and verification also write only exact allowlisted lifecycle tokens
to a dedicated virtio-serial port. Its QEMU chardev connects to a producer-owned
local Unix socket, so this diagnostic stream never enters a host file. A concurrent
reader keeps only the first 64 KiB in memory, continues draining and discarding
after that hard limit, and records a content-free overflow boolean. After QEMU
stops, a failed producer replays allowlisted tokens from the bounded prefix and then
from the console serial log as a fallback. Arbitrary guest text and unknown tokens
are never forwarded, and the socket is deleted with the work directory. The
content-free capture summary is diagnostic only; neither it nor any token can
satisfy the bound guest report, clean QEMU exit, success, or qualification gates.

No graphical appliance run has passed yet, so there is no current downloadable or
bootable result from this card.
