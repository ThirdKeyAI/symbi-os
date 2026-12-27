# Fedora runtime qualification

These drivers are preparation for P0-04/P0-05. Offline tests of report validation
are not a qualification of Symbiont, Fedora or any sandbox.

## Landlock procedure

1. P0-03 must produce an authenticated Fedora OSTree/bootc image and an
   authenticated runtime build from `upstream/symbiont.toml`'s full revision.
   Use an isolated clean source checkout at that revision. The public v3.0.0
   binary was built from `6e93a5f4a88b1a8d70a31df214c6ddf8993d6f0e`, not the plan's
   `deddb9e997244d2289c217ad76b8fde0e9b0339b`; its version string is insufficient.
   Do not reuse the large, older local debug binary as evidence.
2. Provision one disposable QEMU/KVM guest: **two non-SMT vCPUs, 2 GiB RAM, no
   additional swap, no host filesystem shares**. Keep its disk on `/vmstore`, not tmpfs.
   Disconnect external networking after verified artifacts are staged. A localhost
   control connection may remain; the upstream providers are synthetic. Do not
   run an image build or another guest alongside it on this workstation.
3. Boot the exact selected generic or NVIDIA image digest with enforcing
   containers signature policy and SELinux. The driver requires the selected
   Secureblue Fedora 45 identity (`ID=secureblue`, `ID_LIKE=fedora`, and the
   exact variant/image IDs); an arbitrary derivative that merely advertises
   Fedora lineage is rejected. Provision a separate non-root runtime/test user with a systemd user
   manager and cgroup v2 delegation. Do not relax user-namespace, SELinux, seccomp
   or host security settings to make a test pass. A default-policy refusal is a
   failure to qualify this image and must be retained separately.
4. `python3 image/qualification/landlock.py --check-host` performs only the guest
   prerequisite check. It always leaves `qualified: false`. The non-root driver
   reads bootc status before and after through the fixed
   `/run/symbi-qualification/status.request` trigger. `q.socket` owns that FIFO
   as the disposable qualification user; the fixed client writes one byte. It
   activates `q.service` at most twice and flushes any pending excess after each
   run. The service consumes that byte, then its
   literal main command is `/usr/bin/bootc status --json`; bootc is therefore
   PID 1 in the service's private PID namespace rather than a child of a server.
   After a successful exit a fixed post-command appends a completion marker.
   The two records append to a root-owned file with a 256 KiB file-size limit.
   The reader waits for that marker, then accepts one fresh, newline-terminated,
   unique-key JSON result of less than 128 KiB per activation and binds every
   open file to its device and inode.
   The service retains only `CAP_SYS_ADMIN`, private mount/network namespaces,
   no-new-privileges and the existing resource ceilings. It never grants sudo or
   root execution to the runtime. Another process with the disposable UID can
   consume an activation and fail qualification, but cannot write the root-owned
   result or create a successful claim.
   The collector accepts OSTree; composefs needs separate digest semantics
   qualification before support is added.
5. Run the driver below using the authenticated binary digest and expected ABI
   for that guest. The output directory must not exist and must live on guest
   disk outside the source checkout and `/tmp`.

```sh
python3 image/qualification/landlock.py \
  --variant "$SYMBI_IMAGE_VARIANT" \
  --source "$PINNED_SOURCE_CHECKOUT" \
  --binary /usr/bin/symbi \
  --expected-binary-sha256 "$VERIFIED_BINARY_SHA256" \
  --image-ref "$VERIFIED_IMAGE_REFERENCE_WITH_DIGEST" \
  --expected-abi "$GUEST_LANDLOCK_ABI" \
  --bootc-status-trigger /run/symbi-qualification/status.request \
  --output "$NEW_PRIVATE_EVIDENCE_DIRECTORY"
```

The wrapper calls the pinned upstream platform diagnostic with `--expect usable`,
then its full Linux release driver with `--require-clean`. It requires all six
shipping cases and all three independent evidence suites, including verification
and integrity checks. A successful namespace-refusal diagnostic, shortened suite,
wrong source/binary, changed policy, failed cleanup or missing result fails.
No driver has a host fallback. A timeout fails and requires disposal of the guest;
it does not certify cleanup of separately supervised workers.

The same binary/source/deployment bindings are checked afterward. The output's
`summary.json` records an exact allowlist of public report hashes. **Never archive
the whole output tree:** `release/private-actions/` contains test signing keys.
Keep complete evidence private for investigation. Only the reviewed allowlisted
reports/logs and bootc metadata may be copied to the retained report directory.

The bootc policy field records the selected verification mode; it does not itself
prove a signature was checked or that the policy is correctly scoped. Link
P0-03's actual signature verification, unsigned-rebase rejection and rollback
tests before making a release claim. A passing Landlock report is limited to the
listed routes, exact binary, image, architecture and policy. It is not a proof of
every OS invariant, real Claude compatibility, or resistance after host compromise.

## Container procedure

P0-05 uses the same disposable selected Secureblue Fedora 45 guest, authenticated
runtime source and binary, immutable bootc image reference, and fixed two-read
`q.socket`/`q.service` status channel as P0-04. The fixture image must already be cached by
digest, and the authenticated `runsc` executable must already be installed; the
driver does not pull, build, reconfigure the daemon or grant root to the runtime
user.

```sh
python3 image/qualification/containers.py \
  --variant "$SYMBI_IMAGE_VARIANT" \
  --source "$PINNED_SOURCE_CHECKOUT" \
  --fixture-source "$REVIEWED_FIXTURE_CHECKOUT" \
  --binary /usr/bin/symbi \
  --expected-binary-sha256 "$VERIFIED_BINARY_SHA256" \
  --expected-runsc-sha256 "$VERIFIED_RUNSC_SHA256" \
  --fixture-ref "$VERIFIED_FIXTURE_REFERENCE_WITH_DIGEST" \
  --image-ref "$VERIFIED_IMAGE_REFERENCE_WITH_DIGEST" \
  --bootc-status-trigger /run/symbi-qualification/status.request \
  --output "$NEW_PRIVATE_EVIDENCE_DIRECTORY"
```

The runtime checkout remains the exact source of the installed binary. A
separate clean fixture checkout is pinned to merged revision
`cd4b34282ade880c8ac3d5136d31ff80cde92794`. That revision retains PR 24's
reviewed fixture drivers and adds PR 25's serialized lifecycle CI; its tree and
all three driver digests are checked independently. The driver inspects the
daemon, fixture image and each bounded runc/runsc probe, then runs all three
complete fixture drivers once with runc and once with runsc. Each of the six
reports must contain the exact supported cases, only the selected observed
runtime, and no remaining workers, leases or containers. The two source trees,
binary, runsc, deployment, fixture image and driver hashes are rechecked
afterward. Its `qualified` field deliberately remains false until the managed
route, escape suite and required reviews are complete.

The controller also runs a narrower, controller-observed negative set once per
backend. Positive-control listeners establish that the controller can observe
TCP, UDP and Unix-socket delivery; the isolated worker must not reach those
listeners, a synthetic PipeWire socket or an unmounted private SSH canary, signal
or ptrace the controller, observe `/dev/uinput`, or see the daemon socket. The
uinput result is a device-absence check without a positive-controlled target.
These results are recorded as `controller_escape_negatives_passed`. They do not
exercise the shipping managed route and can never set `escape_suite_qualified`.

The second-boot source now also prepares an installed `/usr/bin/symbi` route
through the authenticated persistent supervisor, Moby and explicit `runsc`.
Its controller inspects the exact inherited-plus-runtime environment, literal
argv, ulimits, sole read-only broker channel and live broker file/socket
inventory. The disposable child exercises inference and its MCP capability,
replay and forged-`CallParams` identity boundaries. The escape attempt includes
an exact bounded DNS TXT query observed by a positive-controlled host listener.
Separate held workers exercise two independent cleanup causes. The cancellation
case observes the live lease, sends `SIGTERM` to the runtime and requires that
exact signal exit and empty supervisor capacity within 15 seconds of the signal
and 35 seconds of launch. Its agent, budget and supervisor deadlines are all 60
seconds; the record retains those inputs, their derived earliest alternative,
and both launch-to-cleanup and signal-to-cleanup latency. The expiry case observes
the live lease, synchronously stops the runtime with `SIGSTOP`, and requires the
independent supervisor to remove the worker on its 10-second deadline while the
agent and budget remain at 45 seconds and the runtime remains stopped; the
controller resumes it only after cleanup. An image
with a declared `VOLUME` must be rejected before provider use. All three paths
require container absence, empty supervisor capacity and no durable lease.
Provider credentials are checked against the live inspect value, argv,
environment and broker scripts, then against retained output and state.

This controller is not yet called by the real hosted second-boot transport, and
the host validator therefore cannot consume a report from that flow. Reaching
that validator requires a second offline boot after the candidate boot, a
read-only runtime-source disk and reviewed fixture-source disk bound into that
guest, authenticated transfer of the native fixture OCI, a bounded invocation
of `containers.py`, retention of only its compact `qualification.json`, and a
host-side call to `validate_native_qualification` against the original
preflight bindings after the VM stops and cleanup completes. Its validated
record is an observation only: `managed_route_qualified` and
`escape_suite_qualified` stay false with their blockers present even when every
prepared case passes.

Only `qualification.json` is public evidence from this stage. It records exact
case names, runtime observations, input and report hashes, and cleanup results.
Raw driver reports, console logs and synthetic private controls remain in the
disposable guest. Even when the complete matrix and controller negatives pass,
`managed_route_qualified`, `escape_suite_qualified`, `review_complete` and every
overall qualification field remain false.

## Hosted container gate preparation

The hosted P0-04/P0-05 workflows take an explicit closed-set image variant and
bind their retained report, release repository, Atomic preflight, runtime
selector, and output artifact to it. A report for one variant cannot satisfy
the other variant's release subject. Missing variant-owned locks stop before
install or qualification.

The existing Fedora runtime workflow accepts a manual `containers` selection;
normal `main` execution remains the Landlock gate. The container selection uses
the same authenticated development-image intake and Atomic controller. It
checks out the installed runtime source and the reviewed merged fixture source
separately, re-verifies the retained signed gVisor Debian repository metadata
offline, and binds the complete package inventory plus the shared P0-04 fixed
status-service inputs.

The gate has a selected, unqualified native fixture selector. Producer run
`46585942177` built a derived runtime from the selected desktop image and selector
run `46587551574` independently revalidated its retained bytes. The later private
Atomic interpreter superseded that image identity, so the derived-runtime selector
is explicitly stale and blocks transfer. `image/container/native-fixture-image.lock.json` binds
successful producer run `46547608569`, retained artifact `15438833920`, the
reviewed source merge, tree, all three driver hashes, and exact manifest and
archive identities. Its separate intake authenticates producer and artifact
metadata, exact outer and inner bytes, and the bounded manifest, then verifies
manifest-derived image identity against the OCI. Producer and consumer commits
are independent exact identities. A corrected desktop image and derived-runtime
selection are required before the native managed-route and escape suite can run.
The separate runtime producer generates
the derived OCI and `fedora-runtime.lock.json`; that generated contract retains
the full resolved RPM closure using the fields the discovery job actually
produces: filename, byte count, SHA-256, NEVRA, vendor, license, signature status
and the Fedora signing-key fingerprint. Fedora deliberately uses
`repo_gpgcheck=0`, so the contract does not synthesize a per-package
`repository_metadata_sha256`; the reviewed repository-configuration hash and
each RPM's verified signature are separate evidence.

After a reviewed reset to a pending slot and a real successful producer run,
the `record-selection` subcommand in
`image.container.native_image_inputs` can derive a reviewable selector from its
authenticated run and artifact metadata plus the exact artifact bytes. The
native workflow then revalidates the
run/head/repository/workflow, artifact identity and digest, generic variant,
false signature/qualification claims, generated contract, signed packages,
installed gVisor files, the complete OCI archive hash and the producer-recorded
OCI identity under a one-CPU, 1 GiB, zero-swap input unit. A 30 GiB pre-transfer
disk gate covers the bounded 13 GiB ZIP,
12 GiB streamed OCI and 5 GiB margin. A pending or stale selector, metadata and
download failures retain structured evidence. Acceptance also rechecks the hosted source, run and
attempt, cgroup limits, zero OOM/swap observation and final systemd result. The
attempt-specific run endpoint is exact, while GitHub artifact metadata exposes
only its run/head/repository link and not an independent attempt field. Its
preflight result can become `passed: true` only for those exact
bytes while every qualification field remains false. The installed-image boot,
six-profile native matrix, managed route, escape suite and review are still
blockers; the controller fails before allocating its 60 GiB disk while either
required OCI is unavailable. Its second-boot transport and invocation are also
still unimplemented. The shipping managed-route controller is source-prepared
but remains unreachable from that transport, so it cannot promote either narrow
claim.

## Hosted Landlock execution

`.github/workflows/landlock-qualification.yml` performs a fresh authenticated
installation using the existing Atomic harness and then boots an explicit,
private qcow2 overlay over the read-only installed disk for the Landlock suites.
The exact clean upstream checkout is placed on
an ext4 disk with label `SYMBIQUAL`; its commit, tree, submodules, Cargo lock,
filesystem UUID and bytes are bound before the disk becomes read-only. QEMU gives
that source a fixed `SYMBIQUAL` virtio serial. Systemd mounts the corresponding
`/dev/disk/by-id` path in the main namespace with a 30-second device timeout and
`ro,nosuid,nodev,noexec`. A bounded capability-free root service then verifies
the exact ext4 type, label, UUID and mount before the unprivileged runner starts.
It opens the fixed mount point with `O_PATH|O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW`,
reads its bounded canonical `mnt_id` from `/proc/self/fdinfo/<fd>` and selects
the row carrying that exact ID from a bounded kernel mountinfo snapshot. This
allows legitimate stacked rows at the same path without guessing by row order
or highest ID. The selected row binds the decoded mount point, filesystem root,
source, device major/minor and VFS flags to the direct block device. The
unprivileged runner repeats that check and includes only the compact observation,
total path-match count, visible and selected mount IDs and snapshot hash in its
report; formatted `findmnt` output is not a security input.

The firmware services create a disposable UID 10001 account and delegated user
manager only in the QEMU overlay. They do not add an account to the product
image. The runner has no capabilities or network device, and it receives only
the fixed driver and public expectations. The status collector retains its sole
`bootc status --json` authority. Systemd powers off the VM after either success
or failure.

The second boot uses a 2 GiB guest, 3 GiB controller, zero-swap and two-vCPU
qualification bounds. Its parent unit starts memory pressure at 4 GiB and has a
5 GiB hard ceiling, leaving one bounded GiB for launch and reclaim after the
first boot and the installed/source-disk hashes. While QEMU runs, the controller
appends one fixed process (including wait channel), cgroup (including memory
pressure), output-size and QMP-status sample every 30 seconds to a JSON-lines
file capped at 1 MiB; each sample is capped at 8 KiB.
A private QMP socket under the controller-owned output directory accepts only
the fixed `query-status` and `quit` operations. It gives the same unprivileged
controller exact QEMU shutdown authority when discretionary signals are denied.
The socket must remain a singly linked `0700` Unix leaf with the controller's
exact owner and group. Every connection requires `SO_PEERCRED` to match the
captured QEMU PID, UID and GID. Before direct `Popen`, the controller pins the
absolute executable device and inode, exact argv and inherited cgroup. With the
default `SIGCHLD` disposition required so the direct child cannot be reaped
before binding, it opens a mandatory pidfd before any poll or `/proc` read and
corroborates that same task with its direct parent, start time, all UID/GID
values, exact cmdline hash and length, and cgroup. `/proc/<pid>/exe` must match
when readable; only `EACCES` may use the corroborating path, and a successful
check cannot later become denied. Greeting, capability and command replies use
exact schemas and IDs within 16 KiB and a two-second socket deadline. TERM and
KILL target the pidfd, and exit requires both pidfd readiness and the direct
`Popen` return code.
The socket and writable overlay are removed only after that proof. If proof
fails, bounded regular evidence is retained without either private leaf, and
the root parent removes its identity-bound private storage only after verifying
exact Podman-container absence.

The installed disk already requests `o.service` from the multi-user boot. For
the second boot, firmware supplies a qualification-specific `o.service`. It
synchronously starts the diagnostic service, whose own ordering waits for the
real-root udev trigger, and only after that service completes starts the
complete Landlock chain. The controller is credential-free, invokes no shell,
retains an empty capability set and has no writable sysfs path. It does not
retrigger device events. The Landlock runner is a bounded oneshot: its result is
ignored only long enough to start the fixed report relay. The guest driver's
6,010 seconds of explicit subprocess and socket allowances remain inside its
6,240-second bound and the 6,420-second service wrapper. The 6,000-second
between-request status timeout remains inside the status service's 115-minute
runtime. The guest orchestrator's 7,260-second bound remains inside the
7,440-second QEMU bound, which remains inside the dedicated host runner's
7,620-second bound. Any service activation failure terminates the guest with
`FailureAction=poweroff-force`.

The source fstab entry is required by and ordered before `m.service`, rather
than being part of `local-fs.target`. This prevents its fixed 30-second device
job from starting before udev discovery. `m.service` independently
requires the completed diagnostic and the mount. The mount still accepts only
`/dev/disk/by-id/virtio-SYMBIQUAL`; the verifier then requires the exact event
serial, virtio transport and driver, read-only device, ext4 identity, secure
mount flags and authenticated source manifest. No kernel-name or device-order
fallback is available.

The credential-free, image-owned diagnostic records one JSON line on the
retained serial console. It inventories at most eight whole disks from a
bounded 64-entry sysfs view and records their read-only state, parent and event
serials, transport subsystem and driver, exact uevent properties, bounded
`udevadm info` properties and hashes, the installed rule, and the fixed link.
The record keeps `qualified` and `selector_applied` false; it cannot create a
link or choose a device. The controller treats it as optional failure context:
malformed or missing diagnostics cannot replace the primary failure or prevent
final cgroup and result retention. Process-control interrupts still propagate.

When executable-link access remains denied, the kernel signals above cannot
distinguish a same-task re-exec with identical argv. The authenticated QEMU
binary from the read-only controller image is therefore trusted controller code;
cmdline is corroboration rather than executable identity. Expanding the threat
boundary to an adversarial QEMU requires kernel or child cooperation, or
restoring fail-closed rejection of `EACCES`; it does not justify ptrace or a
container capability.

Public evidence is limited to the driver's explicit allowlist. Each file is
regular, singly linked, owned by the test user, hash-bound and at most 2 MiB; the
expanded set is at most 12 MiB. The controller rejects private action paths,
key-like names, malformed compression and mismatched hashes before writing the
artifact directory. It opens every retained path component with `O_NOFOLLOW`, so
a report cannot disguise a private path behind a parent symlink. Raw stdout and
stderr from the outer qualification wrapper never cross the guest channel; only
their byte counts and hashes do. Matching-path pushes to `main` and the
configured `card/P0-04-hosted-fix` branch pattern execute automatically. Other
review branches, including `card/P0-04-source-device-fix`, require manual
dispatch; stale runs are canceled. The workflow uses an ephemeral CI fixture
signature for the local install source, so
even a passing run is native development-image qualification, not release-signature
or OS-release approval.

The outer host does not promote the guest's `qualified` boolean by itself. It
revalidates the canonical relay envelope against the exact expected, runner,
driver and vertical-slice hashes; the source revision, installed binary and
source-disk identity; the guest source device and mount; and the independently
observed QMP boot topology. It then requires the exact 28-file public inventory,
compares every expanded byte with the retained evidence tree, validates both
bootc deployments and the pinned platform/release driver hashes, and rechecks
all nine release cases. The independent evidence counts are fixed at 19 broker,
11 lifecycle and five external-effect cases, including their integrity
challenges. The outer host reconstructs the Cedar and journal-before-effect
vertical-slice claim from those detailed reports. Missing, extra, altered or
internally mismatched reports fail before evidence is marked qualified. These
checks authenticate and cross-check the reported run; a fresh native run is
still required and static tests do not supply runtime qualification.

The validated candidate remains `passed: false` and `qualified: false` while
the outer container exists. The root parent must first record exact removal and
absence of `symbi-landlock-qemu`. It then retains only the fixed public path
allowlist through held, no-follow descriptors, excludes and rechecks the three
fixed private names, and compares every retained byte count and SHA-256 digest
with the pre-retention validation. A link, hard link, unexpected path, mutation,
private cleanup residue or retention error leaves both claims false. Only that
root-parent step can finalize the native qualification claim.

The unprivileged runner retains `PrivateDevices=yes` and never sees the virtio
report device. It atomically writes one canonical, bounded report into a new
UID-owned spool directory. After that oneshot has stopped, a separate root relay
descriptor-reads the regular file with no-follow and identity checks. The relay
has an empty capability set, no writable filesystem path, a closed device policy,
and a single write-only exception for the named `org.symbi.qualification` port.
It validates the report's base bindings, opens only the root-owned direct
character-device target of that fixed udev link, and applies a 15-second
nonblocking write deadline. Poweroff is attached to the relay, so both passing
and failing reports can reach the outer validator before the disposable VM exits.

Synthetic relay failures retain only `failure_stage` and `failure_code` from a
fixed ASCII vocabulary. The stages are `spool`, `syntax`, `binding`, `success`,
`failure` and `relay`; each accepts only its reviewed code pairs. A missing spool
file remains distinct from an invalid report. The runner's own fixed failure has
no relay diagnostic, and diagnostics on that failure kind, unknown or mismatched
pairs, extra fields, exception text, errno values, paths and guest bytes are
rejected. The outer parent still proves container absence before retaining a
failed relay envelope. These fields locate the failed predicate class for the
next disposable run; they do not relax validation or make a qualification claim.

## Upstream references

- [Pinned platform diagnostic](https://github.com/ThirdKeyAI/Symbiont/blob/deddb9e997244d2289c217ad76b8fde0e9b0339b/scripts/test-landlock-platform.py)
- [Pinned full release driver](https://github.com/ThirdKeyAI/Symbiont/blob/deddb9e997244d2289c217ad76b8fde0e9b0339b/scripts/test-landlock-release.py)
- [Linux qualification scope](https://github.com/ThirdKeyAI/Symbiont/blob/deddb9e997244d2289c217ad76b8fde0e9b0339b/docs/linux-containment-qualification.md)
- [bootc status schema](https://github.com/bootc-dev/bootc/blob/main/docs/src/host-v1.schema.json)
