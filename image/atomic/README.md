# Hosted Atomic development boot

This harness test-signs and installs one exact retained **generic or NVIDIA
development image** on a new virtual disk and boots it on disposable GitHub
infrastructure.
It generates a temporary offline CI fixture key, destroys its private material,
and has no ThirdKey release-signing or publication authority. This is not a user
installation route.
The ordinary Atomic workflow now extends that harness through an exact retained
predecessor, signed switch and booted rollback. Passing it does not establish
desktop, sandbox, release or broader hardware qualification.

Every Atomic lineage is variant-owned. Generic retains the historical
`preflight.lock.json`, `update-successor.json`, and `update-base.lock.json`
names; NVIDIA uses the corresponding `*-nvidia` files. The hosted controller
loads only the requested variant's plan, preflight, predecessor, selected image,
and successor marker. A missing NVIDIA file blocks that run and never resolves
to the generic lineage. NVIDIA update/rollback remains unavailable until its
preflight and predecessor/successor locks are independently reviewed.

## Staging a new preflight result

After a successful hosted preflight, download the authenticated run JSON, jobs
JSON, artifact JSON and evidence ZIP into `.cache/`. Stage them with
`python3 -B -m image.atomic.preflight_reconcile`, supplying the exact numeric
run, full source commit and dispatched branch or tag plus a fresh absolute
output directory. The command has no network client. Its original process
transports each raw API response through one bounded `O_NOFOLLOW` descriptor. A
captured-source worker then parses and authenticates those bytes, reads the ZIP
through a bounded `O_NOFOLLOW` descriptor, checks the exact workflow run,
successful job and required steps, validates the ZIP and complete report bundle
through the downstream retained-preflight contract, and constructs the
candidate. The original process writes the resulting review tree without
changing this repository.

The staged reconciliation captures one clean reconciler HEAD commit and derives
its tree from that exact commit. Validator sources and every checkout-backed
input used during validation come from direct regular-file blobs under the
captured commit. A fresh isolated interpreter compiles the complete recorded
`image.*` import closure used by API, run, job, artifact, ZIP and retained-report
validation from those captured source bytes. It rejects any other repository
module, bypasses repository bytecode, and disables bytecode writes. Candidate
construction also runs in that worker. A final clean-status, HEAD and
blob-identity recheck rejects a commit, tree or input change during the complete
candidate build. The reconciliation records the committed SHA-256 of every
validator source and input used. The worker trusts the resolved running Python
interpreter and its standard library as host components outside the Git
snapshot; the interpreter and every path ancestor must not be group- or
world-writable. It also trusts the root-controlled `/usr/bin/git` executable and
the live repository and object store used to resolve exact commit, tree and blob
identities. `-I -S -B` excludes caller paths, environment-selected Python code,
user and system site packages, and bytecode writes, while the private source
loader supplies the recorded repository modules. The desktop image lock,
base-image pins and hosted workflow must be
identical committed blobs in both the producer and reconciler commits; their
hashes are retained for both identities. The raw API responses are not copied
into the candidate: their byte counts and SHA-256 hashes are retained alongside
the validated run, artifact and check summary, and the downloaded ZIP is bound
by its API digest. The ZIP reader accepts at most 128 regular members,
1 MiB per member and 4 MiB expanded in total, so bounded logs and systemd
results remain covered by the artifact digest even though only the two report
files are retained. Output is assembled under an opened parent directory with
descriptor-relative creation and directory synchronization. The output parent
must be owned by the caller and not writable by its group or other users. Linux
`renameat2(RENAME_NOREPLACE)` publishes the staged directory without replacing
a racing destination. The parent, staged inode and published name are checked
before and after publication. Before publication, failure cleanup first moves
the random staging name to a second no-replace private name and verifies the
held inode. It rechecks that private alias immediately before each unlink or
directory removal, and an initial staging-open failure claims and removes only
the still-empty staged inode without reopening it. On a mismatch cleanup refuses
deletion and makes a best-effort restore of the claimed name. The owner-only
parent and unpredictable private names exclude other UIDs; a hostile process
with the same effective UID remains inside this command's trust boundary and
can already inspect or alter the process. A failure detected
after publication leaves the destination untouched for explicit review. This
staging command therefore requires a Linux kernel and C library that expose
`renameat2`, plus destination-filesystem support for `RENAME_NOREPLACE`. A
result is not selected until a reviewer compares that tree with the
authenticated inputs and commits the retained reports and
variant-owned preflight lock. Pass `--variant generic` or `--variant nvidia`
when staging. Never copy a partial staging directory or invent a selector from
a run URL.

The selected current generic image is retained run
[`46728112092`](https://github.com/ThirdKeyAI/symbi-os/actions/runs/46728112092)
at `81d099c4183228ebfcb39427d8a86cc9c629c41d`, with 223 installed files and
2,184 packages in its independently reviewed evidence. It is retained as
artifact `15533213663`. NVIDIA run
[`46592299296`](https://github.com/ThirdKeyAI/symbi-os/actions/runs/46592299296)
at `d86e77d89669c075afab08cb6679d7f9e926d4c9` is retained as artifact
`15459898876`. The preceding generic image, run
[`46296722813`](https://github.com/ThirdKeyAI/symbi-os/actions/runs/46296722813)
at `4fdb4ca38832e2ed62ecd4edbe9d66f3fd85d92d`, is retained separately as the
exact update predecessor and artifact `15324711615`. The combined desktop-image
lock preserves the NVIDIA entry.

Each current image entry binds the exact producer repository, workflow
ID/name/path/byte hash, run attempt/event, branch, commit/tree and successful
image job. Hosted consumers compare the live run, job and artifact API records
with that binding before downloading either large archive.

The retained predecessor preflight
[`46329031662`](https://github.com/ThirdKeyAI/symbi-os/actions/runs/46329031662)
passed at the exact controller head
`ee42457a705d7bfcf0307d3a33efc7e75cf0635d`. It authenticated and fully
streamed predecessor run `46296722813`, reproduced the outer and inner archive
digests, and inspected the 217 installed files, all 2,184 package identities,
protected kernel inputs, bootc options, enforcing SELinux configuration and
trust files. Schema 2 of `update-base.lock.json` binds the canonical independent
review, the exact prepare and inspect bytes, and the complete installed
controller identity without creating a second evidence alias. The preflight did
not install or boot an image; Landlock, containment, OS, signature and release
qualification remain false.

The independent reconciliation, SHA-256
`08b1ddf183b4b9094ef6855ecbedd9120aaff235f4e668d0d94c8dd3dc1ce8a9`,
is retained only at its canonical location under preflight run `46329031662`.
Desktop run `46296722813` intentionally has no preflight-evidence alias;
predecessor consumers resolve and authenticate the canonical report through
`update-base.lock.json`. The separate `preflight.lock.json` still names preflight
run `46697027185` at exact source head
`88f05e602eb08c732edfac955d5fd1d7d462ba8d`. It binds image run `46694026092`,
source `60b82ca1215c0ffbdad94694e725b51990ff1131`, artifact `15513077566`, and
manifest digest
`sha256:3a0dbae7b0e9472477cc9cc8de75b3ae920ee10bfd0fb2f2798c3cce9c40e39f`.
The independently reconciled evidence artifact `15513784865` has SHA-256
`fa028d9f107cb3ad9c93cae30b492cf4082af3aca64a440623c44a4603a94d88`.
This is the exact retained preflight for the frozen predecessor, but it is stale
for selected image run `46728112092`. Protected consumers must fail before
capacity checks or download until a fresh preflight is reconciled. This read-only
preflight performed no install, boot, update or rollback action. Installation,
boot, update, rollback, signature, Landlock, containment, OS and release claims
all remain false. Historical preflight run `46540377417` remains retained for
former image run `46297906894`.

Historical prerequisite `45910498271` remains an archived regression fixture for
the earlier `d436c6ee8a7ed159afa59db9bd82377ae8ea2389` generic image; it is not a
current selection. The workflow repeats exact artifact intake after a valid current
selection exists. `contract.py`
streams only OCI metadata and content-addressed blobs from the authenticated
saved archive; it never extracts filesystem paths from a layer. Every blob,
descriptor, manifest and configuration identity is checked, including rejection
of links, path escapes, duplicate/unreferenced entries and size violations.

The installer runs the image's own bootc 1.17.1, with a read-only signed `dir:`
source containing the unchanged manifest and opaque OCI blobs. The fixed target is a new, private, singly linked
24 GiB regular file, opened exclusively. Its device/inode/owner/mode/size are
checked before and after installation. `--via-loopback` is mandatory; neither
existing disk replacement nor host block-device installation is offered.
The installer container is privileged for loop setup, filesystems and mounts,
but has a private PID namespace, no network, no credentials, private temporary
storage and read-only live host `/dev` and udev metadata mounts. This privilege is confined to
the disposable hosted runner. Cleanup targets only loop devices still bound
to this exact new file after the containers stop.

Future update metadata uses the approved OS repository, exact manifest digest
and `--enforce-container-sigpolicy`. The source has an ephemeral CI fixture
signature, **not a ThirdKey release signature**. The key attests the checked
input inside this test run; it is not independent release provenance.
The digest need not be published in GHCR. Installed default-reject policy bytes
remain unchanged; signature acceptance and negative registry-update controls
remain separate required tests.

QEMU runs as UID 10001 with no capabilities, no new privileges, a read-only
container root and a read-only source disk. A new qcow2 overlay receives guest
writes. There is no NIC, SSH, login account, password, autologin, filesystem
share, host GPU or KVM device. Two non-SMT TCG cores and 1,536 MiB guest memory
boot the installed bootloader, kernel and initramfs, rather than a substitute cloud OS.
This initial run uses serial-only output and does not claim graphics support.

The temporary systemd unit and public observation inputs arrive as QEMU firmware
credentials. The unit is generated at boot, is skipped in the initramfs, and
does not edit the installed OS. Its short `o.service` name fits QEMU's 55-byte
firmware-key limit. A fresh nonce, probe hash and input hash bind the separate
virtio-serial report. The guest checks the exact running kernel, OS identity,
enforcing SELinux, read-only `/usr` and `/sysroot`, Btrfs backing filesystem,
installed payload/package identities and bootc's booted/future-update reference.
The service has a 256 MiB/half-CPU/32-task/zero-swap ceiling and powers off after
the probe. A stale, incomplete or permissive report fails validation.

Resource limits: current artifact preparation 1 GiB/one CPU; ordinary Atomic
install/update controller 5 GiB/two CPUs/256 tasks; the container qualification
wrapper has a 4 GiB hard cap, two CPUs and 256 tasks; the Landlock qualification
wrapper has a 4 GiB pressure threshold, a 5 GiB hard cap, two CPUs and 256 tasks;
temporary signer 1 GiB/one CPU/64 tasks; installer 2 GiB/one CPU/128 tasks; QEMU
container 3 GiB/two CPUs/64 tasks. All use zero swap. Large inputs, virtual disks
and OCI storage stay hosted and are removed after the attempt. Only bounded
original logs and JSON observations are uploaded. The new workflow has one concurrency
group, does not cancel a running attempt and does not retrigger desktop builds.

Eleven new inert fixture tests were written before implementation; the initial
missing-module failure and first firmware-name-length failure are retained.
All 230 image tests then passed locally at 36,392 KiB peak RSS, 0.78 CPU seconds
and zero swap, under a 128 MiB/10%-CPU ceiling. Python syntax, YAML permission
checks, shell syntax and ShellCheck pass. Actual installation/boot and full
workspace/formal checks for this implementation are pending hosted execution.

Source basis: the installed Fedora bootc NVR is linked to its exact packaging
revision in the [source record](../../docs/security/reports/P0-03-atomic-preflight/bootc-source/).
The reviewed [bootc 1.17.1 installer](https://github.com/bootc-dev/bootc/blob/d01e723ae9480fa53aa9db09a7eff0439548e9f6/crates/lib/src/install.rs)
supports the explicit OCI source without requiring the host PID namespace;
its [status schema](https://github.com/bootc-dev/bootc/blob/d01e723ae9480fa53aa9db09a7eff0439548e9f6/docs/src/host-v1.schema.json)
defines the deployment checks. Systemd 262.1's
[credential import](https://github.com/systemd/systemd/blob/v262.1/src/core/import-creds.c),
[early module setup](https://github.com/systemd/systemd/blob/v262.1/src/core/kmod-setup.c)
and [unit generator](https://github.com/systemd/systemd/blob/v262.1/src/debug-generator/debug-generator.c)
support the probe transport; [QEMU](https://www.qemu.org/docs/master/specs/fw_cfg.html)
defines its name bound. This source review is not distro-binary equivalence
proof. No production dependency, policy exemption or journal event is added.

Affected invariant: INV-12. All other invariants remain requirements; no agent
authorization or trusted-input implementation is introduced. Human TCB review
and protected release approval remain required before the relevant merge/release.

## First actual installation attempt and device-visibility correction

[Run 45808682061](https://github.com/ThirdKeyAI/symbi-os/actions/runs/45808682061)
at `5ef30a1` passed exact artifact/image identity and all 131 OCI blobs/129 layers
(4,088,888,273 bytes). The fixed new regular-file target passed its guard and
bootc created BIOS/EFI/root partitions. It stopped before filesystem creation:
the private container's initial `/dev` lacked the new `/dev/loop2p3` node.
All 25 original small files are retained. The installer, image, loop attachment,
private image/disk storage and runroot were removed; no OOM/kill/swap occurred.
No VM started and no successful installation or boot is claimed.

The correction binds the hosted runner's live `/dev` read-only and nonrecursively into the already
privileged installer, allowing host udev's new partition nodes to become visible.
This does not make block devices read-only: the installer still needs block I/O
to its guarded private loop file. The bind prevents creating/removing host
device-directory entries. Only the private disk and temporary directories are
writable directory mounts. Private PID/no-network namespaces, exact target-file
identity, resource limits, SELinux and update-policy requirements are unchanged.
Two new tests check those mount properties and reject shared or symlinked input
directories. All 232 image tests pass at 36,792 KiB peak RSS, 0.77 CPU seconds
and zero swap; the original full workspace/formal run `45808699180` also passed.
Actual corrected install/boot remains pending the next hosted attempt.

The device bind uses Podman's documented `bind-nonrecursive` option so host
`/dev/shm`, `/dev/pts` and other submounts are not imported. The new regression
failed on the initial recursive mount before this correction. See
[Podman bind options](https://docs.podman.io/en/latest/markdown/podman-run.1.html).

## Local-source signature refusal and authenticated test input

[Run 45811128993](https://github.com/ThirdKeyAI/symbi-os/actions/runs/45811128993)
at `5c5b4fb` confirms the device correction works: bootc created Btrfs and ESP
filesystems and initialized OSTree. It then correctly rejected the unsigned
`oci:/inputs/oci` source under the shipped default-reject policy. All 25 original
small files and independent reconciliation are retained. The installer, loop
devices, image and private storage/runroot were removed with zero OOM/kill/swap.
Installation did not finish and no VM started. The same commit's full
[workspace/formal check](https://github.com/ThirdKeyAI/symbi-os/actions/runs/45811149524)
passed.

The corrected test source uses the existing image's Skopeo 1.25.1 and GnuPG in a
read-only, offline, unprivileged container. A new test key signs the exact pinned
manifest; no image layer is recompressed or filesystem extracted. A tiny valid
OCI fixture first passes actual `skopeo copy` policy verification, then must
fail with a missing signature, another key, a different signed identity, and an
altered signature. The real development manifest is signed and independently
checked with `standalone-verify`. No native signing test runs locally.

The installer-only policy retains default reject and every original Docker
release/base rule. It adds one `signedBy`/`GPGKeys` rule for `/inputs/signed`,
requiring the ephemeral public key and the exact test identity plus manifest
digest. This policy is mounted read-only only in the installer. Source layers
retain the original ThirdKey release policy; the boot probe still requires its
exact original bytes and enforcing future-update metadata. No test key/rule is
installed in the OS. Private GPG material is deleted before signing acceptance;
only the public key, signature and bounded observations are retained.

Three additional inert regression tests cover unchanged manifest/blob layout,
tamper/path rejection and preservation of release trust. The updated existing
tests require the signed source and read-only policy mount. All 235 image tests
pass locally at 36,872 KiB RSS, 0.79 CPU seconds and zero swap under 128 MiB/10%
CPU limits. The native signature controls and corrected installation/boot still
need hosted execution; they are not claimed by those fixture tests.

The [source review](source-authentication-review.json) binds the upstream
Skopeo/library versions, local directory signature format and exact-reference
policy semantics. This harness adds no production dependency, signing identity,
policy bypass or release qualification. Actual registry update/rollback controls
and human TCB/release approvals remain separate gates.

## Packaged verifier identity correction

[Run 45815145937](https://github.com/ThirdKeyAI/symbi-os/actions/runs/45815145937)
at `ebb82d6` passed image/blob/directory-source preparation. Its first signer
check returned Skopeo 1.25.1 with Fedora's embedded build commit, while the
guard expected only the version text. It correctly stopped there: no key was
generated, no signature control ran, no disk was created and no installation or
boot occurred. All 24 original files and independent reconciliation are kept.
Signer/image/private storage cleanup passed with no OOM/kill/swap. The same
commit's [workspace/formal run](https://github.com/ThirdKeyAI/symbi-os/actions/runs/45815161057)
passed.

The corrected guard requires the complete observed output, including build
`849f8f0f9443e56435f4302f81ccadcf6a56da21`, and independently queries the exact
installed RPM identity `skopeo 1:1.25.1-2.fc45.x86_64`. It does not accept an
arbitrary suffix or a changed version/build/package. The existing exact image
digest binds the executable. This reported build commit differs from the
reviewed upstream release tag; the source record does not claim reproducible
binary equivalence. A new regression fails before this helper exists and
rejects altered build/version/RPM/architecture values afterward.

With the independent desktop package discovery additions, all 244 offline image
tests pass at 37,656 KiB RSS, 0.83 CPU seconds and zero swap, under the same
128 MiB/10%-CPU cap. Actual signature controls and installation/boot remain
pending the corrected hosted attempt.

## Installed-image boot and separate status collector

[Run 45818340666](https://github.com/ThirdKeyAI/symbi-os/actions/runs/45818340666)
at `30d4ab7` completed bootc installation and booted the actual retained image's
kernel `7.3.4-300.secureblue.1.fc45.x86_64`. The native source-policy positive
control and all four rejection controls passed; the ephemeral private keys were
removed. The guest reported secureblue 45, enforcing SELinux, read-only `/usr`
and `/sysroot`, Btrfs, and only loopback. Its probe then failed at `bootc status`:
upstream's booted status path requires `CAP_SYS_ADMIN` to enter a private mount
namespace. Payload/inventory/deployment checks were not reached. The accepted
boot result remains failed, not an OS or release qualification.

All 87 original files and an independent byte-bound reconciliation are retained
under `docs/security/reports/P0-03-atomic-boot/45818340666/`. Three containers,
loop devices, image, private storage and runroot were cleaned up. Hosted parent
memory reached its ceiling (163,476 max events), with no OOM/kill or host swap;
the QEMU container peaked at 3,151,433,728 bytes, with zero max/OOM/kill events.
The guest's own compressed zram swap is not a claim of zero guest swap.
No after-boot disk digest was accepted on this failed path. The same source's
[workspace/formal check](https://github.com/ThirdKeyAI/symbi-os/actions/runs/45818361831)
passed.

The corrected test uses a separate firmware-generated `s.service` that executes
only `/usr/bin/bootc status --json` inside the disposable VM. Its sole capability
is `CAP_SYS_ADMIN`, with a private mount namespace, no new privileges, no imported
credentials or caller-controlled command, and a 256 MiB/half-CPU/32-task/zero-swap
ceiling. Its only report is a private root-owned file in a fresh `/run` directory.
The installed bootc command uses that namespace for its storage query; global
read-only mounts and SELinux are still checked afterward. This collector's guest
privilege is explicit test infrastructure, not a new product service or agent
permission. No collector capability reaches the observation probe or host QEMU.

The original zero-capability Python probe depends on successful completion of
that fixed collector, verifies its service result and bounded regular output,
and then applies every existing kernel, payload, inventory, trust and deployment
check. It also reports and checks its own empty effective/permitted/bounding
capability sets and no-new-privileges state. The short extra unit fits the same
firmware transport; its input hash is retained. No package or image rebuild is
needed. The exact upstream [status source review](status-source-review.json)
records why the namespace is needed; it does not claim distro binary equivalence.

Two new acceptance tests failed before implementation and now pass. Together
with the strengthened existing report/firmware tests, all 246 image fixtures pass
at 36,360 KiB peak RSS, 0.80 CPU seconds and zero swap under the local 128 MiB/10%
CPU limit. These fixtures do not qualify the native collector; that requires the
next hosted run. No release key, signature exception, new dependency, agent
authorization or journal event is introduced. INV-12 and human TCB review remain
required, as do desktop, sandbox, release and rollback qualification.

## Preserve failed collector diagnostics

[Run 45822682886](https://github.com/ThirdKeyAI/symbi-os/actions/runs/45822682886)
at `3a2600a` completed installation and all five native source-policy controls.
The fixed `s.service` then failed in the VM. Its failure prevented the dependent
observer from starting and triggered immediate poweroff, leaving an empty
structured guest report. The serial output does not identify the collector's
underlying error. This run remains failed; earlier kernel/SELinux observations
are not attributed to it. No additional capability is justified by this result.

All 87 original files (193,041 expanded bytes) are retained with independent
hash-bound reconciliation. Ephemeral signing keys, three containers, loop
devices, image and private storage/runroot were removed. The hosted parent
recorded 162,098 memory-ceiling events with no OOM/kill; the QEMU container peaked
at 2,996,633,600 bytes with zero max/OOM/kill events. Host swap was prohibited.
QEMU powered off with exit zero after 213.60 seconds; that is not boot acceptance.
The corresponding workspace/formal runs
[45822700443](https://github.com/ThirdKeyAI/symbi-os/actions/runs/45822700443)
and [45824324041](https://github.com/ThirdKeyAI/symbi-os/actions/runs/45824324041)
passed at `3a2600a` and the evidence-only `e8db3c7`, respectively.

The diagnostic correction orders the zero-capability observer after the fixed
collector with `Wants` rather than a success-dependent `Requires`. The collector
no longer powers off on failure; the observer retains shutdown responsibility.
Before accepting any output file, it records the collector's exact service
result and at most 40 journal lines / 32 KiB. Duplicate service properties and
oversized diagnostics fail closed. A failed collector still fails every accepted
boot path. The fixed command, sole collector capability, private mount namespace,
observer capability checks, report limits and all resource ceilings are unchanged.
No capability, signature, SELinux or product policy is relaxed.

New regression cases failed before implementation. All 248 offline image checks
now pass under the local 128 MiB/10%-CPU cap: 35,900 KiB peak RSS, 0.79 CPU seconds,
zero swap. They verify evidence retention and continued rejection, not native
boot success. The next hosted attempt must supply the actual collector error or
pass all existing acceptance checks. No dependency or journal event is added;
INV-12 and human TCB review, desktop, containment and release gates remain open.

## Correct the status output creation order

[Run 45827646015](https://github.com/ThirdKeyAI/symbi-os/actions/runs/45827646015)
at `0203139` completed installation and all native source-policy controls. The
new observer retained the fixed collector's exit status **209/STDOUT**, which
occurs before its `bootc` command starts. The original errno is not retained.
The nonce/hash-bound partial report also records kernel 7.3.4, enforcing SELinux,
read-only `/usr` and `/sysroot`, Btrfs, loopback only, empty observer capability
sets and no-new-privileges. Complete boot acceptance still failed before the
payload/inventory/deployment checks. All 87 original files (216,619 expanded
bytes) and independent reconciliation are retained.

The [upstream systemd v262 source review](status-output-source-review.json)
shows `setup_output` opening stdout before `setup_exec_directory` creates the
service's `RuntimeDirectory`. The original path therefore depends on a parent
that does not yet exist at the required point. A new regression fixture
reproduced that missing-parent failure before the correction. This upstream
source review does not claim exact Fedora binary/source equivalence.

The fixed collector now writes `/run/symbi-atomic-status.json`, directly under
the already-existing root-controlled runtime directory. The service umask makes
this a root-only 0600 file. The reader opens the parent with `O_DIRECTORY` and
`O_NOFOLLOW`, requires root ownership and no group/other write permission, then
opens the file relative to that descriptor. Its original no-follow, regular,
root-owned, single-link, size, JSON and successful-service checks remain in force.
The unused service runtime directory is removed. No shell, extra program,
capability, SELinux exception or weaker boot acceptance is introduced.

All 249 offline image fixtures pass at 35,956 KiB peak RSS, 0.80 CPU seconds and
zero swap under 128 MiB/10%-CPU limits. The creation-order and directory controls
failed before implementation. Native acceptance still requires the next hosted
attempt. The collector retains only `CAP_SYS_ADMIN`; the observer and host QEMU
retain empty capability sets. Existing private mount and resource limits remain.

The failed hosted run removed private signing keys, all three containers, loop
devices, the image and private storage/runroot. Its parent recorded 163,416
memory-ceiling events and no OOM/kill; QEMU peaked at 3,183,915,008 bytes with
zero max/OOM/kill events and powered off after 312.64 seconds. Host swap was
prohibited; base guest zram is separate. Workspace/formal
[45827669193](https://github.com/ThirdKeyAI/symbi-os/actions/runs/45827669193)
passed at the same source. No dependency or journal event is added. INV-12,
human TCB review, desktop, containment and release gates remain outstanding.

## Native bootc mount-namespace access failure

[Atomic run 45831330164](https://github.com/ThirdKeyAI/symbi-os/actions/runs/45831330164)
at `ba700f2` completed installation and the positive/four negative native source
signature controls. The output-creation correction let the fixed collector
start bootc. Its retained diagnostic now reports exit 1 while reading
`/proc/1/ns/mnt`: permission denied (errno 13). Bootc's pinned 1.17.1 source
calls its mount-namespace preparation from status and reads PID 1's namespace
before comparing it to the collector's private namespace. This explains the
failing operation; the evidence does not distinguish every kernel/LSM denial
path. No extra capability, SELinux change or weaker acceptance was introduced.

The nonce/hash-bound partial report records the exact product kernel 7.3.4,
SELinux enforcing, read-only `/usr` and `/sysroot`, Btrfs, loopback only and a
zero-capability observer. Full payload, package, trust and deployment checks
were not reached. QEMU powered off normally after 329.65 seconds, with a
3,130,916,864-byte container peak and zero memory-ceiling/OOM events. The parent
recorded 163,072 memory-ceiling events, no OOM/kill, and zero allowed host swap.
Private signing keys, all three containers, loop devices, image and private
storage/runroot were removed. All 87 original files (222,005 bytes) and their
independent reconciliation are retained under
`docs/security/reports/P0-03-atomic-boot/45831330164/`.

The collector design remains open; adding debugging authority simply to make
the test pass is not an accepted correction. Installed image bytes and
qualification gates remain unchanged. Workspace/formal checks passed for
`ba700f2` (run 45831349883) and `2c70e38` (run 45833657032); those passes do not
qualify the failed boot test or a desktop session.

## Rejected non-root status collector

The retained `ba700f2` journal identifies a read of `/proc/1/ns/mnt` as the
failing operation. The attempted correction at `79a0a06` changed the collector
to `DynamicUser=yes` with an empty capability bounding set.

[Run 45850389621](https://github.com/ThirdKeyAI/symbi-os/actions/runs/45850389621)
proved that premise wrong. Bootc 1.17.1 rejected the collector with
`Querying root privilege: This command must be executed as the root user`.
The corrected pinned source review now records the actual order: the OSTree
status path calls `prepare_for_write()`, which calls `require_root(false)` before
the mount-namespace check. The failed run remains unqualified.

All 87 original files and independent byte/hash reconciliation are retained.
Installation and the native source-signature positive/four rejection controls
passed. The nonce/hash-bound partial report records kernel 7.3.4, enforcing
SELinux, read-only `/usr` and `/sysroot`, Btrfs, loopback only and a separately
zero-capability observer. Payload, inventory, trust and deployment acceptance
were not reached. Private keys, three containers, loop devices, image and
private storage/runroot were removed. QEMU peaked at 3,168,980,992 bytes with
no memory-ceiling or OOM events; the parent recorded ceiling pressure but no
OOM/kill, and host swap was prohibited.

## Isolate the fixed collector as PID 1

The replacement keeps the exact `/usr/bin/bootc status --json` command as UID 0
with only `CAP_SYS_ADMIN`, which the pinned bootc path requires. It adds
`PrivatePIDs=yes`. Systemd 262.1 documents that this gives a service a private
PID namespace, makes its executed process PID 1 and mounts a private `/proc`
showing only that namespace. Bootc therefore compares its private `/proc/1` to
itself and takes its existing PID-1 branch. The collector does not receive
`CAP_SYS_PTRACE`, does not see host processes and cannot export authority to the
separate zero-capability observer.

The unit retains a private mount namespace, no-new-privileges, empty ambient
capabilities, root-created 0600 output, fixed command and existing memory, CPU,
task and zero-swap ceilings. It is disposable hosted test infrastructure, not a
product service or agent permission. If PID namespacing or native behavior
differs, the command or existing service-result check fails closed.

The new regression failed before implementation. All 256 offline image fixtures
and staged Python/JSON syntax pass at 36,956 KiB peak RSS in 2.03 seconds with
zero swap. Native installed-image success remains a hosted gate; no OS, desktop,
containment or release qualification is claimed.

## Installed disk booted; full inventory exceeded the generic probe limit

[Run 45869526684](https://github.com/ThirdKeyAI/symbi-os/actions/runs/45869526684)
at `88c49ec` completed the native signature positive control and all four
rejection controls, installed the exact retained generic image to a guarded new
24 GiB Btrfs disk, and booted that disk under QEMU/TCG. The nonce-bound guest
report observed kernel 7.3.4, enforcing SELinux, read-only `/usr`, read-only
Btrfs `/sysroot`, loopback-only networking, a zero-capability observer with
no-new-privileges, and the expected bootc deployment protected by
`containerPolicy`.

The full `rpm -qa` inventory then exceeded the probe's generic 60-second command
limit under its single TCG CPU. Package and payload comparison did not complete.
The accepted controller result therefore remains failed, with
`probe_completed`, `os_qualified` and `release_qualified` false. This run uses
the retained pre-font image from source `23a6c72`; it cannot qualify the current
font-bearing generic lock.

All 87 original artifact files (230,440 expanded bytes) and independent
reconciliation are retained under
`docs/security/reports/P0-03-atomic-boot/45869526684/`. QEMU exited normally
after 374.68 seconds. The fixture signing keys, three containers, loop devices,
loaded image, private storage and runroot were removed; no disk or overlay is
retained. Parent and QEMU cgroups show zero OOM/kill events and zero host swap.

The correction keeps the generic 60-second subprocess limit and assigns only
the complete RPM inventory an explicit 180-second allowance. The observer gets
one full guest CPU instead of half of that single CPU, while its 256 MiB memory,
32-task and zero-swap limits remain. `TimeoutStartSec=420` bounds the enlarged
slow path. A fail-first AST/unit regression requires all three limits; the 24
focused guest/controller tests pass afterward. A current-image hosted rerun and
all remaining desktop, containment, update/rollback and release gates remain
required.

The final serial repository gate passes all 280 image tests plus Cedar, Rust,
supply-chain and formal drift checks in 6.20 seconds at 70,188 KiB peak RSS,
with one Cargo job and zero swap.

## Use the allotted second CPU during full inventory

[Run 46011242361](https://github.com/ThirdKeyAI/symbi-os/actions/runs/46011242361)
passed source authentication and installation, then reached the ordinary
installed-image observer and completed the fixed bootc status collector. The
complete RPM inventory exhausted its existing 180-second allowance while
first-boot services were still active. The incomplete report was rejected,
QEMU exited normally after 608.356 seconds, and the later Landlock boot did not
start.

The container already had a fixed two-CPU quota, but QEMU exposed one CPU under
single-threaded TCG. It used 653.359 CPU seconds without cgroup throttling. The
correction uses `tcg,thread=multi` and an explicit two-core, one-socket,
one-thread-per-core topology. This lets the inventory observer retain its one
full CPU while first-boot services can use the other bounded core. The 1,536 MiB
guest, 3 GiB container, two-CPU quota, 64-task and zero-swap ceilings are
unchanged. So are the full canonical inventory hash/count comparison, its
180-second subprocess deadline, the 420-second unit deadline, offline network
and host-share exclusions. A native rerun is still required.

## Reuse by the Landlock qualification workflow

When the hosted controller receives the fixed `SYMBI_QUALIFICATION=landlock`
mode, it completes this same install and basic boot acceptance first. It then
invokes the separate P0-04 controller for a second offline snapshot boot of the
unchanged installed disk. The second boot adds only a read-only authenticated
source disk and firmware-supplied test services; it does not change the Atomic
installer, local source signature policy, release policy, base image or ordinary
boot result. Its evidence and qualification claim remain separate under
`.cache/landlock-qualification-evidence`.

## Signed update and booted rollback gate

`update-base.lock.json` binds retained generic image run `46296722813`, hosted
artifact `15324711615`, and exact preflight run `46329031662`. The
Atomic workflow downloads both that predecessor and the current image by
artifact ID, then validates workflow commit, name, size, digest and expiry. It
uses the already-loaded current image only as the bounded installer and tooling
environment; the predecessor's opaque OCI blobs are independently verified and
signed by a second ephemeral offline fixture key.

The predecessor is installed to a new guarded regular-file disk. The current
image is exposed through a second read-only raw ext4 backend and an explicitly
paired `virtio-blk-pci` device whose fixed serial is `SYMBIUPDATE`. The guest
waits at most 30 seconds for udev, resolves only
`/dev/disk/by-id/virtio-SYMBIUPDATE`, validates its ext4 type, label and
generated UUID against the hash-bound source metadata, and mounts it at
`/run/symbi-update` read-only with `nosuid,nodev,noexec` inside the update
service's private mount namespace. The service has no boot-time mount
dependency, so a missing device still produces a bounded guest report with the
observed block-device names.
A first disposable qcow2 overlay keeps the valid signature and invokes the real
`bootc switch --transport dir --enforce-container-sigpolicy` through the exact
overlayfs mount and fixed `/run/symbi-update-negative/source` path later used by
the rejection cases. It must return zero, keep the predecessor booted, set the
configured default to the exact staged current digest, and change no other
deployment slot. The controller records both state hashes, then deletes that
qcow2 so the staged change cannot reach another case.

Four independent qcow2 overlays then boot from the untouched installed
predecessor. Each receives the same in-memory source overlay containing the
authenticated manifest and blobs with exactly one control: no signature, a
signature from another key, a signature for another reference, or altered
signature bytes. The same command must return nonzero and the complete
configured image reference plus booted, staged, rollback and rollback-queue
state must remain unchanged. Every rejection must begin with the positive
control's recorded starting-state hash. The controller deletes each qcow2 before
the next case begins.

Three later boots reuse a separate persistent qcow2 overlay: the first stages
the correctly signed current digest, the second proves it booted and queues
`bootc rollback`, and the third proves the exact predecessor booted again.
Every boot requires the expected digest and `containerPolicy` status; only
loopback is present and host swap remains disabled. The ordinary
installed-image boot remains a separate harness mode and disk overlay.

This is a development recovery proof, not release signing. Both fixture keys
are generated offline and their private material is removed. The shipped
default-reject policy remains in each image; the temporary update policy exists
only in the disposable service mount namespace. The earlier Skopeo controls
remain required as source-policy evidence; they do not substitute for these
native bootc attempts. The hosted native VM result is not yet claimed.

[Run 45908852827](https://github.com/ThirdKeyAI/symbi-os/actions/runs/45908852827)
at `a417ed1287e11a7ed0e75f686a078ed4ec0951b8` stopped before QEMU. Artifact
intake, OCI verification, current-source authentication and predecessor
installation preparation ran, then the parent rejected the requested
6,000-second controller deadline because its shared subprocess helper permits
at most 3,600 seconds. Evidence upload subsequently could not traverse the
root-owned update evidence directory. This branch keeps that shared limit
unchanged. A dedicated runner accepts only the fixed offline eight-boot Atomic
controller shape, including its local Podman storage, cgroup, isolation and
exact mount arguments. Its 5,400-second, one-MiB-per-stream bounds leave 20
minutes in the existing 110-minute systemd unit for predecessor preparation
and cleanup. The host wrapper refuses linked or special evidence trees before
use, then reclaims
only the three exact, direct evidence directories after the systemd unit stops
and revalidates them first. The failed run does not establish a signature
refusal, boot, update or rollback result.

[Run 45914576818](https://github.com/ThirdKeyAI/symbi-os/actions/runs/45914576818)
then downloaded both retained images, authenticated and streamed the current
image, and refused before disk installation. Its preflight lock still named run
45901694620, whose complete desktop-image lock hash preceded the current NVIDIA
entry. The exact current lock had already passed preflight 45910498271 at
`4f43555`. The retained
62,578-byte evidence artifact, its GitHub digest, both report hashes, exact
generic image artifact, manifest and resource results were independently
reconciled, and the preflight lock now names that run. The failed attempt used
a zero-swap limit and launched no installer or VM; its failure record recorded
zero peak swap and zero OOM, OOM-kill and OOM-group-kill counters. Native update
acceptance still requires a fresh exact-head run.

## Preserve the SELinux install domain for update operations

[Run 45974190039](https://github.com/ThirdKeyAI/symbi-os/actions/runs/45974190039)
at `c3781ebb990f90f82c2e7982c74fe9eb70ef265b` booted the first disposable
guest, selected mount ID 550 for the authenticated `/dev/vdb` ext4 source and
passed the read-only mount binding. Fixture-source authentication and cleanup
also passed. The update service then invoked `/usr/bin/bootc status --json`
directly from Python. Bootc lacked the SELinux install domain and its fallback
copy failed while assigning `security.selinux`: permission denied. No switch,
rejection case, updated boot or rollback ran, so the attempt remains failed and
unqualified.

The compact [failure manifest](../../docs/security/reports/P0-03-atomic-boot/45974190039/summary.json)
binds the 82,721-byte artifact, its 98 files, critical report hashes and resource
counters. The three-GiB controller and five-GiB parent reached their exact
ceilings, recording 6,651 and 172,673 limit events. Both recorded zero OOM,
OOM-kill, OOM-group-kill and swap. Containers, the loaded image, private storage
and private runroot were removed.

Status snapshots now restart the fixed `s.service` direct collector. Each read
requires a new root-owned 0600 bounded file, a successful active/exited service
result, stable file identity and a sequence-bound hash. Direct status execution
from the Python service is rejected by the controller.

Switch and rollback must see the source, overlay and temporary policy bind inside
`update-o.service`'s existing `PrivateMounts` namespace. A separate mutation unit
cannot inherit that arbitrary mount namespace. The first attempted correction
therefore made `b.service` copy and relabel a bootc executable for use from the
update service. That attempt is retained here as history and is superseded below.

The [pinned source review](selinux-launcher-source-review.json) records bootc
1.17.1's own copy, `/usr/bin/ostree` label and re-exec behavior. Enforcing SELinux,
default-reject signature policy, read-only source binding and all resource limits
remain required. Static review and offline fixtures cannot establish a permitted
domain transition. A fresh hosted run must prove status, switch and rollback
under the installed enforcing policy before any update or OS qualification.

Run 45982201450 reached the fixed launcher preparation under enforcing SELinux,
but `b.service` failed before `o.service` started. The retained artifact did not
include the unit's result fields or journal, so changing the label mechanism
from that observation alone would guess at the failing systemd step.

The next run injects `f.service` as a failure-only diagnostic. `b.service`'s
`OnFailure` starts it; the ordinary boot target does not. Its `ExecStartPre`
requires `b.service` to be in the failed state, then the reporter records exactly
five systemd result fields and a sanitized `b.service` journal excerpt through
the existing virtio report channel. A failed precheck is a unit failure rather
than a clean condition skip, so `OnFailure=poweroff.target` and `ExecStopPost`
retain fail-safe shutdown if reporter validation fails. The launcher cleanup is
still attempted, but its `ExecStopPost` is non-fatal so a late cleanup failure
cannot start the diagnostic after the launcher main process succeeded and the
update service may have run. Both reporter and controller require a nonzero
`ExecMainStatus`.

The excerpt is limited to 24 lines, 512 bytes per line and 8 KiB overall;
control characters and short or long secret assignments are redacted with the
same producer/validator grammar. This includes quoted JSON keys, header values,
separated command-line values and delimiter-bounded token, secret, password,
authentication, JWT, PAT and generic key components. The report is limited to
128 KiB and bound to the diagnostic script's SHA-256. The controller validates
this exact schema and still fails the run. For this failed same-path phase, the
publication step retains only a fixed normalized controller result and a fully validated,
sanitized report. If that report is malformed, missing its diagnostic marker or
fails validation, only the normalized controller result remains; the raw
controller, report, serial and QEMU logs are dropped. Other update evidence
paths are unchanged.
After the write, or if the diagnostic fails, the guest powers off. This permits
one bounded diagnostic rerun and does not qualify an update.

Run 45994106327 at `50a90d27b9478aaf3e72d1dcf1101a1e7a084e9a` made the
failure boundary exact. With `SELinuxContext=system_u:system_r:install_t:s0`,
systemd failed `/usr/bin/install` at `EXEC` with status 203 and then failed the
`/usr/bin/rm` cleanup at the same step. Neither helper started, no copy, relabel
or move completed, and no bootc update action ran. The artifact contains no AVC,
so the specific policy denial remains an inference; the observed failure is the
forced-context helper execution itself.

The bounded follow-up removes `SELinuxContext`, copy, `chcon`, move and cleanup
from `b.service`. The unit now runs only
`/usr/bin/runcon system_u:system_r:install_t:s0 /usr/bin/bootc --version`, with an
empty capability bounding set, a read-only system view and a private temporary
directory. `NoNewPrivileges` is intentionally absent because it can suppress the
SELinux transition being measured. `o.service` still requires the probe, so a
denied transition fails before any update action and `f.service` retains only the
bounded transition-probe result and journal.

The probe runs before the Python guest can hash its executables. Its success
therefore proves only that the installed policy permits this exact explicit
transition and that the nonmutating bootc version command returned successfully;
it does not validate the later bytes and does not qualify an update. After the
probe, `update_guest.py` opens `/usr/bin/runcon`, `/usr/bin/bootc` and
`/usr/bin/ostree` without following final symlinks, requires root ownership and
mode 0755, and hashes stable file identities. From the already-open runcon file
descriptor it also reads `security.selinux` and requires the exact generic
executable label `system_u:object_r:bin_t:s0`; bootc's label must equal ostree's
exact `install_exec_t` label. A different or malformed runcon label prevents a
successful transition record and any mutation. This rules out a
transition-bearing runcon executable making the service probe appear to prove an
explicit transition from its original domain. Every switch or rollback then
uses the same fixed runcon context and bootc path inside `o.service`'s private
mount namespace, with all three inputs revalidated before and after execution.
No temporary launcher remains to clean up. The mutation service's capability
set is unchanged because this diagnostic does not establish the complete
capability requirements of bootc, ostree, mounts and deployment writes.

An explicit `runcon` does not bypass SELinux authorization. Fedora policy issue
[#3349](https://github.com/fedora-selinux/selinux-policy/issues/3349) identifies
the missing `unconfined_service_t` install transition, while the proposed policy
change [#3327](https://github.com/fedora-selinux/selinux-policy/pull/3327) adds the
full domain-transition interface rather than only a default selector. The hosted
probe may therefore fail; that failure is the intended fail-closed diagnostic.
Red Hat Bugzilla
[#1413536](https://bugzilla.redhat.com/show_bug.cgi?id=1413536) documents that
runcon should retain the generic executable label rather than a special
transition-bearing label.
Only a successful probe followed by the complete switch, refusal, reboot and
rollback sequence can advance this gate, and it still cannot qualify the OS.

Run 46004435476 at `658964d475c2f431abb96ab37d784c427fccfc0c`
reached the first same-path-positive VM but produced no nonempty phase report.
The missing-report branch proves that QEMU exited zero, while the outer cgroup
recorded zero OOM, OOM-kill and swap events despite heavy reclaim at its 5 GiB
limit. The retained publisher then reduced the failure to a generic controller
sentinel and discarded the private serial and QEMU logs, so this artifact cannot
establish the native transition result. The guest and transition-failure writers
also performed one unchecked unbuffered write. They now retry short writes and
fail on a zero or invalid result before systemd can request poweroff.

A recurrence retains only a content-free structured diagnostic. It binds the
exact same-path command hash and zero exit, fixed report and log names,
absent-or-empty report identity, injected input hashes, cleanup state and bounded
resource counters. Raw serial, QEMU output and private overlays remain excluded.
The compact audited summary is `missing-report-review.json`; this instrumentation
does not relax acceptance or claim that the SELinux transition succeeded.

Run 46011664138 produced the bounded transition report and stopped before every
update action. The fixed explicit `runcon` probe exited 126, but the retained
journal contained no AVC. Status 126 alone does not identify the denied SELinux
source, target, class or permission and must not be used to write an allow rule.

For a failed probe, `b.service` now reads `/proc/self/attr/current` with a fixed
`/usr/bin/cat` `ExecStartPre` immediately before its unchanged `ExecStart`. The
failure reporter finds exactly one JSON journal record for that executable,
unit and systemd invocation, identified by `cat`, its trusted PID and stdout
transport rather than a non-guaranteed `_EXE` field. It retains the validated
context, journal receipt time and a cursor hash. A separate query selects
current-boot audit and kernel AVC denials whose message names both `runcon` and
`/usr/bin/bootc`.

Each AVC must be enforcing, match the failed main PID and fall between the
main-process timestamps plus a 120-second journal receipt margin. The margin
does not treat receipt order across stdout, audit and kernel transports as
execution order. Its source must be either the observed service context or the
requested `install_t` context, covering both a denied domain transition and a
later entrypoint or file check. The report retains only the audit serial,
transport, receipt time, PID, command, path, source and
target contexts, class, permissions, enforcing flag and cursor hash. It retains
no raw cursor, raw AVC message or unrelated field. More than 24 source records,
more than 32 AVC records, duplicate JSON keys, malformed fields, an overlong
record, a permissive denial or any identity/time mismatch rejects the report.

The controller validates the same schema and correlations before publishing the
sanitized report, then fails the phase as before. The update service cannot run
after probe failure. This diagnostic changes no SELinux policy, signature rule,
resource limit or qualification claim. A fresh hosted run must identify the
actual denial before the launcher design changes.

The same-path positive VM also exposes a second, isolated virtio-serial port for
collector progress. The failure reporter opens that port once with
`O_NONBLOCK`; absence, a short write, `EAGAIN`, close failure or any other
auxiliary error disables progress reporting without delaying or masking the
primary transition report. Other update VMs do not expose this port. The
positive host bounds it to 16 KiB and treats its raw JSONL as private
intermediate data.

After the fixed environment and runner-identity checks, the reporter emits a
canonical receipt and then one ordered receipt before each fallible operation:
service properties, source journal, monitor binding, identity correlation, AVC
journal, bounded journal, report construction and primary report transfer. A
terminal event contains only a fixed failure kind, or the byte count and
SHA-256 of a completed primary report. Sequence numbers, field types, runner
hash, order, canonical encoding and false qualification claims are validated
exactly. A complete valid prefix survives a partial or malformed suffix; only
the suffix byte count and SHA-256 are published. Raw progress, serial, QEMU
output and overlays are never published by this path.

The primary report remains authoritative. A valid primary transition report is
accepted even if auxiliary progress is absent or malformed. When the primary
report is absent or empty, the publisher binds normalized progress to the exact
positive command, endpoint observation, QEMU exit, input hashes, cleanup state
and resource counters. An invalid first progress event cannot suppress the
independently validated content-free missing-report diagnostic. Every such path
still fails the gate and makes no transition, update, release or OS claim.

A service can also report a clean systemd exit before the collector has written a
terminal event. For a persisted nonterminal state, stop-post now converts only
exact `SERVICE_RESULT=success`, `EXIT_CODE=exited`, `EXIT_STATUS=0` metadata into
the existing `service-exit` emergency frame. The frame preserves the last stage,
fixed command hash and any validated content-free command result already saved in
the private state file. Inconsistent success metadata becomes
`service-protocol`; a completed or previously recovered state emits nothing.

## Dedicated image-owned update domain prepared

The retained `runcon` experiments above established the failure boundary but
are no longer the proposed execution path. The current patch builds a minimal
`symbi_atomic_update` SELinux module into the image. Systemd may enter only its
dedicated controller domain through the root-owned compiled
`/usr/libexec/symbi-atomic-update` entrypoint. That launcher accepts exactly the
nonmutating `--probe` operation or `--advance` with the two fixed systemd
credential paths. The Python controller is installed read-only in the image;
it is no longer transported as a firmware credential.

The controller can enter `install_t` only by executing the separately compiled,
image-owned `/usr/libexec/symbi-bootc-transition`, labeled with the dedicated
`symbi_bootc_transition_exec_t` type. Bootc and ostree retain their shared
`install_exec_t` label, for which the module deliberately defines no controller
transition.
That bridge accepts only `probe`, `negative`, `positive` or `rollback`, maps
each name to a fixed bootc argument vector, and rejects every other path or
argument. Before executing bootc it verifies its own exact `install_t` context
and writes an operation-and-manifest-digest receipt to a caller-created pipe.
It then sets `FD_CLOEXEC`; the controller accepts the receipt only after the
pipe reaches EOF at exec. Switches bind the selected new manifest digest and
rollback binds the exact predecessor digest.

If the launcher's fixed controller `execve` fails, the launcher reports only a
fixed execution-failure class. The failure-only service binds its AVC query to
the exact absolute launcher, controller or Python path, the expected source
domain, and the main process PID and time window. It retains only the existing
bounded, redacted diagnostic. It does not run an alternate transition or
authorize a bootc operation.

At that revision, the installed-image inspection, retained preflight, guest
expectation and host validator each required a complete launcher, bridge,
controller, manifest, source-hash, SELinux-label and expanded-policy identity.
Predecessor run `46296722813` had that complete retained identity. Then-selected
current run `46297906894` had exact current-image preflight `46540377417`,
including the complete installed controller identity and matching controller and
policy source hashes. The production host validator compared both complete
identities before any predecessor artifact validation, unpacking, installation or
guest update effect. That prerequisite was satisfied at the time; neither
preflight established an update, rollback, OS or release claim.

At that revision, the hosted update gate could consume predecessor run
`46296722813` and its canonical preflight `46329031662` together with
then-selected current run `46297906894` and preflight `46540377417` for the
signed switch, refusal, reboot and rollback attempt.

The module adds no generic `unconfined_service_t` to `install_t` transition. A
bounded complete query inventories every process `type_transition` from
`symbi_atomic_update_t` and records every rule whose destination is `install_t`.
The manifest and all installed-image, guest and host validators require that
inventory to contain exactly the dedicated `symbi_bootc_transition_exec_t`
bridge rule. A shared `install_exec_t` rule or any other executable-type route
to `install_t` fails closed. It grants the controller neither policy-load nor
enforcement-changing authority. Both desktop workflow event filters include the
controller and policy sources. It does not enable a fallback, load policy at
runtime, execute a local privileged test, or claim update, rollback, release or
OS qualification. The 118 focused policy and update fixtures and the bounded C
and Python static checks pass with zero process swap. Static checks and fixture
tests cannot prove the native domain transition. After the boundary receives
human approval, disposable hosted image build and preflight must establish the
installed policy and controller identity; a later exact predecessor/current
pair must complete probe, signed switch, signature refusal, reboot and rollback
under enforcing SELinux.

## Private image-owned interpreter after the native execute denial

Atomic run `46546166941` at
`83f34b964f487d902a9484208f78063afa0567e0` reached the dedicated controller
domain, then the launcher's fixed `execve` of `/usr/bin/python3` failed with
`EACCES`/`EPERM` and status 126. The guest never ran the Python controller, so
it performed no probe, switch, refusal case, reboot or rollback. The retained
bounded diagnostic identifies execution of the generic `bin_t` interpreter as
the first failed boundary.

A proposed grant for controller execution of all `bin_t` files was rejected by
automatic approval review because it would let the update domain execute the
entire generic system-binary class. The replacement keeps that authority bound
to one image-owned file. Image construction copies the pinned base
`/usr/bin/python3` bytes to `/usr/libexec/symbi-atomic-python3`, with a fixed
root owner, 0755 mode, single regular-file identity and 32 MiB ceiling. The
offline headless builder produces the same fourth bounded artifact from its
pinned base. The file receives the dedicated
`symbi_atomic_python_exec_t` type; the controller gets `execute` and
`execute_no_trans` only for that type. The expanded-policy contract explicitly
rejects either permission on `bin_t`.

The manifest and source, installed-image, guest and host validators now bind
the interpreter's fixed path, SHA-256, mode, owner and SELinux label. The
launcher and AVC diagnostic accept only that private path. Existing checks for
the singleton bridge transition, forbidden controller process permissions,
policy loading and enforcing-mode changes remain in place. The service
hardening and no-new-privileges settings are unchanged.

The changed launcher, policy and four-artifact inventory invalidated the prior
controller identities and retained headless build inputs. The live headless
contracts are reset to pending discovery with every qualification claim false;
the old package and image evidence remains historical only. Generic image run
`46694026092` and exact preflight run `46697027185` establish the frozen schema-2
predecessor side. Selected successor run `46728112092` has the same canonical
controller identity, but its exact preflight remains pending. The retained older
schema-1 predecessor and its preflight cannot satisfy the fresh equality gate. A
fresh preflight for the selected successor and schema-2 controller-identity
equality remain required before another signed switch/refusal/reboot/rollback
attempt. The focused source,
installed-identity and runtime suites pass 22 tests in both normal and optimized
Python under a 256 MiB address-space cap on one CPU. These local tests do not
establish a native SELinux transition or an OS result.

## Pre-download update-controller compatibility

Hosted run `46615755230` authenticated selected current image run
`46594762002` and passed the fixture signature positive and negative
controls, then failed closed before predecessor installation. The retained
predecessor has a schema-1 controller and the current image has the schema-2
private-interpreter controller. No guest update or rollback action ran.

The workflow now loads the byte-bound predecessor reports and current preflight
before artifact download, validates each complete controller identity, and
requires exact schema-2 equality. The production update host repeats that
comparison before installation. This turns a known incompatible pair into a
small metadata-only failure while keeping legacy controllers ineligible. The
next qualifying attempt needs two distinct images with the same schema-2
controller identity.

## Variant-owned ancestry-bound successor path

`image/desktop/update-successor.json` freezes current reviewed generic image run
`46694026092` and its exact preflight `46697027185` as the proposed predecessor. The plan
binds the complete development-image record, both source-lock hashes, manifest
digest, canonical preflight reports and the full schema-2 controller identity.
Its successor image and preflight slots remain explicitly unselected, and every
qualification claim remains false. No ancestry receipt is retained for that
unselected successor. The existing generic schema-2
`update-base.lock.json` remains selected only as an exact grandfathered state:
its complete canonical value and the active generic image identity must match.
New generic or NVIDIA proposals use schema 3 and cannot use legacy producer or
controller identities.

The earlier frozen predecessor run `46594762002` and candidate run
`46694026092` were explicitly abandoned before any ancestry receipt, schema-3
proposal, update, reboot or rollback attempt. They produced no update,
rollback, OS, signature or release qualification. Their retained image and
preflight reports remain historical. Re-freezing preserves the same controller
identity and makes the next branded image the distinct, authority-free
successor candidate.

Each desktop build consults only its variant-owned successor plan. If that plan
exists, the build validates the frozen image and preflight before assembly and
adds `/usr/share/symbi-os/update-successor.json` to the prepared payload. That
bounded marker binds the new source commit and variant to the predecessor's
source, run, artifact, image, manifest and controller identities. The marker
deliberately changes the successor filesystem, so the new image cannot reuse
the predecessor image ID. It grants no runtime authority and does not change
any controller source. No NVIDIA plan is currently selected, so NVIDIA builds
receive no marker and NVIDIA update/rollback remains unavailable.

After the successor image evidence is reviewed and selected in
`desktop-images.lock.json`, run and reconcile its read-only Atomic preflight.
The reviewer must then generate one retained ancestry receipt from a complete,
non-shallow local checkout of the reviewed repository. The producer disables
lazy fetches, replacement refs, grafts, and commit-graph acceleration, accepts
only full commit IDs, proves that the frozen predecessor is the exact merge
base and ancestor of the selected successor from raw commit objects, and writes
only the selected successor run's fresh retained path:

```sh
python3 -B -m image.atomic.git_ancestry --root "$PWD" \
  --variant generic \
  --predecessor "$PREDECESSOR_SOURCE_COMMIT" \
  --successor "$SUCCESSOR_SOURCE_COMMIT" \
  --successor-run "$SUCCESSOR_IMAGE_RUN" \
  --output "$PWD/docs/security/reports/P0-03-desktop/$SUCCESSOR_IMAGE_RUN/git-ancestry.json"
```

Review and retain those exact bytes with the successor evidence. Only then may
a reviewer run:

```sh
python3 -B -m image.desktop.update_successor --root "$PWD" \
  --variant generic propose \
  --ancestry-receipt "$PWD/docs/security/reports/P0-03-desktop/$SUCCESSOR_IMAGE_RUN/git-ancestry.json" \
  --output /absolute/fresh/update-successor-proposal
```

The proposal command authenticates the frozen predecessor again, validates the
selected successor and its image-owned marker, requires distinct source, run,
artifact, image and manifest identities, revalidates the retained receipt
against the local Git graph, and requires exact equality of both complete
schema-2 controller identities. It emits a private-mode schema-3 candidate
update-base lock and a false-claim receipt into a fresh directory. The candidate
binds the retained receipt's path, byte length, SHA-256, repository, variant,
predecessor and successor. It does not modify the checkout. The reviewed
candidate and receipt must be committed before the Atomic workflow can download
either large image or attempt the signed switch, four refusal cases, updated
boot and booted rollback. Missing variant-owned plans, preflights, locks or
receipts fail closed and never resolve to the other variant.

Only an all-gates-passed hosted result may emit the strict OS-control report.
That separate report identifies `OSI-012`, route `atomic_update`, and only the
`bootc` and `containers_image_policy` backends. It is scoped supporting evidence
for signed and pinned Atomic image handling, not a full control promotion. The
guest report cannot make that claim, and neither the frozen plan nor a
rollback-lock proposal carries a control ID. `docs/security/controls.json`
remains `untested` until the hosted report exists, is independently reviewed and
is attached as partial evidence through the catalogue's exact report schema.
