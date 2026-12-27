# Container engine choice and qualification

P0-05 chooses Fedora **moby-engine** plus its Docker CLI for the initial image.
This matches the pinned Symbiont Docker API and gVisor integration. Podman's
Docker-compatible socket is not selected or treated as equivalent without its
own qualification. Podman can still be an image-build tool on a separate runner.

Fedora's [package catalogue](https://packages.fedoraproject.org/pkgs/moby-engine/moby-engine/)
lists the engine and related Docker CLI package. Exact RPM NEVRAs, dependencies,
repository keys and package hashes must be locked for the selected P0-03 base;
the mutable package catalogue is not a release pin. The separate
`container-runtime` discovery profile now prepares those exact candidates on a
hosted Fedora runner without installing them. Select it manually from the
existing Fedora package discovery workflow; ordinary `main` and pull-request
runs continue to use the `hyprland` profile. The workflow validates the selected
choice before passing it as a quoted argument to the wrapper, which also checks
its profile allowlist. Because the selected base already contains the three
requested engine packages, this profile uses `dnf5 download --resolve --alldeps`
with a private destination and the exact installed root NEVRAs. The downloaded
set remains a candidate until its roots match, every RPM signature passes, and
an RPM test transaction resolves against an empty private RPM database using
only that set. The database is selected directly instead of changing root, so
the read-only discovery container keeps every Linux capability dropped. The test
transaction executes no scripts and installs nothing.
Because the read-only container reports no installable root space, the test
transaction skips RPM's disk-space check; package bytes are bounded separately,
and dependency and file-conflict checks remain enabled.

Hosted run 46763250758 passed that passive closure check at exact head
`8ce36daa2fc44aad6952276a022498b5f4fe63fe`: all 108 signed RPMs totaling
116,891,715 bytes passed the offline transaction, package inventories stayed
unchanged, and both negative controls passed. This is candidate evidence only.
It does not install packages, select gVisor, create
`fedora-runtime.lock.json`, or set `os_qualified` true.

## Candidate image installation

The P0-05 derivation is selected independently for each desktop variant.
Generic retains the historical candidate and image-selector filenames; NVIDIA
uses `fedora-runtime-candidates-nvidia.lock.json` and
`fedora-runtime-image-nvidia.lock.json`, distinct artifact names, and an OCI
archive named for NVIDIA. Producers and consumers require the same explicit
variant at every step. Missing NVIDIA candidate or image selectors block the
run; no generic selector or artifact is consulted. The current tree contains
only the reviewed generic selections, so NVIDIA P0-05 stays fail-closed until
its source-bound candidate and derived-image selectors are reviewed.

`fedora-runtime-candidates.lock.json` selects successful discovery run
`46763250758` at exact source commit
`8ce36daa2fc44aad6952276a022498b5f4fe63fe`. It binds the workflow and
repository identities, the 108 signed RPMs (116,891,715 bytes), candidate
artifact `15548204884` and evidence artifact `15548830628` by exact byte count
and SHA-256. The separate `Container runtime candidate image` workflow
authenticates those API records and the retained desktop OCI before extracting
anything. It also rechecks the discovery summary, input bindings, complete
closure manifest, Fedora key and gVisor's signed repository metadata.

The candidate now binds the shared generic desktop selection, desktop-image
run `46728112092` and artifact `15533213663`. Its producer-bound controller
inputs authenticate the 88,016-byte, 2,184-row inventory while
`retained_from_run_id` preserves the older inventory byte witness. Validation
requires the current producer, manifest and controller-input digest to match
those exact inventory hashes before any hosted artifact ZIP is downloaded. This
alignment makes no installation or qualification claim.

The hosted build has no network and one job under a 2 GiB, one-CPU, zero-swap
subtree. The 108-RPM empty-database closure is provenance and solvability
evidence; it is not treated as an install delta because it contains clean-root
provider choices that differ from the Secureblue variant. The build verifies
every RPM signature again, binds the retained 2,184-package source inventory,
and requires the exact `moby-engine`, `docker-cli` and `container-selinux` NEVRAs
in both the signed closure and source image. The reviewed RPM transaction is
empty: before and after inventory hashes must match, and no addition or
replacement is allowed. The authenticated gVisor files and reviewed daemon
configuration must have absent destinations and are copied without executing
runsc. A read-only, unprivileged probe then checks the unchanged package
inventory, exact roots, file hashes, ownership, modes and daemon configuration.
Any future source-aware additive RPM transaction requires a separate reviewed
lock and hosted evidence; this candidate cannot infer one from the clean-root
closure.

Buildah reports the install `RUN` leaf-local value as `pids.max=max`, but that
leaf is a strict descendant of the separately created and revalidated 128-task
build parent. Cgroup v2 hierarchy therefore keeps the effective ceiling at 128.
The build uses `--cgroupns=host` only so `/proc/self/cgroup` exposes the canonical
descendant path that the outer controller rebinds; it is a visibility increase,
not a resource-limit authority. The build remains capability-reduced,
networkless and under `no-new-privileges`. A future runtime change that cannot
prove the exact descendant and parent records fails closed.

The Ubuntu fixture process has a nonzero UID and lacks direct DAC write
permission to the checkout and root-owned authority inputs. Its Docker-group
membership can nevertheless direct the root daemon to mount and modify host
paths, so it is root-equivalent on that disposable qualification host. It is an
orchestration identity, not a containment boundary. The host is single-purpose,
the daemon uses attempt-bound storage and namespaces, and every container and
daemon must be gone before acceptance. The actual containment claims come only
from the runtime probes, six fixture reports and the later native/escape gates.

The workflow emits a derived development OCI and `fedora-runtime.lock.json`.
The contract records before/after inventory hashes and is accepted by the same
fail-closed validator used by native preflight. It deliberately keeps
`qualified`, `os_qualified` and `release_qualified` false. A successful image
build establishes installation evidence only; daemon startup, the six native
fixture runs, managed route, escape suite and required review still block P0-05.

### Native consumer binding

`fedora-runtime-image.lock.json` is the reviewed selector slot for generated
output. It is currently the canonical pending schema-2 slot: producer, artifact,
manifest, archive and source-image identities are null, and every containment,
OS, signature and release qualification claim remains false. A successful
current-source producer and a separate reviewed selector proposal are required
before the native workflow can consume a derived image.

The source binding records the exact desktop run, tested commit, artifact,
manifest, OCI image and controller-input digest used by the producer. Before
observing disk capacity, printing transfer values, calling artifact APIs or
downloading bytes, the native workflow compares every source field with the
current P0-03 generic selector. Historical predecessor selectors return
`stale-container-runtime-source-image`. The same comparison runs again at
metadata intake, download completion and bounded consumption. Downstream
manifest and contract checks remain defense in depth; they do not make the
predecessor artifact eligible.

From a pending slot, after the producer has actually passed, the
`record-selection` subcommand in
`image.container.native_image_inputs` accepts the real GitHub run metadata,
artifact metadata and downloaded artifact ZIP. It verifies the successful
manual workflow through the attempt-specific run endpoint, repository, head
commit and branch, artifact ID/name/size/digest, the generic-only generated
manifest, false signature/qualification claims, the complete OCI archive hash,
the producer-recorded OCI identity and the generated `fedora-runtime.lock.json`.
The normal contract validator then
rechecks the signed Fedora closure, selected signed gVisor repository package,
unchanged source inventory and installed file hashes. The command prints a
reviewable replacement selector; it does not modify the committed selector.

GitHub artifact metadata does not expose the run attempt. The gate therefore
does not claim an independently authenticated artifact-to-attempt relationship:
it authenticates the selected attempt record and separately binds the exact
artifact ID, run ID, head commit, repository, byte count and digest. The
selected bytes remain exact, while the attempt association remains a review
constraint until the producer emits an attempt-bound manifest field.

The manual `container-selector-proposal.yml` workflow performs the large-byte
review step on a hosted runner. It accepts only an exact successful
same-branch producer that is an ancestor of the reviewed selector commit,
requires a complete bounded API inventory and one unexpired artifact with
authenticated size and digest,
checks disk capacity before transfer, and runs the same complete
`record-selection` validator used offline. The large ZIP is removed before
upload. Only `producer-run.json`, `producer-artifact.json`,
`selector-proposal.json` and `selector-proposal-receipt.json` are retained for
cold review. The workflow never edits
the committed selector and cannot assert containment, OS, signature or
release qualification. The same path handles native fixture OCI selection.

The superseded proposal artifact `15472199959` is 4,120 bytes with SHA-256
`797cba46119ef1a0604b939d4178ce0e20c09cb5289854abaebf8e2e7cc891f7`.
Its exact `selector-proposal.json` has SHA-256
`0958b60933cf06f1ebad0d1f56fef73677101404dbf7e237628577d7129e3e2b`.
Its development-image artifact was `15472619299`, 4,267,938,564 bytes
with SHA-256
`8b69e19025fefa3c90a5559fb77d59d640384ebffdc62ad2c157ac5c28d41e2e`.
Those identities are retained as historical evidence only. The current
pending selector does not authorize their transfer or native testing.

After a current-image derivative is built and reviewed, the native workflow
will record a structured pre-transfer result and requires 30 GiB free before transfer: the
13 GiB maximum artifact ZIP, 12 GiB maximum streamed OCI and a 5 GiB margin. It
then downloads only the selected attempt record and artifact, and rechecks
space before extraction. A one-CPU, 1 GiB, zero-swap, 30-minute hosted input
unit streams the OCI without unpacking its filesystem and retains the generated
contract beside it. Its record binds the hosted source/run identity, cgroup and
zero-OOM observation; native preflight also requires the successful final unit
result and zero swap. Wrong run, head, artifact, ZIP/manifest/contract/OCI hash,
signature claim, variant, linked path or resource record fails before an install
disk is allocated.

The hosted download boundary keeps the Actions credential out of repository
validators. Each wrapper copies the credential from its dedicated environment
slot, removes every token variable, validates the selector and disk gate, and
reintroduces the credential only to the timeout-bounded API side of each
download pipeline. API records are
limited to 4 MiB. Artifact responses are descriptor-written as new mode-`0600`
cache members under a hard ceiling and, when selected, must have the exact
recorded byte count and SHA-256. Empty, oversized, truncated or changed streams
are removed before the transfer failure is retained. The derived-image producer
also validates its signed closure and current source-image binding before it
creates the download cache or makes an API request.

The hosted Atomic controller now binds the next stage. Once the reviewed slot
contains a real selected producer, it loads only that streamed OCI archive,
requires the selected image ID and manifest digest, verifies the opaque OCI
layout, and applies the existing ephemeral offline test signature with its
positive and negative policy controls. It then uses the existing `bootc`
installer and first offline QEMU boot. The booted guest checks every runsc path
and hash plus `/etc/docker/daemon.json` from the generated
`fedora-runtime.lock.json` using descriptor-relative traversal that rejects
links in every path component; it also requires the unchanged source RPM
inventory.
The native container wrapper retains a 4 GiB hard cap, two CPUs and zero swap.
The Landlock wrapper instead starts memory pressure at 4 GiB and has a 5 GiB
hard cap, with the same CPU and swap bounds. On a future successful
observation, it will record only a candidate boot pass: `qualified`,
`os_qualified` and
`release_qualified` stay false, and `native-fedora-six-run-matrix`, managed-route,
escape-suite and review blockers remain. This stage does not invoke the
daemon/fixture controller, and no fixture profile runs. Its bounded evidence
will record `candidate_boot_passed=true`, run cleanup, and then leave the overall
qualification workflow nonzero until the six-profile controller and remaining
gates pass.

The committed pending selector permits no derived-image transfer. A successful
current-source producer and separately reviewed proposal must select exact
bytes before candidate install/boot, the native second qualification boot and
the six-profile controller can run. No native-containment result can be
inferred until those stages pass.

`gvisor-inputs.json` fixes release `release-20261123.1`, its commit and tag
object, the complete x86_64 bzip2 archive, the publisher checksum list, license,
and every archive member. The passive hosted intake refuses aliases, duplicate
paths, links, special files, privileged modes, changed payloads and unexpected
members. It neither extracts nor executes the archive. The tag and commit are
unsigned and no GitHub attestation was found, so this candidate remains
unselected and cannot establish release or OS qualification by itself.

`daemon.json` is a reviewed configuration input and is never installed or
enabled on the host. The hosted candidate-image stage installs its exact bytes
only after the signed package closure and gVisor payload pass. Native
qualification must validate it with the exact `dockerd --validate --config-file`
executable before starting the daemon. It selects systemd cgroup v2, SELinux, seccomp's
default profile, no-new-privileges and explicit `runsc` registration; live restore
is off because daemon loss can otherwise outlive worker cleanup. It does not set
`hosts`, avoiding conflicts with the package's socket activation. Qualify that
the final unit exposes only its Unix socket and no TCP listener.

The daemon socket grants host-level control. Restrict it to the trusted runtime
service account and administrator; do not add desktop users or agents to its
group. Never mount it in workers, expose it through a broker, or put registry
credentials into worker homes. The final runtime account/unit and SELinux policy
belong to the implementing runtime cards and must be reviewed before enabling
production services. Missing runsc, SELinux denial or daemon errors fail; no
fallback to unconfined Docker/Podman or permissive SELinux is allowed.

## Prepared guest probes

Use the same two-vCPU, 2 GiB, isolated Fedora guest procedure as
[Landlock qualification](../qualification/README.md). Stage an authenticated
fixture OCI image containing `/usr/local/bin/python3` and Git; it must have no
anonymous image volumes or secrets. The scripts never pull an image themselves.

```sh
python3 image/qualification/containers.py \
  --variant "$SYMBI_IMAGE_VARIANT" \
  --source "$PINNED_SOURCE_CHECKOUT" \
  --fixture-source "$REVIEWED_MERGED_FIXTURE_CHECKOUT" \
  --binary /usr/bin/symbi \
  --expected-binary-sha256 "$VERIFIED_BINARY_SHA256" \
  --expected-runsc-sha256 "$VERIFIED_RUNSC_SHA256" \
  --fixture-ref "$VERIFIED_FIXTURE_REFERENCE_WITH_DIGEST" \
  --image-ref "$VERIFIED_OS_REFERENCE_WITH_DIGEST" \
  --output "$NEW_PRIVATE_EVIDENCE_DIRECTORY"
```

The driver checks source/binary/deployment identities, daemon prerequisites and
the cached fixture digest. It creates one runc and one runsc probe **sequentially**,
each limited to 0.5 CPU, 256 MiB with no extra swap, 32 PIDs and 16 MiB scratch.
Before starting, it inspects immutable container/image IDs, non-root UID, private
namespaces, capability drop, read-only root, network-none and resource limits.
It verifies useful scratch work and several denials, then removes only its own
container and confirms cleanup. Proxy settings and image environment values are
excluded from retained daemon/inspection metadata.

It then runs the reviewed upstream filesystem-grant, source-broker and Git-source
drivers from merge `cd4b34282ade880c8ac3d5136d31ff80cde92794`, separately
from the installed runtime's exact source checkout. That merge retains PR 24's
driver bytes and adds PR 25's serialized lifecycle CI. Each complete driver runs
once with runc and once with runsc. Validation requires the exact 9/9/14
supported case sets, the selected runtime in actual worker observations,
unchanged source, binary, deployment, runsc and driver hashes, and empty worker,
lease and container state after every run. Failure is retained; discard the VM
after an uncertain creation/cleanup or timeout. No global Docker prune, daemon
restart or host-policy change is performed.

These six runs are infrastructure probes and bounded tool-worker fixtures. The
report keeps `qualified: false` even if all six runs pass. The reviewed drivers now have
an explicit gVisor selector and must observe runsc; the daemon default remains
runc. Those six runs alone do not exercise the shipping managed route, its broker
socket transport or the OS escape suite.

The controller source now pairs each backend with a narrower observed-negative
probe. It owns positive-control TCP, UDP, abstract Unix and filesystem Unix
listeners plus synthetic private-file controls, then independently requires no
worker delivery or access and confirms removal by its exact container name.
`controller_escape_negatives_passed` is intentionally separate from
`escape_suite_qualified`: only the former can be set by these probes. A compact
`qualification.json` retains the matrix, observations, hashes and cleanup; raw
reports and private controls remain on the discarded guest overlay.

The native fixture OCI is preserved as the exact selected artifact from run
`46547608569`. The reviewed `native-fixture-image.lock.json` binds its producer,
artifact, manifest and archive digests while keeping every qualification claim
false. It is also bound to merge
`cd4b34282ade880c8ac3d5136d31ff80cde92794`, its tree and the three driver
hashes. A selected intake authenticates the producer run and artifact API
records, expiry and repository IDs, exact ZIP bytes and members, the inner
archive and the bounded manifest. It then verifies the manifest-derived image ID
and repository digest against the OCI layout. The consumer run has its own exact
identity and need not equal the earlier producer commit. The producer built,
removed, cold-loaded and retained the OCI; the native qualification consumer
gate remains open work.

A standard-library streaming exporter is wired behind the reviewed public
package selection and the schema-3 `native-fixture-build.lock.json`
`artifact-ready` gate. It
converts one Docker-save image only after checking the ordered uncompressed
layer `diff_id` values, Linux/amd64 configuration, current manual-run identity
and output cleanup. It writes byte-stable gzip/tar output for identical
Docker-save input bytes, independently passes the result through the same
bounded OCI unpacker as the consumer, and permits at most a 64 KiB manifest,
512 MiB compressed OCI and 1 GiB expanded OCI.

The exporter binds three pairwise-distinct digests. `D0`, recorded as
`initial_target_digest`, comes from `--iidfile` and must equal the initial
Docker inspect `Id` and `Descriptor.digest`. `C`, recorded as `config_digest`,
is the selected source manifest's config digest. `G`, recorded as
`generated_target_digest`, is the deterministic generated manifest digest and
carries a source-target annotation for `D0`. A cold load must resolve both
Docker inspect `Id` and `Descriptor.digest` to `G`, with the exact repository
digest `localhost/symbi-ci/native-fixture@G`.

The fixture Dockerfile consumes only the exact selected package archives and
builds with `--network=none`. The prerequisite binds the selected
package lock at SHA-256
`dd0d73ddf90ecc25bf3169b4ea185ac0bee31505bca0b6a7a0af88233518b6a4`
and the native contract's merge
`cd4b34282ade880c8ac3d5136d31ff80cde92794`, exact tree and driver hashes.
Preflight first validates the complete selected package lock and then requires
those exact lock bytes. It authorizes one run to install offline,
pass all six profiles, export deterministically, remove the tested image and
cold-load the generated OCI by `G`. Cold-load success is required later in that
same run; it is not pre-existing evidence. Every selection, verification and
qualification claim remains false.

The schema-3 lock binds successful evidence-only run `46329760399`, workflow
`430851146`, evidence artifact `15337068738` and the exact retained artifact and
result digests. That reviewed run passed all six profiles, deterministic export,
removal, absence proof and same-run cold load. Its receipt recorded a
123,709,965-byte archive with SHA-256
`309ff4c9979a33337c063098c2ec6dcfa92d926667519767d4f429b33f5dfa16`;
the archive was not included in the evidence artifact. The `artifact-ready`
transition authorizes only a subsequent successful run to retain its separately
revalidated output. The retention validator
accepts no manifest/hash-only substitute. After the real remove, absence proof,
cold load and cold inspect, the root producer writes a private exact-schema
receipt that independently binds the current run, source, fixture pin, `D0`,
`C`, `G`, repository digest and archive digest. The validator descriptor-reads
that receipt, descriptor-copies the archive, performs the bounded OCI-layout
validation, and requires the manifest and parsed target, config and source
binding to match the receipt.

With the separately reviewed `artifact-ready` state active, the validator
copies those authenticated private bytes no-replace into a disk-backed,
root-owned
`/var/lib/symbi-native-fixture-artifacts/symbi-native-fixture-upload-RUN-ATTEMPT`
directory. The directory and its
two files are frozen read-only, and the result records their device, inode,
owner, mode, size, modification time, change time and full digest. The hosted
wrapper revalidates that record and exposes only this exact stable path. A
conditional workflow step retains that directory for 14 days as
`container-native-fixture-image` only when the current run produces the exact
ready output. It contains only `manifest.json` and
`symbi-native-fixture.oci.tar.gz`; any earlier failure or missing current-run
receipt leaves the upload step disabled.

The manual `containers` choice in the shared Fedora runtime workflow is a
preflight skeleton. It verifies the retained signed gVisor Debian repository
metadata with the pinned full publisher fingerprint and uses the complete
package inventory as a development input. It does not select that package for a
release. Until a signed Fedora runtime lock binds the engine RPMs and installed
gVisor files, the controller exits before disk allocation and retains an
explicitly unqualified result.

That input preflight runs before the retained desktop-image artifact is
downloaded. A missing or invalid lock therefore fails without transferring the
multi-gigabyte image. A passing input preflight means only that immutable inputs
are ready for the native stage: all qualification fields remain false, and the
native matrix, managed route, escape suite and review stay listed as blockers.
The lock must also retain false qualification fields and use the exact pinned
Fedora 45 RPM-signing fingerprint. It cannot be generated from the passive,
unsigned gVisor release intake alone.

## Unselected Ubuntu closure producer

The next package-closure slice is now represented by dormant producer code in
`ubuntu_fixture_package_build.py`. It strictly parses the signed Release payload
from each reviewed InRelease, checks suite/codename and Date/Valid-Until
freshness, binds the exact amd64 Packages.xz SHA-256 member, and matches apt's
file-only offline plan to exact signed package rows. It also provides bounded
sequential no-redirect downloads, exact pending-lock Ubuntu Base dpkg-status
binding, a no-act dpkg plan, and exact candidate-directory validation. Download
rows are fully checked before an opener can run, and all payloads share one
Linux real-time aggregate deadline that interrupts a blocking read, in addition
to their per-operation timeout. Its
manifest is always `candidate-unselected`; `producer_passed`, every verification
field and every qualification claim remain false, and the pending public input
contract still refuses it. All staged paths are private and descriptor-relative:
every component is opened without following links and each file is hashed,
parsed or copied through the same stable single-link descriptor.

The separate ubuntu-fixture-packages.yml workflow is manual only. Before the
retained-metadata handoff, its producer contract reached ready with all six
exact InRelease and Packages.xz byte/hash pins independently reviewed from
hosted discovery run 46070755519.
The former pending state remains fail closed: it permits discovery and refuses
production before retained-input validation, cgroup inspection, authenticated
commands or a network opener. The committed ready state instead refuses
discovery and permits the production path to reauthenticate those exact pins,
run file-only apt and no-act dpkg phases in a new network namespace, stream
bound packages one at a time, validate an unselected candidate twice and reach
the conditional candidate upload. The first production attempt authenticated
all pinned metadata, then failed before package planning because its relative
source-list value duplicated the private APT root's etc/apt segment. The
commands now bind an explicit private Dir::Etc, one private source list and an
empty private source-parts directory. Each fixed source row also binds the
reviewed per-source valid-until-max ceiling and enables Check-Valid-Until.
The next exact-head attempt proved that private path and used only the three
exact `file:` repositories, then failed at APT update when the runner's global
command-not-found target requested absent `main/cnf/Commands-amd64` indexes.
The narrow correction fixes the offline command set with
`Acquire::IndexTargets::deb::CNF::DefaultEnabled=false`; its strict policy
validator requires the complete ordered argv for each offline APT phase,
including that exact single index-target override. Alternate option spellings,
late duplicate overrides and source expansion fail closed. A fresh exact-head
run is required to test it.
The Dockerfile, native producer, image consumer and public pending lock remain
unchanged, and every candidate, selection, pass and qualification claim remains
false pending an exact rerun.

Freshness is bound to each exact source URL, suite, codename and signer. The
immutable noble pocket has a unique signed `Date`, no `Valid-Until`, a 15-minute
future-skew ceiling and a reviewed 1,830-day maximum age. The rolling
noble-updates and noble-security pockets have the same future-skew check and a
14-day maximum signed-`Date` age. They may omit `Valid-Until`; when present, the
single field must be unexpired, strictly after `Date`, and no more than 14 days
after `Date`, so it can only shorten the rolling bound. The Python validation
authenticates each Release before production. Its offline APT source rows also
impose matching per-source `valid-until-max` bounds of 1,830 days for noble and
14 days for the two rolling pockets, enable `Check-Valid-Until`, and are
revalidated as an exact set before any APT command runs.

Candidate output is moved from an isolated held staging directory with atomic
no-replace semantics and accepted only after the complete nested identity and
content binding is revalidated through the held destination root. Within that
reusable writer, failure paths do not remove names because same-UID substitution
cannot be excluded. After the hosted systemd unit stops, its wrapper rechecks
each exact direct mode-0700 cache directory under the resolved checkout and
retains the private scratch for disposal with the ephemeral runner. It performs
no recursive pathname cleanup or ownership change. Raw command output, held tool
hashes, cgroup counters, systemd status and retention state remain in the
evidence artifact. A separate systemd-derived fallback resource record is
always written, including when the primary cgroup record is truncated, so swap
and OOM state remain observable.

## Required remaining evidence

- Build exact-source supervisor/runtime test executables on the isolated builder.
  Run upstream `symbi-sandbox-supervisor` lifecycle tests and
  `sandbox::docker::tests::e2e::` ignored tests explicitly with **one test thread**.
  Preserve the required synthetic ambient canary and cached-image binding. Do not
  compile the large runtime while a qualification VM runs on this workstation.
- Execute and retain the source-prepared shipping gVisor managed-route controller
  in the real native second boot, then pass its independent host validator. It
  covers the prepared-call MCP capability, exact broker socket/argv/environment
  boundary, image-volume rejection, signal-driven runtime cancellation,
  signal-to-cleanup timing before every 60-second cancellation alternative,
  supervisor expiry while the runtime is stopped, cleanup and the
  controller-observed escape suite. Keep both narrow claims false until that
  hosted transport and validation are wired.
- Retain engine/RPM/runsc/fixture/binary/OS digests, policy and namespace settings,
  complete case results and cleanup evidence for **both** tiers. Attach the report
  to the scoped upstream controls; do not infer gVisor success from Docker success.

References: [pinned Docker boundary and real-backend tests](https://github.com/ThirdKeyAI/Symbiont/blob/deddb9e997244d2289c217ad76b8fde0e9b0339b/docs/docker-containment.md),
[pinned gVisor wrapper](https://github.com/ThirdKeyAI/Symbiont/blob/deddb9e997244d2289c217ad76b8fde0e9b0339b/crates/runtime/src/sandbox/gvisor.rs),
[Docker daemon configuration](https://docs.docker.com/reference/cli/dockerd/),
[gVisor Docker integration](https://gvisor.dev/docs/user_guide/quick_start/docker/).

## Durable Ubuntu metadata review boundary

The Ubuntu closure contract is schema 3. Discovery run `46129698065` published
the separate seven-member artifact containing the manifest plus the exact
three InRelease and three signed Packages.xz files. Independent review bound
the producer run/attempt/head/tree/branch, artifact identity and size, matching
API and downloaded ZIP digests, manifest, discovery contract, pending lock and
all six payload hashes. The checked-in contract is now `ready` with canonical
SHA-256 `2c22f3e33c7081c4011a78a247b5f8f845a3386ac4ce44db0d07a03b84a6d841`.

The shared workflow job grants read-only `actions` and `contents` permissions
in both modes, so pinned workflow actions including checkout can use its job
token. Discovery passes no `GITHUB_TOKEN` to repository code and its wrapper
refuses one if injected. Production passes `GITHUB_TOKEN` only to the bounded
pre-transfer repository process, which removes it before the transient service;
it never enters the service's clean environment. The service consumes the
reviewed private files without refetching live repository metadata, then
rechecks signatures, production-time freshness and each signed index row.
Candidate provenance retains the complete source selection and every authority,
selection and qualification field remains false. The ready state permits one
manual unselected production attempt. Production run
`46138934586` reached the exact networkless 68-archive `dpkg --no-act` argv
and then failed closed because dry-run package state does not accumulate across
archives. That run emitted no package or image candidate.

The ordered networkless APT simulation proves the exact signed closure and
install order. Native `dpkg` parses and prepares every exact staged archive
while exactly two reviewed Python pre-dependency warnings are accepted and
bound to the `python3-minimal` and `python3` archives in C-locale stderr. Each
reason must equal its authenticated Packages.xz `Pre-Depends` field; the two
reviewed dependent/target/operator relationships are fixed in code and their
targets must appear earlier in the signed order. Any other waived dependency
event is rejected. This does not prove an installed system, configuration,
triggers, maintainer scripts, container behavior, selection or qualification.
The precise failed-run record, native-proof split and upstream dpkg references
are retained in
[the P0-05 card](../../docs/cards/P0-05.md).

The corrected manual production run
[46142528811](https://github.com/ThirdKeyAI/symbi-os/actions/runs/46142528811)
passed at exact head `6cf7c43f90216c4622dff44cc8f3db6771718cc5` and tree
`ec1c3e625a30e9142ad7364cf1cc857bfd26379c`. It emitted an unselected
68-package candidate totaling 36,832,124 package bytes; the candidate manifest
SHA-256 is `2e769f967bd255041b3db571646bd20008cfa253d6e16cf869beb7992c6a98c8`
and the order SHA-256 is
`cb07815cc13c85b68e7b24934885e0d83d73cd9c37bc1052b0d7df65075bce77`.
The only accepted native dry-run dependency diagnostics were
`python3-minimal` Pre-Depends `python3.12-minimal` with `>=` and `python3`
Pre-Depends `python3-minimal` with `=`.

This proves signed metadata, exact package download and order, and native
`dpkg --no-act` parse/prepare only. It does not prove installed or configured
state, maintainer scripts, container isolation, selection, OS qualification or
release qualification. The manifest remains `candidate-unselected` with
`producer_passed` and every selection or qualification field false. The
separate public lock now selects the exact candidate and evidence bytes for
consumption; the unselected candidate cannot authorize itself. Exact run,
artifact, resource and proof-limit details are retained in
[the compact record](../../docs/security/reports/P0-05-ubuntu-packages/46142528811/record.json).

## Reviewed offline package consumer gate

The manual hosted fixture workflow fails before artifact transfer unless the
reviewed schema-2 selection binds the exact successful producer run, both
artifact API records and archive digests, the candidate manifest, producer
result, signed metadata, every package row and every retained member. The
committed selector now binds run 46142528811 and the exact retained inventory.
The producer manifest remains unselected, while verification and every
qualification claim remain false.

With that separate review committed, the consumer can materialize only those
exact bytes. It stages the packages with sequence prefixes derived from the
retained download order and refuses missing, repeated, renamed, linked or
changed archives. The image build uses `--network=none`, unpacks each package
in that order, configures the already unpacked set before the two exact Python
Pre-Depends boundaries, and finishes with `dpkg --configure -a`. A successful
run would provide native install, configuration, maintainer-script and trigger
evidence for this development fixture only.

After all evidence writes, the image normalizes only
`/usr/share/symbi-fixture-evidence`: directories are mode `0755` and files are
mode `0644`, so the unprivileged collector can traverse the complete nested
evidence. The collector admits the existing report and signed InRelease types
plus exactly `noble_main_binary-amd64_Packages.xz`,
`noble-updates_main_binary-amd64_Packages.xz` and
`noble-security_main_binary-amd64_Packages.xz`; every other `.xz` is rejected.

The run-ready prerequisite binds the required source merge and selected
package-lock bytes before any transfer. Producer run `46547608569` passed all
six runc/runsc fixture profiles, exported the tested image, removed it and
cold-loaded the OCI by its manifest digest before uploading the bounded native
fixture artifact. Hosted selector run `46554702777` independently revalidated
the complete artifact and emitted proposal SHA-256
`a80de76b65a5a894078160743e6b787721c4a348ffbe7ae91ece46ac3a716d35`.
That reviewed proposal is now the committed selector. Every containment, OS,
signature and release qualification claim remains false; the producer and
selection results do not qualify the retained candidate.

`native_fixture_inputs record-selection` prepares the later review without
hand-editing identities. It accepts only the unchanged pending selector, exact
successful run and artifact API records, and the exact two-member artifact ZIP.
It independently checks the bounded manifest, inner OCI graph, tested-source
annotation and all hashes, then prints a reviewable selector with every
qualification field false. It does not change the selector on disk.
