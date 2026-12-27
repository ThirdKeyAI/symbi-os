# Headless image profile

**Current state:** authenticated input and fail-closed preparation only. This
directory records an exact publisher-authenticated base candidate, separate
pending release trust, a closed recipe, minimal hardening overlay, hosted
verification controller, a fail-closed prebuilt-artifact consumer and a
qualification-only provisioning template.
Compatibility remains false, so the recipe refuses to render. No recipe
output, build context, converter-produced Ignition result, image, boot, OS
signature or release exists.

**The live P0-07 SELinux package inputs are selected.** The requirements bind
the corrected launcher at
`aec4ffebbc0affa00d186b42f8d1cd9c3018578ac52559a98b627ada32c72404`.
Hosted run 46593079477 selected the exact signed nine-RPM closure for those
sources, and the execution contract binds the reviewed lock and derived
selection. The historical selection for launcher hash
`450d2959d7671b7bf92badd88a9c031b37a208512a4dd007980e7303eab554ba`
remains test and report evidence only. The manual hosted artifact build may now
consume the exact selected archive while it remains available. Its first
manual attempt, run `46617479412`, stopped before pulling the base because the
hosted controller decoded bounded JSON output before strict parsing. Corrected
[run 46621806040](https://github.com/ThirdKeyAI/symbi-os/actions/runs/46621806040)
authenticated the package input and signed base, then reached the disposable
builder-image command and received a nonzero exit before either build pass. The
old generic error discarded the bounded command details. Its private engine and
storage teardown passed, and the second unit confirmed the mount, loop and
backing were absent. Failed host commands now retain only a fixed stage and
failure class plus exit status and byte/hash bindings; they never retain argv,
working directory, environment, raw streams, host paths, random identifiers or
exception text. A fresh rerun is pending. No build or artifact-production claim
follows from either failed observation.

`selinux-artifact.lock.json` is a second, later gate and remains pending. Its
consumer validates the current execution, RPM and requirements contracts before
it will accept a selection. In selected state it will bind one successful manual
workflow run, artifact archive, canonical candidate manifest, both independent
payload copies and their expanded-policy result. The pending state is checked
before the archive path or output path is touched. No artifact has been selected
or staged in the repository.

The planned headless profile runs the Symbiont runtime and governed workers on a
signed Fedora Atomic server without carrying the desktop environment. It uses
secureblue's maintained `securecore-main-hardened` family as a new, exact,
publisher-verified base. It is not produced by removing packages from either
Sericea desktop image.

Hosted [run 46203360035](https://github.com/ThirdKeyAI/symbi-os/actions/runs/46203360035)
verified the secureblue signature on both the mutable discovery tag and the
selected immutable digest. The retained hashes and resource result are recorded
in the [base-authentication report](../../docs/security/reports/P0-07-headless-base/46203360035/README.md).
That result authorizes only the exact input identity; compatibility and every OS
gate remain pending.

The next hosted run uses `base-contract.json` to inspect only that authenticated
digest. It selects one `linux/amd64` child manifest, pulls the child by digest,
and runs a read-only, networkless inventory as UID 10001. The retained evidence
includes the complete canonical RPM list, bootc installer and lint-interface observations,
SELinux policy identity, server-tool availability, absent desktop and SSH host-key
checks, bounded host/runtime identities, resource results and cleanup. Podman's
graph, run, static, temporary, image-copy and volume directories, private home,
XDG data and cache directories, storage and engine configuration, hooks
directory and registry authentication file live on a verified 8 GiB ext4 loop
filesystem inside the verifier's distinct, recursively private mount namespace.
The verifier proves that propagation is `private`, then binds an ext4 directory
over `/var/lib/containers` in that namespace, so the rootful containers/image
blob cache cannot escape the ceiling or propagate to the host. It restores
the original host path before authorizing backing-file cleanup. Evidence and the
signature-tool bootstrap remain in the repository's bounded `.cache`; they are
not OCI storage. Host engine configuration is ignored and event logging is
disabled. The controller requires `nodev,nosuid`, tracks the exact backing,
mount, loop and configuration identities, and treats any recovery detach or
unconfirmed container absence as failure. A successful run is still a review input:
the committed `compatibility_verified` value remains false until its exact
evidence is independently reviewed. The unprivileged read-only base probe does
not execute the build-time filesystem lint. The assembled image must run the
real `bootc container lint` after its filesystem changes. Compiler and SELinux
development inputs are assembly blockers here; they are forbidden from the
final installed payload.

The first output is one generic `linux/amd64` stream in the planned
`ghcr.io/thirdkeyai/symbiont-os-headless` repository. A future GPU or additional
architecture profile needs its own base, package, boot and hardware evidence.
The optional [P5-08 microVM worker tier](../../docs/cards/P5-08.md) is also
future work. The first headless release has no Firecracker guest bundle, does
not expose `/dev/kvm` to workers and does not depend on virtualization support.

## Separation from the desktop

Headless inputs and evidence will live under a distinct namespace:

- `image/headless/base-images.json` and `image/headless/release-trust.json` for
  exact base and release repository scopes;
- `image/headless/images.lock.json` and `image/headless/preflight.lock.json` for
  retained development subjects and reviewed readiness;
- headless preparation, package installation, installed-payload verification and
  build controllers that do not import desktop recipes or controller schemas;
- separate base-intake, image, preflight, boot and release evidence artifacts.

Generic archive streaming, resource controls, signature-policy rendering, the
Atomic update controller and its SELinux policy should be extracted or
parameterised as shared machinery. Shared code must receive the profile and
exact configuration paths explicitly. It must never infer a desktop lock,
repository or payload for a headless operation.

The installed headless policy permits only its exact release repository and the
selected securecore base digest. The desktop policy remains limited to the
desktop repositories and Sericea bases. This prevents a valid signature made for
one profile from authorising a transition to the other.

## Minimum implementation file boundary

The first implementation should stay inside this file boundary. A module may be
combined during review, but doing so must not merge headless pins, locks, trust
or evidence with the desktop profile.

| Tranche | Files to add or change | Result, not a wider claim |
| --- | --- | --- |
| Present preparation | `image/headless/base-images.json`, `image/headless/release-trust.json`, `image/headless/verify_base.py`, `image/headless/selinux-artifact.lock.json`, `image/headless/selinux_artifact_selection.py`, `image/atomic/selinux/prebuilt.py`, `image/headless/recipe.py`, `image/headless/harden-image.sh`, `image/headless/overlay/`, `image/tests/test_headless_image.py`, `scripts/check-headless-base.sh`, `.github/workflows/headless-base.yml`; profile separation in `image/signing.py` | Exact authenticated candidate and repository schemas, publisher-verification controller, pending release and artifact trust, compile-free installer, closed recipe and rejection tests; emits no image |
| Prepare and assemble | `image/headless/inputs.py`, `image/headless/prepare.py`, `image/headless/build.py`, `image/headless/verify.py`, `image/headless/images.lock.json`, `image/tests/test_headless_image.py`, `.github/workflows/headless-image.yml` | Offline payload, one resource-bounded hosted build, complete installed-payload verification and an unprivileged preflight candidate |
| Install and qualify | `image/headless/preflight.py`, `image/headless/preflight.lock.json`, `image/headless/provision.py`, `image/headless/fixtures/qualification.bu`, `image/tests/test_headless_qualification.py`; parameterise the shared `image/atomic/` update and SELinux controllers with explicit profile paths | Non-graphical install/boot, key-only fixture, negative listener/grant checks, native runtime qualification and signed update/rollback evidence |
| Protect release | `image/headless/release.py`, `image/tests/test_headless_release.py`; add an explicit closed `headless` profile to `.github/workflows/release-images.yml` | Protected signing and publication to only `ghcr.io/thirdkeyai/symbiont-os-headless`, consuming only the exact headless locks and evidence |

The path-filtered base-authentication workflow, one later headless image workflow
and the existing protected release workflow are enough. The implementation
should not add separate workflows for each internal image stage. Every hosted
image or VM job uses a profile-specific, per-ref concurrency group that keeps
only the latest run for that ref, plus explicit CPU, memory, task, disk and
timeout caps. Independent refs may run concurrently.

## Payload contract

| Retain | Exclude |
| --- | --- |
| Release-mode `symbi` and `symbi-sandbox-supervisor` from the pinned upstream revision | Hyprland, Wayland/X11 sessions and display managers |
| Only native runtime libraries missing from the authenticated securecore base | Walker, Elephant, Waybar and desktop portals |
| Atomic update controller, dedicated SELinux policy and signed image trust | Fonts, browser policy, media packages and desktop defaults |
| OS/runtime licences and subject-bound provenance | Tolaria, Yazi, Glum, Tootles and other human applications |
| Bounded native qualification helpers | Compilers, build caches, marketplace extensions and task-specific tools |

The existing development runtime is an input candidate, not a release payload.
Release packaging still needs a tested release-mode build, exact binary and
licence inventory, loader checks and provenance. Runtime compatibility packages
currently selected against Sericea cannot be assumed to match securecore; the
target-base dependency closure must be rediscovered and signed independently.

The desktop installer still compiles its small transition bridge and policy
module inside desktop assembly. Headless assembly instead has a shared,
compile-free installer and a profile-specific selector. Before recipe emission,
the selector revalidates the producer package input, both complete pass reports,
builder and pass receipts, timing, payload boundary and current execution,
requirements and RPM-lock bindings. It then binds the staged bundle to every
field in the selected lock and passes exact selection-lock and install-contract
hashes into assembly. The installer accepts only the four descriptor-bound
payload files—the fixed entrypoint, private Python interpreter, transition
bridge and policy module—and that canonical contract. It passes the already-open policy module
to `semodule` through `/proc/self/fd`, compares the installed expanded policy
with the reviewed result, and emits controller-manifest schema 2.
Assembly exposes only the exact current validation inputs, consumer modules and
selected artifact bundle through read-only build mounts. The C, TE, FC and
disposable builder sources are transient validation inputs and are never copied
into a final layer. A networkless, plugin-free DNF5 transaction
removes the five exact inherited build NEVRAs with automatic dependency removal
disabled. The hardener requires the complete before/after RPM equation, retained
inventory hashes, and identical direct-path identities, resolved-file identities
and SHA-256 digests for every required runtime executable. Live output-bounded
version/help probes and RPM ownership queries must also match before and after.
Exact forbidden package names and the primary forbidden paths must pass. This is
preparation only: the committed artifact lock is pending, so the recipe remains
closed and no installer has run.

`selinux-build-requirements.json` fixes the authenticated base index and
`linux/amd64` child, complete base RPM inventory identity, source hashes,
two-pass build commands, unprivileged networkless resource boundary, inherited
development-package removals and forbidden final paths. The accompanying code
validates candidate payload identity and binds the expected expanded-policy
contract. It does not execute or attest the build boundary. The live RPM lock
binds the fresh signed closure and its separate review, while the execution
contract binds the derived offline build selection. Two hosted build
observations and reviewed prebuilt-artifact hashes must still be retained before
assembly can consume the outputs. The future executor must derive and verify the
policy semantics from each produced module. Final assembly still starts from
the pristine authenticated base and must prove the exact package equation and
absence of every build input.

The shared Fedora package-discovery workflow exposes a manual
`headless-selinux` profile. Current run 46593079477 verified the signed index,
selected and inspected the retained AMD64 child, recomputed the canonical
692-package inventory, matched the image-owned Fedora key to the reviewed bytes
and authenticated the nine-RPM GCC delta without installing it. The exact run,
artifacts, current input hashes, manifest and RPMs are bound in the live lock.
Historical run 46247006776 remains a report and test fixture for the prior
launcher and cannot authorize production. Ordinary P0-07 pushes do not start a
hosted build. The current run's enclosing 4 GiB unit recorded pressure (10,020
limit events and a 4,307,181,568-byte accounted peak), while swap and all OOM
counters stayed zero; the exact result is retained in the current
package-selection report.
Persistent OCI storage writes are confined to a verified 8 GiB private
filesystem; retained RPMs are capped at 512 files and 2 GiB with a further 4 GiB
host reserve. Success is published only after normal restoration of the bound
persistent-storage path, backing removal, unchanged resource limits, zero swap
and zero OOM events.

The manual-only `headless-selinux-artifact.yml` observation workflow is wired
to the offline two-pass controller. Its live package and execution contracts
now bind the reviewed inputs, so it is eligible for manual dispatch while the
selected artifact remains available. Before either pass it revalidates the
producer run and artifact API records, ZIP digest,
secureblue signature, signed index-to-child relationship and private-store base
identity. The enclosing unit permits one CPU, caps memory at 4 GiB, disables
swap, and places all OCI writes on a distinct 8 GiB ext4 filesystem. Each pass
still runs as UID 10001 with no network and its separate 1 GiB, one-CPU,
64-task boundary. Success retains both byte-identical observations and their
semantic policy evidence; neither candidate is selected or consumable. A
second bounded unit verifies that no mount, loop device or backing file
survived cleanup.

Run 46621806040 exercised that workflow through signed-base preparation and the
builder-image command, where it failed closed before either pass. Its 85-file
evidence archive is bound by SHA-256
`0bc3e7e5044b3edd66940c86a36638a86b6269d9e8cbe382cb978bb526e80ae3`;
normal cleanup and the independent post-unit absence audit passed. The run did
not produce a candidate and its generic failure was not diagnostic enough to
support a correction. A fresh run under the closed hash-only failure schema is
required. There is no successful hosted build observation, retained candidate
result or reviewed output lock, so `compatibility_verified`, `os_qualified` and
`release_qualified` remain false. This qualification-only workflow publishes no
image and is not triggered by pushes or pull requests. The later headless image
workflow remains the single assembly workflow.

## Administration and grants

Each machine is provisioned with a strict, per-machine Butane configuration that
is converted to Ignition. The OS image contains no user password, private key,
machine public key, provider credential or enabled agent job. The provisioning
document supplies operator-selected public SSH keys and explicit network policy.
It supplies no runtime grant, approval receipt or policy widening.

The booted effective SSH configuration must allow public-key authentication
only for `symbi-admin`, using only
`.ssh/authorized_keys.d/ignition`. It disables authorized-key and principal
commands, principal files and trusted user CAs, and denies `core`, `root` and
every other account. It also denies password, keyboard-interactive and
host-based authentication and disables agent, X11, TCP and stream-local
forwarding, tunnels and gateway ports. The `00-symbi-headless.conf` name is
intentional: it fixes the global defaults before Fedora's fragments, while
activation rejects active `Match` and nested `Include` directives across the
root-controlled standard drop-in closure and rechecks the source snapshot after
the effective probes. It compares the complete required effective control set
for every local account and explicit denied-user
probe over both actual qualification connection paths, with the remote address
and numeric host plus the bound local address and port supplied to `sshd -T -C`.
Agent service identities have locked passwords,
no interactive shell, no SSH key and no administrative group membership. The
firewall opens SSH only for an explicitly provisioned management path. No
runtime, worker or approval API listens on an external socket by default.

The prepared SSH drop-in does not provision or enable remote access. The
packaged `sshd.service`, `sshd.socket` and `sshd@.service` paths are conditioned
on `/etc/symbi/headless-provisioned`. The image disables
`systemd-ssh-generator`, which otherwise can add AF_VSOCK, AF_UNIX and
credential-selected socket units, with the documented `/etc` generator
override. The image contains no marker, administrator or authorized key. A
validated per-machine Ignition document must create the administrator,
authorized key and bounded provisioning request, mask `sshd.socket`, and open
only the selected management path. The image-owned activation service creates
the final marker after its runtime checks; until then SSH stays unavailable.

`fixtures/qualification.bu` is a JSON-formatted Butane document for the future
disposable QEMU qualification machine. JSON is a strict subset of YAML, so the
trusted local preparation path does not need a YAML parser. The committed file
contains a placeholder rather than an identity. `provision.py prepare` accepts
one single-line Ed25519 public key generated for that hosted run, rejects key
options and comments, and writes a mode-0600 materialized document without
printing the key. The fixture creates only `symbi-admin`, adds it to `wheel`
without a password or passwordless-sudo rule, writes a provisioning request and
qualification marker, binds SSH to the QEMU management address `10.0.2.15`,
enables the activation and SSH services, and masks socket activation. The
request, qualification marker and key remain outside the immutable image
overlay.

The image-owned activation service wants and follows Fedora's
`sshd-keygen.target`; that distro target, rather than activation, owns
per-machine RSA, ECDSA and Ed25519 host-key generation. Activation verifies the
target's exact key-generation wants, all three pulled service instances and the
exact profile pull-ins, allowing only systemd's default `sysinit.target`
and `system.slice` requirements. Transaction-propagation
dependencies must stay empty and ordering/conflict edges must remain in an
explicit OS-only allowlist. It also requires the masked socket and proves the
generator override left no generated SSH socket units. It then parses all three
public-key wire formats canonically and derives each public key from its private
key, while rejecting a host-key agent or host
certificate source, before it invokes `sshd -t` or `sshd -T`. It also checks
the exact request and listener, locked account and one option-free Ed25519
qualification key. Fedora CoreOS exposes `/home` as the exact relative symlink
`var/home`; activation validates that link without following it and opens the
fixed `/var/home/symbi-admin` key path component by component with
`O_NOFOLLOW`. It rejects any second file in `.ssh` or `authorized_keys.d`. Only
after the exact
authentication, account, forwarding and listener controls pass for the QEMU
gateway and guest-local connection contexts does it create
`/etc/symbi/headless-provisioned` with an exclusive, directory-bound write in a
root-owned parent that is not writable by group or other. Candidate cleanup is
bound to the inode activation created. A failure before atomic marker
publication leaves the final marker absent, so the SSH service condition remains
false. Once publication succeeds, the marker records completed validation and a
later crash does not roll back that commit. The image build never creates a host
private key.

A later hosted boot workflow must authenticate and pin a real Butane converter,
run it with `--strict`, and pass the rendered document to
`provision.py verify`. The verifier accepts only Ignition 3.5.0 with the exact
administrator, inline files and service controls. Retained evidence contains
the document hashes and SSH-key fingerprint, never the public-key bytes. The
current tests exercise the preparation and verifier with synthetic rendered
Ignition and a temporary activation filesystem. They do not prove that a
converter ran, a VM booted, SSH worked, host keys were unique across machines,
firewall policy held or failed provisioning rolled back on Fedora CoreOS.
Butane and Ignition document the generated authorized-key fragment as
`.ssh/authorized_keys.d/ignition`, while Fedora CoreOS documents `/home` as a
link into `/var/home`; activation checks the resulting fixed
`/var/home/symbi-admin/.ssh/authorized_keys.d/ignition` source. Fedora 45's
published `openssh-server` inventory includes `sshd.service`, `sshd.socket`,
`sshd@.service`, `sshd-keygen.target` and `sshd-keygen@.service`, and systemd's
published generator describes the vsock, local/export UNIX and extra listener
units that the image override disables. The retained securecore evidence does
not include those native unit bytes. Only the hosted strict conversion and
native boot can prove the selected subject's exact merged graph, path ownership
and effective OpenSSH output.

There is no trusted approval surface in this profile. SSH and remote consoles do
not count as physical trusted input. Runtime grant creation, widening and
extension therefore fail closed. Provisioned configuration can only narrow the
signed image policy; a request outside that policy or one that requires a grant
is denied and reported. A future paired desktop or local physical-console
protocol is separate TCB work.

## Qualification before release

Development assembly and an unprivileged preflight may land first, but neither
is an OS or release result. Publication requires all of the following on one
exact headless subject:

1. publisher signature verification and passive inventory of the securecore
   base before use;
2. offline image assembly with an exact package delta and complete payload and
   package-set verification;
3. a non-graphical install and boot with enforcing SELinux, immutable system
   paths and the key-only Ignition administration fixture;
4. negative checks for graphical payload, unexpected listeners, runtime approval
   routes, dynamic grant mutation and cross-profile rebase;
5. native P0-04 and P0-05 runtime, journal, Landlock, managed-container and
   escape-suite evidence;
6. signature-enforced update and booted rollback, plus the wrong-key,
   wrong-repository, unsigned and altered-manifest controls;
7. a subject-bound SPDX SBOM, provenance statement, image signature and
   attestation consumed by the protected release environment.

Headless release evidence is separate from desktop P0-03 evidence. Structural
documents or host checks cannot replace booted native results.
