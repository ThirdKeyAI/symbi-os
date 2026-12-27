# Tolaria managed desktop integration

Tolaria is the selected default second-brain application. It stores Markdown
notes with YAML frontmatter in ordinary Git repositories, so the human can review,
commit, revert and back up every change with normal Git tools. No vault is created
silently. The human chooses an existing repository or creates one on first launch.

## Current state

The stable `v2026-11-18` source commit and pnpm 10.34.9 archive are pinned in
`source.json`. `inputs.py` passively inventories both archives, rejects links,
special files, traversal, duplicates and changed required files, and binds the
exact downstream patch. The tag is unsigned and GitHub exposed no attestation for
the source commit; those facts are recorded explicitly. This candidate is not
selected, security-qualified or OS-qualified.

The downstream patch is deliberately fail closed:

- image updates are the only application update route;
- no writable loopback MCP/WebSocket bridge starts automatically;
- durable register/remove/snippet operations cannot edit real agent configs;
- no agent is launched directly from the app;
- direct model-provider/API-key routes are disabled;
- Pi's runtime npm adapter injection is removed.
- no fixed home-directory vault is migrated or seeded before human selection.

The human editor, local vault and Git features remain. The bundled MCP server is
retained as reviewed source material for P1-13, but the desktop app does not start
or expose it. P1-13 will present smaller named contracts through the governed
runtime, with read-only access by default and writes on an isolated Git
branch/worktree. The service cannot merge or push.

## Development compiler

The manual `tolaria-packages.yml` workflow accepts `build_managed_app=true` to
consume the reviewed package selection and build the managed application.
Discovery run `52011536737` authenticated 180 Fedora RPMs (243,908,230 bytes);
`build-rpms.lock.json` binds its exact archive and per-package signatures.
The compiler uses Rust 1.100.1 and Node 22.23.4 from those signed RPMs.

`build-inputs.json` also binds a second, removal-only Cargo lock patch. The
original managed patch removes the updater from Cargo.toml, so keeping the
original lock verbatim would prevent a locked build. The second patch removes
that root edge and seventeen newly unreachable packages, retaining every
remaining package identity and checksum. The compiler also removes five updater-
enabled dependency edges from reqwest 0.13.4 and normalizes references to the
remaining JNI version. A structural check accepts only these reviewed semantic
changes and rejects additions, changed identities/checksums, dangling dependencies
and unrelated removals. Both
patches were applied without fuzz to the exact source; the original eight
managed-file hashes still match. No new dependency or audit exemption is added.

Build attempt `52016999266` installed and authenticated the compiler successfully,
but Cargo rejected that manually pruned lock before compilation. It recorded no
OOM events. The separate `discover_managed_lock=true` mode asks the same pinned
compiler for a proposal, retains the before/after locks, and compiles no
application. The proposal must be reviewed and pinned before a production build;
normal dependency fetches continue to require `--locked`. Discovery run
`52018432080` passed; its reviewed result is now the pinned managed lock. The
[compact comparison](../../docs/security/reports/P0-03-default-apps/52018432080/summary.json)
records every removed package and feature edge.

Run `52019197619` passed frontend and Rust release compilation, but the library
tests did not pass: process-cancellation and clipboard-timeout cases failed,
then the local-Git missing-upstream case stalled until the build deadline.
The controller recorded zero OOM events. No application payload was selected or
retained from that failed producer. The next attempt checks native shell
cancellation and local Git before compiling, prints test failures immediately,
and stops a test process after three minutes without output. Bounded process
state is retained on failure; no test is skipped and the compiler's isolation
and resource ceilings are unchanged.

Preflight runs `52028625781` and `52029347714` reproduced `EACCES` when
UID 10001 tried to send SIGKILL to its own UID-10001 child. The latter records
both AppArmor labels as `containers-default-0.66.0//&crun (mixed)`, with
`NoNewPrivs: 1` and seccomp filtering active. This matches the stacked-peer
signal failure described in [containerd issue 14485](https://github.com/containerd/containerd/issues/14485),
although this producer uses Podman/crun. Ubuntu 24.04 run `52029991158` reproduced
the same denial with `containers-default-0.57.4-apparmor1//&crun (mixed)`;
changing runners alone did not fix it.

The next producer loads a uniquely named, enforcing [compiler profile](compiler.apparmor)
on its disposable hosted runner. It retains the file/mount denials from the
[pinned containers/common template](https://github.com/containers/common/blob/215e898615b7de5f789be60784b8303f2ab6de3d/pkg/apparmor/apparmor_linux_template.go).
Its added signal peers are exactly that same profile stacked with `crun` in
either kernel label ordering, with no
wildcard or outside send peer. Before compiling, a negative control must reject
a signal to a disposable host child; the native container preflight must then
cancel its own child and retain UID 10001, no-new-privileges, seccomp and the
expected AppArmor label. The profile is removed only after every container is
confirmed absent. No host sysctl, capability, network restriction or test is
relaxed; the Fedora/compiler/input pins stay fixed. This change is pending
hosted verification and does not yet establish application qualification.

Run `52031610121` passed the enforcing outside-peer denial control and retained
the expected UID/no-new-privileges/seccomp boundary. Native preflight then
recorded `crun//&symbi-tolaria-52031610121-1 (mixed)`, the reverse of the earlier
stock-profile ordering. It stopped before compilation, removed all containers
and unloaded the profile without OOM. The next check admits both exact orderings
of these same two profiles; other profiles and unconfined stacks stay excluded.

Run `52032425933` passed both signal controls and the local Git preflight.
Frontend compilation passed, then LLVM aborted while compiling the application
library with `out of memory` / `Allocation failed`. The guest peaked at
4,167,368,704 bytes under its unchanged 6 GiB cap; guest and parent recorded no
kernel OOM or OOM-kill event. That does not make the allocation failure a pass.
The exact allocation constraint was not captured in this attempt. The producer
returns to Ubuntu 26.04, where run `52019197619` completed this same pinned Rust
build, retaining the now-tested enforcing profile and every existing resource
limit. Native preflight also records the kernel, process resource limits,
commit-memory counters and virtual-memory settings; it changes none of them.

The disposable compiler installs exact verified RPMs offline, fetches language
dependencies without lifecycle scripts, then compiles and tests as UID 10001
with networking disabled, one Cargo job, two CPUs and a 6 GiB/no-swap cap. Its
controller has an 8 GiB cap for package/image overhead. The candidate includes
the binary, application resources, icon and AGPL licence. It remains unselected
until provenance, unchanged-base loader compatibility and installed-image
checks pass. Real GUI/vault behavior still requires a booted desktop.

## Build sequence

1. Run the bounded source-intake workflow. It downloads exact public bytes,
   performs passive inventory and deletes the private downloads without executing
   or extracting the candidate.
2. Run the separate Fedora package discovery profile. It authenticates the
   selected secureblue base and Fedora RPMs but installs nothing.
3. Review and pin that RPM artifact. Prepare an isolated compiler image; fetch
   only dependencies named by the unchanged pnpm lock and the reviewed
   updater-removal Cargo lock.
4. Build and test with no network, one Cargo job, at most two CPUs, 6 GiB memory
   and no swap. Produce a source-bound payload and retain its manifest.
5. Check loader closure on the unchanged selected base, then integrate the binary,
   resources, icons, AGPL notice and `Tolaria.desktop` into both desktop variants.
6. Boot each variant and exercise Walker, Super+Shift+O, vault edit/commit and the
   negative routes listed above. Only then change `selected` and `os_qualified`.

Both compiler workflows require manual dispatch. Ordinary pushes create no
additional heavy jobs. Compiler jobs have no signing, registry-write or release
permission. The terminal workflow's separate intake-attestation mode can obtain
an ephemeral GitHub identity; it executes no application code and never receives
the protected OS signing key.

## Licence

Tolaria is AGPL-3.0-or-later. The final payload must install the exact upstream
`LICENSE` beside the application and expose the corresponding source and
downstream patch as required by that licence. Symbi OS remains Apache-2.0; the
application keeps its own licence.
