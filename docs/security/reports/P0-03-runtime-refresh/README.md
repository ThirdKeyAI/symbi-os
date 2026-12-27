# Experimental desktop runtime refresh

26 December 2026. Development preparation; no OS, security or release qualification.

The selected upstream revision is
`3ea446e95d061ed1f3fbedc590e51137cdeb0925`, fifteen commits after the 3.0.2
release. The crate version remains 3.0.2; this is not the tagged 3.0.2 source.
Its Cargo.lock SHA-256 is
`78fc341ef885c5a233f20dc9be86afe5076bd0ba5a5413cb1487d188b4722929`.

Selection includes the upstream security fixes for Cedar denial semantics,
approval expiry and audit failure, protected project paths, Git snapshot
containment, and uncertain container admission cleanup. The upstream Test run
[51657997443](https://github.com/ThirdKeyAI/Symbiont/actions/runs/51657997443)
passed on this exact revision. Those results are not Fedora or OS qualification.
The [exact changelog](https://github.com/ThirdKeyAI/Symbiont/blob/3ea446e95d061ed1f3fbedc590e51137cdeb0925/CHANGELOG.md)
records breaking configuration changes and the distinct released/unreleased scope.

PR 24's fixture support is already upstream. The new builder applies no patch,
checks source cleanliness before and after compilation, and requires the exact
dependency lock. It runs the fixture Python checks and build, test, Clippy and
format checks once, retaining hashes of the checked binaries. Schema 2 records
unmodified-source acceptance explicitly; schema 1 remains restricted to its
historical baseline-plus-patch evidence. The old binary lock cannot satisfy the
new source pin.

The hosted build retains one Cargo job and one test thread, no incremental
compilation or debug symbols, an 8 GiB memory limit, zero swap and two CPUs.
Local checks do not compile the runtime. No new Cargo dependencies, blanket
cargo-vet exemptions or advisory suppressions are introduced in the OS workspace.

The upstream lock now selects Cedar 4.15.0, rmcp 3.15.0, rusqlite 0.44.0,
agentpin 0.3.1 and schemapin 1.3.1. Upstream's 3.0.2 notes report advisory fixes,
with separately explained maintenance notices. This is not a fresh dependency
audit. OQ-05 remains open for exact-build dependency/cve.bz evidence and the
separately pinned Cedar CLI used for OS schema fixtures. No release claim follows
from selecting this revision or from passing workspace tests.

## Current lockfile advisory lookup

The owner-selected cve.bz API checked this exact public Cargo.lock on
26 December 2026. It processed all 1,128 packages with none skipped and returned
26 advisory matches across 17 packages. Thirteen packages have maintenance-only
notices; Arrow data 57.3.0, heapless 0.8.0, lru 0.12.5 and rustix 1.0.8 have
security advisories. The API suggests 57.3.2, 0.9.4, 0.18.2 and 1.1.6 respectively;
these are advisory suggestions, not compatibility-tested upgrades.

[The compact record](advisory-summary.json) retains request/response hashes,
source identity, counts and advisory IDs. The earlier November assessment is
historical evidence for a different lockfile. Neither result establishes which
features ship or whether an affected path is reachable. No ignore entry, audit
exemption or qualification approval follows from this lookup. OQ-05 remains open;
runtime fixes must land upstream before another pinned OS build. The desktop
preview remains explicitly experimental, with no security qualification claim.

## Checked runtime selected for the next desktop

[Hosted run 52003328182](https://github.com/ThirdKeyAI/symbi-os/actions/runs/52003328182)
passed the fixture Python checks and all four Rust workspace gates at OS builder
commit `d1fedea969c6253bc562ff57cdac85b7407fc4d9`. Build, test, Clippy and formatting
took approximately 996, 1,010, 393 and 2 seconds respectively. The upstream source
and exact Cargo.lock remained unchanged before and after the checks.

The independently downloaded 538,098,968-byte ZIP and both member hashes match
the retained build result. [Compact acceptance](build-acceptance.json) records
those identities and the resource receipt. Hosted peak memory reached the 8 GiB
limit with 8,752 memory-limit events, zero swap and zero OOM, kill or group-kill
events. Local collection used a 384 MiB cap and zero swap; no binary was executed
locally. The runtime selector uses schema 2's clean, unmodified-source checks.
This is development binary acceptance only, not native isolation or OS qualification.
