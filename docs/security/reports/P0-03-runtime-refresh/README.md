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
