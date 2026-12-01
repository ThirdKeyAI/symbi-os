# Protected v0.1 release producer

The release path reconciles evidence; it does not manufacture a successful
result. `contract.py` requires generic and NVIDIA subjects from the exact
release repositories, then checks separately hash-bound records for each
variant:

- an SPDX 2.3 SBOM whose described operating-system package is the exact image;
- SLSA v1 provenance binding the source commit, selected base digest, protected
  workflow identity, variant and output subject;
- Cosign signature and provenance-attestation verification reports for the
  dedicated OS public key and pinned Cosign build;
- native P0-03, P0-04 and P0-05 reports from the same source and booted image.

P0-03 must include the real signature rejection controls, plugin-constructor
refusal, booted rollback, smoke suite and desktop profile. P0-04 must include
the Cedar allow/deny and independently verified journal-before-effect vertical
slice. P0-05 must include the managed gVisor route and escape suite. Both image
variants need every gate. A changed blob, linked path, duplicate JSON key,
development-only result, host-only check, missing report or cross-image report
fails the reconciliation.

The JSON checks are structural reconciliation. The workflows therefore also
authenticate every source run through the GitHub API, require the exact workflow
path, successful conclusion, tag, commit, artifact ID, artifact SHA-256 and
repository identity, and hash-check the downloaded ZIP before extraction. A
two-step protected path avoids a signing/boot-test cycle: `release-stage.yml`
first pushes and legacy-signs both exact image digests in private qualification
repositories that the shipped policy does not trust. It creates no production
subject or release tag. Its receipt supplies the isolated subjects for native
P0-03 signed update and rollback qualification. The final publisher later
copies the same digest into the production repository, signs that repository
identity, and verifies the same reports before promotion.

`release-candidate.yml` takes eight positive run IDs: one image plus P0-03,
P0-04 and P0-05 for each variant. It extracts and verifies each OCI layout,
uses an authenticated pinned Syft binary to generate SPDX, then constructs SLSA
v1 verification provenance. The predicate says `verify-existing-image`, binds
the actual desktop-image workflow run, artifact ID and artifact, manifest and
archive hashes, and includes the SPDX digest. It does not claim that the
candidate workflow built the OCI. The job uploads only bounded unsigned
evidence, has no package write permission and receives no signing secret.
The exact authenticated Cosign and Syft bootstrap bytes are archived once,
hash-bound from both provenance statements and checked against the committed
tool pins. The SPDX creator must name that exact Syft version.

`release-images.yml` is the only production publisher. It runs on an exact `v*`
tag in the protected `symbi-os-release` environment. It re-downloads and
hash-checks the candidate and original native qualification inputs, revalidates
the candidate, authenticates pinned Cosign and Crane builds, and copies each
persistent private qualification digest to a unique production staging tag. The
observed registry digest must equal the candidate subject.
The secret-bearing process rehashes the actual Cosign and Crane executables
against the committed pins. It also validates and retains the complete tool
authentication tree before either signing or promotion begins.
The job then creates legacy Cosign attachments with the dedicated environment
key, attaches the SLSA predicate, verifies both with the committed public key,
and reruns the complete offline contract. Before creating either public tag, it
signs a manifest of the complete prepublication tree, makes a deterministic
archive, uploads that archive and its checksum to the draft release, downloads
both again, compares the bytes and safely extracts the downloaded archive. The
promotion process rechecks the archive digest, signed manifest, complete
contract, live production subjects, signatures and attestations. It preflights
both target tags, promotes NVIDIA first and the canonical generic tag last from
immutable digest subjects, and re-reads both digests. An existing tag with
another digest is refused. The staging and publication workflows share one
repository-wide concurrency group so different tags cannot use the legacy
signing key at the same time.

Every draft asset name includes the hosted run ID and run attempt. Assets are
uploaded without replacement. A failed retry therefore cannot overwrite the
prepublication archive named by an earlier signed receipt or leave an earlier
receipt paired with a newer signature bundle. Incomplete attempt assets are
safe orphans; a later attempt uses new names and keeps prior signed evidence
intact.

The final bundle contains both exact subjects, SPDX, provenance, native reports,
tool-bootstrap authentication records, Cosign verification reports and the
publication receipt. The receipt binds the observed public digests and durable
prepublication archive hash, and is signed and uploaded immediately after
promotion. The signed provenance binds the SPDX digest. The complete bundle is
retained as a workflow artifact and as a draft GitHub release asset with a
separate SHA-256.
The qualification and production registry digests, signature and attestation
attachments plus GitHub release assets are the durable release records; Actions
artifacts are bounded intermediate handoffs. The large desktop-image artifact
has a 14-day recovery window and should be consumed by protected staging
immediately.

P0 card summaries are not OS-wide controls qualification reports. The release
validator refuses control-claim fields in these summaries. The security
catalogue remains `untested` until separately retained reports use the canonical
schema accepted by `scripts/check-security-controls.py`.

OQ-05 is a release gate. Each exact P0-04 report must bind the runtime lock,
both shipped runtime binaries, raw Cargo.lock, locked Cargo metadata, an empty
successful cargo-deny result, the authenticated scanner identities and the
exact cve.bz request/response. The response must cover every Cargo.lock package
and contain zero matches. The intended transition is discovery before the
release tag: review and pin the retained cve.bz response hash, review time,
cargo-deny binary and RustSec revision in the runtime lock, then have the tagged
P0-04 producer reuse those exact retained bytes while rechecking the request,
hashes and bounded cross-source recency. A fresh live request after the tag
would produce different bytes and is deliberately rejected. The current
`runtime-development.lock.json` is `qualified: false` and has no `oq_05` pin,
so this tree cannot release until that separately reviewed discovery-to-tag
transition and producer handoff exist. OQ-06 is explicitly deferred for this
highly experimental P0 foundation release: `publication.json` records
`foundation_image_qualified: true` and `os_controls_qualified: false`; it never
claims that all fourteen OS controls are qualified.

The eventual OQ-05 producer must also bind the reviewed discovery snapshot to
authenticated hosted run timestamps and reject it outside the selected release
age window. The current contract proves bounded recency between its RustSec/OSV
inputs and cve.bz response; without that producer timestamp binding, an old but
internally consistent snapshot is not sufficient release evidence.

v0.1 has no anti-rollback or monotonic version-floor enforcement. A user or
administrator may still select an older image whose signature is valid. The
P0-03 rollback test proves recovery to a selected signed image; it does not
prove downgrade prevention and must not be described as rollback protection.

Before a real run, an administrator must create and link the two private
qualification GHCR packages and the two public production GHCR packages to
`ThirdKeyAI/symbi-os`. Both workflows check those visibility and repository
bindings before signing. The public production packages need a deliberate
one-time bootstrap because new GHCR container packages default to private.
All four packages were absent in the 1 Dec 2026 read-only API audit.

The protected `symbi-os-release` environment, its required reviewer,
self-review prevention, `v*` deployment policy and both expected secret names
already exist. Secret values remain opaque and their match to the committed
public key is unverified. Administrator bypass is currently enabled; disable it
before release. The same audit found no repository ruleset and an unprotected
`main`. Add the reviewed `main` and restricted `v*` rulesets described in
`image/SIGNING.md`. The workflows independently require the tag to report as
protected, bind the workflow definition to its exact commit, and fail closed
unless the authenticated GitHub compare response proves that the exact tag
commit equals or precedes the exact protected `main` head. No key is generated,
exported or replaced by this producer.

`upstream-check.yml` still expects a separately built upstream candidate artifact. The
artifact contains `base-images.json` plus a complete `release-evidence/` bundle
with purpose `upstream-candidate`. The manual job preserves repositories and
trust roots, permits digest changes only, reruns the serial repository gate and
revalidates the artifact in a separate job before opening a review PR. Both
jobs check out and verify the dispatch SHA without persisting credentials. The
write token is exposed only to the final push/PR step; validation and tests do
not receive it. Missing, stale or incomplete evidence stops before any Git
write. The configured
`SYMBI_UPSTREAM_EVIDENCE_RUN_ID` must identify the qualifying
`release-candidate.yml` run. The release producer accepts only protected tags;
it does not yet produce this main-branch upstream artifact. The weekly trigger
remains disabled until a separately authenticated upstream producer exists.

The code and workflows are acceptance machinery. They cannot release until real
same-tag, exact-image hosted P0-03, P0-04 and P0-05 artifacts exist for both
variants and the protected environment admits the run. The current P0 workflows
do not yet emit the exact staging-chain, raw OQ-05 and qualification artifact
members consumed here; implementing and qualifying those producers remains a
release blocker.
