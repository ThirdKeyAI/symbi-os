# Selected base and release setup

Owner decisions, 25 Nov 2026: keep secureblue hardening and package maintained
Hyprland; use the same release infrastructure as Symbiont; create a dedicated
OS key in protected GitHub secrets. The owner initially selected a private
repository, then explicitly made it public so the current GitHub plan could
enforce release reviewers. Key custody is configured below; image acceptance
tests remain outstanding.

## Base and desktop

Use a maintained secureblue **desktop** as the hardening base, with a separately
built Hyprland package and its required libraries. The current upstream
[Sericea recipe](https://github.com/secureblue/secureblue/blob/353366bb6d031e66fc565b0b101a8a069f32fcdb/recipes/general/recipe-sericea-main.yml)
is a Fedora 45 desktop candidate. The securecore family uses CoreOS and is not
an interchangeable desktop base. Both selected variants passed Cosign signature
verification on 25 Nov 2026. Discovery used `latest`, followed by a second
verification against each exact digest and signed repository identity. Only
those immutable references enter `base-images.json`; the tag is not a build pin.
The publisher key comes from the pinned official secureblue source above.
See [the retained commands and signature output](../docs/security/reports/P0-03-base-signatures/result.json).
This authenticates base inputs; it does not qualify the resulting OS.

Hyprland remains the product compositor. Its
[v0.57.2 release](https://github.com/hyprwm/Hyprland/releases/tag/v0.57.2)
resolves to `11cbc6c577b84ffb1edf4df3fc5b6128c3ae6947`. This is a researched
candidate, not a qualified package pin. Fedora's official
[package listing](https://packages.fedoraproject.org/pkgs/hyprland/hyprland/)
does not list a Fedora 45 build. The maintained
[Hyprland-Fedora packaging source](https://github.com/AshBuk/Hyprland-Fedora/tree/c07451155a79183e54c24e969e02fa46f72e9fd5)
is a useful MIT-licensed reference; its personal COPR is not automatically a
trusted package source. No COPR has been enabled.

Build and sign the compositor package in the isolated release pipeline. Review
and pin all source/dependency inputs, prohibit configure-time network fetching,
and implement plugin rejection inside the compositor. `NO_HYPRPM` only removes
the plugin manager. The patched build must reject plugin loading through both
configuration and IPC, including a shared object's constructor side effects.
The current Lua configuration interface, portal consent, browser/keyring
behavior and inherited secureblue user-namespace policy also require testing
on the exact image. None is established by these source observations.

## Symbiont infrastructure reference

Inspected the existing Symbiont checkout at
`e0958db371a219c6cea36f1567f27b253d31ec33`, specifically
`.github/workflows/docker-build.yml`, `.github/workflows/release-binaries.yml`
and `docs/release-verification.md`. No credentials were read or copied.

| Concern | Existing Symbiont configuration | OS setup to configure |
| --- | --- | --- |
| Builder | GitHub Actions `ubuntu-latest` | Ephemeral GitHub-hosted Linux jobs; serial variant builds and bounded build containers |
| Registry | `ghcr.io/thirdkeyai` | Selected repositories `ghcr.io/thirdkeyai/symbiont-os` and `ghcr.io/thirdkeyai/symbiont-os-nvidia` |
| Release signing | Keyless Cosign, issuer `https://token.actions.githubusercontent.com` | Dedicated OS key in the protected release environment; exact OS workflow identity for additional attestations |
| Source review | Symbiont has its own Gitea/GitHub synchronization | Keep OS review in `git.dx.pe/ThirdKeyAI/symbi-os`; configure the OS GitHub execution repository explicitly |

Created the owner-authorized public repository
[ThirdKeyAI/symbi-os](https://github.com/ThirdKeyAI/symbi-os). Its initial `main`
contains the scaffold and the prominent experimental notice at `f6487b0`.
[PR 1](https://github.com/ThirdKeyAI/symbi-os/pull/1) enables the hosted scaffold
checks; [its first run passed](https://github.com/ThirdKeyAI/symbi-os/actions/runs/45660849000).
No OS release tag or container package was published. Existing Symbiont
GPG/SSH synchronization credentials were not reused.

A read-only GitHub API audit on 1 Dec 2026 confirmed that the
`symbi-os-release` environment and the `COSIGN_PRIVATE_KEY` and
`COSIGN_PASSWORD` secret names exist. The API does not reveal or authenticate
the secret values, so their match to the committed public key remains
unverified. The environment requires `jaschadub`, prevents self-review and
selects `v*` deployment tags, but administrator bypass is enabled. No repository
ruleset exists, `main` is unprotected, and all four expected GHCR packages are
absent. Those conditions keep the producer fail-closed.

The dedicated image workflow will be `.github/workflows/release-images.yml`.
For this repository, the exact release certificate identity will be
`https://github.com/ThirdKeyAI/symbi-os/.github/workflows/release-images.yml@refs/tags/<release-tag>`.
This is a template to fill with an approved tag, not a broad trust matcher.
Do not accept the Symbiont runtime workflow identity as if it signed the OS.

## Compatible image signing

The current container-libs verifier only matches Fulcio email identities; the
GitHub workflow certificate has a URI identity. See [SIGNING.md](SIGNING.md)
for the pinned source evidence. Neither a URI placed in `subjectEmail` nor an
unsigned rebase followed by a separate verification step enforces this policy.

The protected publisher expects a dedicated ECDSA P-256 key as
`COSIGN_PRIVATE_KEY` (encrypted PEM) and `COSIGN_PASSWORD` in the
`symbi-os-release` environment. The environment and secret names exist; the
secret values and their match to this trust root remain an external
administrative check. This producer did not read, generate, export or replace a
private key. Disable administrator bypass and retain self-review prevention. A
run initiated by a required reviewer needs a different authorized reviewer, or
a non-reviewer can initiate the run for that reviewer to approve.

Only [the public key and custody metadata](keys/thirdkey-os-2026.json) are kept
in the repository. The image policy binds the public-key hash and exact registry
repositories. Before release, an administrator must independently confirm that
the protected secrets match this committed public key.
Generate a legacy attachment compatible with the selected verifier, then verify
that exact digest using both Cosign and the installed bootc/rpm-ostree path.

## Workflow contract

Prepare ordinary PR checks with read-only contents access, no OIDC issuance and
no registry login. Release jobs must require a reviewed protected tag/environment
and use commit-pinned actions and authenticated tools. Build one variant at a
time; local work keeps the existing resource caps and does not run an OS build
beside the runtime validation VM.

Every release workflow requires GitHub to report the `v*` tag as protected and
the workflow definition SHA as the exact tagged commit. It then queries the
authenticated GitHub branch and compare APIs before consuming candidate
artifacts or signing. `main` must report as protected, and the exact tagged
commit must equal or be an ancestor of the exact returned `main` head. This
makes an unrelated or unprotected `v*` tag fail closed. Configure an active
`main` ruleset that blocks force-push/deletion and requires reviewed, checked
changes, plus a `v*` tag ruleset that restricts tag creation, update and
deletion. The in-workflow ancestry check complements those controls; it cannot
make an untrusted workflow definition trustworthy by itself.

Before publishing a release tag, bind evidence to the exact source and image
digests: verified base signature; compositor package provenance; SPDX SBOM;
SLSA provenance; Fedora P0-04/P0-05 qualification; plugin refusal; signed,
unsigned, wrong-key and wrong-repository update tests; and a booted rollback.
Push candidates by digest, sign and verify that digest, and only then promote a
release tag. Persist and independently re-download the signed prepublication
evidence before promotion; promote from an immutable digest subject; then sign
and persist the observed tag receipt. Failed or absent evidence must prevent
promotion. A manually authored success flag does not replace those executions.

The publisher implementation is enabled only for an exact `v*` tag in the
protected environment. It still fails closed until real same-tag image and
acceptance artifacts satisfy every gate. Creating protected secrets alone does
not qualify a built image or an update/rollback path.

Both private qualification packages and both public production packages must be
pre-created, linked to `ThirdKeyAI/symbi-os` and granted the expected Actions
access. The workflows check package visibility and linkage before using the
signing key. New GHCR packages default to private, so the first production
package creation and visibility change is a deliberate external bootstrap step.

v0.1 does not enforce an anti-rollback version floor. Its rollback test proves
that recovery to a selected older signed deployment boots; it does not prevent
an operator from choosing an older valid digest.

## Implemented release-evidence gate

`image/release/contract.py` now defines the fail-closed evidence bundle that a
release must satisfy. It reconciles both exact registry subjects, SPDX and SLSA
subjects, the dedicated-key Cosign verification reports and native P0-03,
P0-04 and P0-05 results at one source commit and one image per variant. It also
binds the artifact to the reviewed producer workflow run. The candidate job
authenticates all eight input artifacts through the GitHub API, hash-checks each
download, validates and extracts both OCI layouts, generates SPDX with pinned
Syft, and emits SLSA v1 verification provenance. The predicate describes the
candidate operation honestly and binds the actual desktop-image run and
artifact plus the SPDX digest. It has read-only repository and Actions
access, no signing key and no registry-write permission.

The protected `release-images.yml` accepts that candidate only at the same tag
and commit. It repeats the qualification API and download checks, authenticates
pinned Cosign and Crane builds, verifies each persistent private qualification
digest, copies it into the production repository, creates a new legacy signature
and provenance attachments with the dedicated key, verifies them with the
public key and runs the full offline contract. It signs and durably persists the
complete prepublication evidence before either public tag exists. Promotion
revalidates that downloaded archive, promotes NVIDIA first and generic last,
then signs the observed receipt. Existing tags with different digests are
refused. The prepublication evidence, receipt and complete evidence are placed
in a draft GitHub release as durable digest-addressed assets.

`release-stage.yml` closes the ordering dependency between signing and native
P0-03. Under the same protected environment it pushes and legacy-signs the two
exact tagged image digests only in private qualification repositories, verifies
the signatures with the public key and retains their subjects without creating
production subjects or release tags. Those repositories are absent from the
shipped trust policy and are visible only to disposable qualification VMs with
temporary credentials. P0-03 must boot and roll back those subjects, then its
exact reports become candidate inputs. The
current atomic workflow still needs the signed-staging receipt input and exact
`release-p0-03-<variant>` output before a real release can run end to end.

P0 card summaries cannot claim OS-wide security-control qualification. The
validator refuses control fields in them. Canonical control reports remain a
separate future input to `scripts/check-security-controls.py`; all catalogue
controls stay `untested` until those exact reports are retained and reviewed.
That is an explicit deferral for the experimental P0 foundation image, whose
publication receipt says OS controls are not qualified. OQ-05 is not deferred.
Its intended flow is a pre-tag discovery result whose exact cve.bz response,
cargo-deny binary and RustSec revision are reviewed into the runtime lock, then
reused and revalidated by the tagged P0-04 producer. The current runtime lock is
`qualified: false` and has no OQ-05 pin. The exact P0-03/P0-04/P0-05 artifact
producers required by this contract are also not implemented yet, so the
publisher remains intentionally blocked.

The future OQ-05 handoff must carry authenticated hosted run timestamps and
enforce a reviewed maximum age from discovery to tagged qualification. The
present cross-source timestamp check alone cannot make an old internally
consistent advisory snapshot current for a later release.

The manual `upstream-check.yml` applies the same evidence gate to candidate
base digests, preserves the existing repositories and trust roots, reruns the
serial repository checks and opens a review PR only after independent artifact
revalidation. Its two source checkouts pin and verify the dispatch SHA, do not
persist credentials, and expose the write token only inside the final push/PR
step. The protected-tag candidate does not produce the separate main-branch
upstream artifact, so the upstream automation remains disabled. Its planned
weekly trigger stays disabled until an authenticated upstream producer exists.
