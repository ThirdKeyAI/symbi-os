# Implementation questions raised while starting the plan

The original product questions and their resolution status are in
`build-plan.md`. These entries record additional decisions or prerequisites;
none grants authority or weakens a rule.

| ID | Question or prerequisite | Affected cards | Current treatment |
| --- | --- | --- | --- |
| OQ-01 (resolved) | What product licence will be chosen? | P0-01, release | Owner selected Apache-2.0 on 25 Nov 2026, with Copyright 2024-2026 Jascha Wanger / ThirdKey AI; see [LICENSE](../LICENSE) |
| OQ-02 (setup resolved) | Where will the OS's GitHub workflow execute, and how will its review and protected release environment be configured? | P0-01, P0-03 | Owner selected GitHub Actions and GHCR, then public visibility for `ThirdKeyAI/symbi-os` to enable required environment reviewers. Gitea `main` exists at the approved scaffold commit. GitHub PR 1's first hosted scaffold check passed. The release environment requires jaschadub, prevents self-approval and accepts `v*` tags only. See [release setup](../image/RELEASE-PLAN.md); a passing OS build remains a separate gate. |
| OQ-03 (inputs and custody resolved) | Which verified secureblue digests and verifier-compatible OS signing key should the first image use? | P0-03 | Dedicated OS key generated and stored in the protected GitHub release environment, with its public key/hash committed under `image/keys`. Generic and NVIDIA base digests in `image/base-images.json` passed publisher-signature verification. Symbiont-style keyless attestations remain additional release evidence. Real OS image signature/update tests remain engineering gates; no unsigned path. |
| OQ-04 | What are model cost units, provider/jurisdiction identifiers, and the trusted source of session-class values? | P1-04, P1-05 | Schema captures documented attribute shapes only; no routing/grant semantics |
| OQ-05 | How will the Cedar 4.5.2 CLI's yanked dependencies, runtime advisory matches and build-tool audit graph be addressed for release qualification? | P0-03, runtime pin update | The 26 December cve.bz lookup of the selected 3ea446e lockfile found 26 advisory matches across 17 of 1,128 packages, including 13 maintenance-only packages. [Current compact assessment](security/reports/P0-03-runtime-refresh/README.md) records exact input/response hashes and advisory IDs; the November assessment covers the historical pin. Complete feature/reachability and upstream fix review; preserve pins until reviewed changes and rerun qualification. No release claim or audit exemptions. |
| OQ-06 | Where will the fourteen OS control entries and Fedora qualification reports be reviewed and retained? | P0-04, TCB cards | The fail-closed local [OS catalogue](security/controls.json) prepares `OSI-001` through `OSI-014`; all are untested and none is registered upstream. Owner approval remains pending for upstream review ownership and the proposed external signed, digest-addressed evidence-retention policy in [the review plan](security/upstream-controls-plan.md). |
| OQ-07 (strategy resolved) | Which maintained base should replace the retired secureblue Hyprland/userns image without losing the planned trusted compositor? | P0-03, P0-04, P0-05 | Owner selected secureblue hardening plus maintained Hyprland packaging on 25 Nov 2026. Exact base/package pins and plugin-disabled compositor build remain engineering work; see [implementation decisions](../image/RELEASE-PLAN.md). |
| OQ-08 (development build resolved) | Where will an authenticated build of Symbiont revision deddb9e997244d2289c217ad76b8fde0e9b0339b be produced? | P0-04, P0-05 | [Hosted run 45688918098](https://github.com/ThirdKeyAI/symbi-os/actions/runs/45688918098) passed baseline and fixture-patched build/test/Clippy/fmt with Rust 1.100.0. Source, lock, patch, binary and immutable artifact hashes are retained in the P0-05 report for verified hosted reuse. The resource-limited local failures remain historical observations; the local VM is off. These are checked development binaries, not a signed release or Fedora qualification. |
| OQ-09 (initial posture resolved) | How can a headless node grant authority without the compositor's physical trusted path? | P0-07, P2-03, P2-04 | It cannot in the first release. Local grant creation, widening and extension remain disabled. SSH, serial and BMC are administration only. A future remote approval device/protocol requires a composed TLA+ model, deliberate faults, runtime traces and human review. |
| OQ-10 | Which protected key signs the headless repository, and how does safe key rotation work? | P0-07, release | Use a separate exact repository and trust document. Key selection remains pending. Before release, define and test old-key to dual-trust to new-key rotation plus signed desktop cross-profile refusal. |
| OQ-11 | How is remote administration provisioned without shipping an identity or listener? | P0-07 | Begin console-only. A later offline Ignition/Butane transaction must create a named non-root user, install public keys, generate unique host keys and enable SSH atomically; absence or failure leaves service and socket activation disabled. |
| OQ-12 | Is secureblue's Fedora CoreOS `testing`-based securecore image acceptable for a released headless host? | P0-07 | It is selected only as the development candidate. Publisher-signature verification passed in run 46203360035. Exact-base compatibility, two-boot behavior, signed update/rollback and retained provenance must still pass before release; otherwise use a separately hardened and qualified Fedora bootc base. |
| OQ-13 | How will the headless image build the shared Atomic SELinux policy without shipping a compiler toolchain? | P0-07, P0-03 | Compatibility must compare a pinned offline build-only package stage with reproducibly verified prebuilt artifacts. Either path must rerun semantic policy checks and prove that `gcc`, `make`, SELinux development inputs and their dependency delta are absent from the final image. |
| OQ-14 | Can a maintained Anaconda/bootc installer use the live image's authenticated payload without duplicating the OS and exceeding the 16 GB USB profile's size budget? | P0-08, P0-03 | Prefer an offline installer with explicit target selection. Inspect the current secureblue base and pinned installer compatibility, live initramfs, SELinux labels and installed boot/update behavior. Count any second OCI copy in the size budget. Do not substitute unsigned payloads or silently require a network install. See [P0-08](cards/P0-08.md). |
| OQ-15 | Which partitioned USB layout, optional LUKS2 unlock integration and update procedure preserve selected user data without restoring system configuration or old agent authority? | P0-08, P1-02, P2-03 | Plan an encrypted user-data volume independent of the read-only OS. USB creation requires explicit device identity and erase confirmation; normal boot never formats a volume. Runtime implementation, privileged mount review, skip/unlock tests, backup/recovery and data-preserving media updates remain pending. Existing VM autologin is not a trusted credential-entry surface. See [P0-08](cards/P0-08.md). |

OQ-14 also covers the live installer's privileged browser service. The signed
Anaconda Web UI uses a local Cockpit bridge and a session-bus handoff. The
current live session has no reviewed isolation and human-authorization design
for that interface. Resolve who may start and reach it, its lifetime and how
the target disk is confirmed before making installation available. Keep the
remote service disabled and SELinux enforcing.

The supplied plan also describes subscription tokens inside workspace-mode
sandboxes as an exception to INV-6, while the invariant itself forbids secrets
there. This must be resolved in the relevant design review before implementing
subscription mode; P0-01 neither enables nor normalizes that exception.

OQ-05 also covers the requested desktop applications. Their
[exact-lock cve.bz record](security/reports/P0-03-default-apps/README.md) remains
open for feature/reachability review and upstream fixes. The final managed
Tolaria lock contains 613 packages and returned 36 advisory entries across 25
matched packages, including maintenance notices. JavaScript and native-package
coverage remain separate; none of these development inputs has a release audit
exemption or security-qualification claim.
