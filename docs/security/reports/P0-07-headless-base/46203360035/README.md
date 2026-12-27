# P0-07 securecore base authentication

Hosted [run 46203360035](https://github.com/ThirdKeyAI/symbi-os/actions/runs/46203360035)
passed on 28 November 2026 for source commit
`6d73d9d4b780ab20a9aeada34089de71785190fd`.

The bounded job used the committed secureblue public key to verify both
`ghcr.io/secureblue/securecore-main-hardened:latest` and the selected immutable
subject:

`ghcr.io/secureblue/securecore-main-hardened@sha256:38214cd70e29fcf865fb39adf97501ac1c7c29617843333152252815091f76b7`

Both successful Cosign results identified that same repository and digest. The
tag and digest signature JSON were byte-identical.

## Retained bindings

| Item | Value |
| --- | --- |
| Workflow job | `141160354636` |
| Evidence artifact | `15285849915`, `headless-base-evidence` |
| Artifact archive SHA-256 | `18896e14844ce6c8e1dd900b537142a6e6f1a80bf8256014c278a73c649cb2c3` |
| Extracted `result.json` SHA-256 | `450171357d93ffc2e49352297985ac4a62177b9a50ea22836ce52848c3f77246` |
| Tag signature JSON SHA-256 | `c939e819482041bf3847a68819bbb3f0c5b987a0214e2cab967b13b6407da2a0` |
| Digest signature JSON SHA-256 | `c939e819482041bf3847a68819bbb3f0c5b987a0214e2cab967b13b6407da2a0` |
| Completed | `2026-11-28T23:49:08Z` |

The systemd scope enforced 1 GiB memory, zero swap, one CPU and 128 tasks. Peak
memory was 178,114,560 bytes. `oom`, `oom_kill` and `oom_group_kill` were all
zero. The public artifact contains the bounded result, two signature records,
verification diagnostics and authenticated Cosign-bootstrap evidence; raw logs
are retained as the workflow artifact rather than committed here.

## Claim boundary

This result authenticates only the exact base input and the tag-to-digest
binding at the recorded time. It did not pull or execute the base, test Fedora
CoreOS compatibility, render a recipe, assemble an image, boot a machine,
qualify Symbiont, sign an OS subject or authorize release. The committed state
therefore remains `signature-verified-awaiting-hosted-compatibility`, with
`compatibility_verified` and `os_qualified` both false.
