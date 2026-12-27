# Image signature policy

`signing.py` prepares the desktop's containers/image policy after the owner has
selected the release repositories and ThirdKey public key. It does not create
keys, sign/publish an image, install policy on the host or perform a rebase.
`release-trust.json` binds `ghcr.io/thirdkeyai/symbiont-os` and its `-nvidia`
variant to [the dedicated OS public key](keys/thirdkey-os-2026.pub), whose
SHA-256 is `f95a39bcd37e640d179a1f8f2cb2baeb44162e8d19f5b75e0fe1553f3ef777ac`.
The protected publisher expects the encrypted private key and password as
GitHub environment secrets in `ThirdKeyAI/symbi-os` / `symbi-os-release`; only
public custody metadata is [retained here](keys/thirdkey-os-2026.json). This
producer does not read, generate, export or replace private material. An
administrator must confirm the protected secrets match the committed public key
before release. A read-only API audit on 1 Dec 2026 confirmed that the environment
and both secret names exist, but the API cannot reveal or authenticate their
values. No image has been signed by this implementation.

The owner selected the same release infrastructure as Symbiont on 25 Nov 2026.
Its GitHub Actions workflows sign keylessly with the GitHub OIDC issuer. That
identity can authenticate release attestations, but it cannot be substituted
for the public key in this image-update policy. The current verifier matches
Fulcio email SANs, not GitHub workflow URI SANs. The successor container-libs
implementation at
[`d770b1d3725a48ed32a92fe0adbe20a21d01e7df`](https://github.com/podman-container-tools/container-libs/blob/d770b1d3725a48ed32a92fe0adbe20a21d01e7df/image/signature/fulcio_cert.go)
still has that restriction. Bundle support is an
[unmerged upstream change](https://github.com/podman-container-tools/container-libs/pull/1153),
not an available verification path to assume in a release.

The owner selected a dedicated key in protected GitHub secrets, with
Symbiont-style keyless attestations alongside it.
Use legacy signature attachments for the image policy until the actual target
stack supports and qualifies a replacement. Pin and verify the signing tool;
do not assume the default output of a newer Cosign release is compatible.
Key generation used Cosign v3.1.5 after publisher-signature and signed-checksum
verification. The public-key round trip and ECDSA P-256 parsing passed. See
[RELEASE-PLAN.md](RELEASE-PLAN.md) for the remaining setup and release gates.

The source interface follows containers/image at
[`df7e80d2d19872b61f352a8a182ec934dc0c2346`](https://github.com/containers/image/tree/df7e80d2d19872b61f352a8a182ec934dc0c2346),
specifically its [signature-policy](https://github.com/containers/image/blob/df7e80d2d19872b61f352a8a182ec934dc0c2346/docs/containers-policy.json.5.md)
and [signature-attachment configuration](https://github.com/containers/image/blob/df7e80d2d19872b61f352a8a182ec934dc0c2346/docs/containers-registries.d.5.md).

## Inputs and preparation

1. Commit the reviewed ThirdKey **public** PEM under `image/keys`. Put its relative
   path and SHA-256 in `release-trust.json`, and map the `generic`/`nvidia` variants
   to their fully qualified destination repositories. Keep private signing keys
   in the chosen KMS/hardware/runner secret store. The selected base variants and
   their independently authenticated public keys belong in `base-images.json`.
2. Run `python3 image/signing.py --output .cache/image-trust-stage`. The output
   directory must be new. Unconfigured trust, changed keys, paths escaping the
   repository's key directory, malformed scopes, variant mismatch or reuse of a
   base repository as the release destination are refused before output is written.
3. The staged `policy.json` rejects all unspecified transports and scopes. Release
   repositories require the chosen key and an exact signed repository identity;
   base rollback scopes additionally require the selected digest. Keys are embedded
   as public `keyData`. The accompanying `registries.d/symbiont.yaml` enables
   signature attachments for these scopes. Its JSON content is valid YAML.
4. Integrate those staged files into `/etc/containers` **in the image build** once
   its base is selected. Inspect the base's existing `registries.d` for duplicate
   scopes; do not silently combine conflicting definitions. No insecure local,
   archive or registry exception is generated. Other trusted fixture/app image
   sources need their own reviewed pins and signature rules.

The script checks key hashes and excludes private-key text. It does not validate
the key's ASN.1, verify a publisher's signature or prove the base trusted the
correct identity. Those checks use the actual pinned cosign/containers tooling
on the isolated builder and the final image. Test fixtures intentionally contain
non-cryptographic key text and cannot satisfy that acceptance.

## Rebase and release gates

After cryptographic verification of an exact output digest, use:

```sh
python3 image/signing.py --rebase-command "$VERIFIED_IMAGE_REFERENCE_WITH_DIGEST"
```

This prints an `rpm-ostree rebase` command using the signed transport. It never
executes it. Tags, unknown repositories and unselected base digests are refused.
Cosign's repository identity does not bind mutable tags; the explicit digest
remains essential even with a valid repository signature. An operator can still
invoke other administrative commands, so this helper is not a new privilege
boundary or a substitute for enforcing the image's system policy.

Before release, retain real tests against the built image: valid ThirdKey
signature accepted; unsigned, wrong-key, wrong-repository and altered-manifest
images refused; selected base rollback succeeds and boots. Bind these results to
the OS digest, exact tooling and policy hash. Publish a matching SBOM and signed
SLSA provenance, then verify the subjects before promoting a release. The unit
tests here exercise policy generation and tampering cases, not those VM gates.

## Protected publisher

The protected publisher is implemented in `image/release/publish.py` and
`image/release/promote.py`, called only by `.github/workflows/release-images.yml`
on an exact `v*` tag. The
candidate job never receives `COSIGN_PRIVATE_KEY`, `COSIGN_PASSWORD` or package
write permission. The protected job reads the encrypted key only through
Cosign's `env://COSIGN_PRIVATE_KEY` interface; it never writes or exports the
private material. Cosign v3 is invoked with legacy attachment mode, and every
signature and SLSA provenance attestation is verified with the committed public
key before either release tag is created. The complete prepublication tree is
also manifest-signed, archived deterministically, persisted to the draft
release, downloaded, checksum-verified and safely extracted before promotion.
The publisher promotes from immutable digest subjects, reads the final tags,
then signs and immediately persists the observed publication receipt.

Pre-qualification signing never writes to either production repository.
`release-stage.yml` uses the same protected key only for the private
`symbiont-os-qualification` and `symbiont-os-nvidia-qualification` packages.
Their repository identities are absent from the installed policy. A disposable
qualification VM receives a temporary policy and short-lived read credential,
and must remove both afterward. Cosign binds the repository identity, so that
signature cannot be replayed as authorization for the production repository.
The final publisher copies the qualified digest, signs the production subject
again, verifies it, and only then creates a release tag. The staging and final
workflows use one repository-wide concurrency group to prevent concurrent
legacy attachment writes through different tags.

The `symbi-os-release` environment already requires `jaschadub`, prevents
self-review, selects `v*` deployment tags and contains the two expected secret
names. Before release, disable its current administrator-bypass setting and
independently verify that the secret values match the committed public key. If
`jaschadub` starts a run, add a second authorized reviewer; otherwise have a
non-reviewer initiate it for `jaschadub` to approve. Do not disable self-review
protection to make a release pass. This repository does not generate replacement
keys.

The 26 December 2026 read-back confirms active main and version-tag rulesets;
see the [settings record](../docs/security/reports/P0-01-protection-2026-12-26.json).
Main requires a PR and an up-to-date successful GitHub Actions `check`, with no
force-push/deletion bypass. There is no unconditional second-reviewer requirement
on main. Version-tag creation is limited to repository administrators; version-tag
updates and deletion are blocked without bypass actors. The signing environment's
separate approval requirements above remain unchanged. Each release workflow
requires the dispatch tag to report as protected
and the workflow definition SHA to match the exact tag commit. It then uses
authenticated branch and compare API responses to require that `main` is
protected and that the exact tag commit equals or is an ancestor of the exact
returned `main` head. This check runs before candidate consumption or signing
and fails while either ref remains unprotected.

Keep both qualification packages private and grant this repository's Actions
token read/write access. Package visibility and access are external settings;
an absent or public qualification package blocks release setup review.
Pre-create and link both production packages as well, make them public, and
grant the repository Actions access. The final workflow checks those properties
before the signing step. This is a deliberate first-release bootstrap because
new GHCR packages default to private. All four expected packages were absent in
the 1 Dec 2026 audit.

The v0.1 policy authenticates repository identities and digests, but it has no
monotonic version floor or anti-rollback counter. A valid older signed digest
can still be selected. The native rollback test is recovery evidence only and
must not be represented as downgrade prevention.
