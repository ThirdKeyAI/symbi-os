# Release verification provenance

## `release-verification-v1`

This SLSA provenance build type describes verification of an already built
Symbi OS OCI image. It does not claim that the verification workflow built the
image.

The statement subject is the exact production repository and manifest digest.
`externalParameters` contains the variant, release tag, production repository,
the literal operation `verify-existing-image`, authenticated image-artifact
origin, SPDX document digest, and a name-to-SHA-256 map for every retained P0
qualification and release-staging input. `resolvedDependencies` binds the OS
source commit, pinned base-image digest, and authenticated image artifact.

`runDetails.builder.id` is the exact tagged `release-candidate.yml` workflow
identity. `runDetails.metadata.invocationId` is its GitHub Actions run URL. A
consumer must validate the full external-parameter object and dependency set;
presence of the build-type URI alone conveys no qualification result.
