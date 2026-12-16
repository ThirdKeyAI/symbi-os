# Retained development build inputs

The experimental desktop build consumes 17 selected archives from the
[development-input storage release](https://github.com/ThirdKeyAI/symbi-os/releases/tag/development-inputs-2026-12-16).
This prerelease stores build inputs; it is not an installable OS release or a
security qualification. It contains 1,390,105,922 bytes of original archives,
plus checksums and the small retention manifest.

Actions retention previously removed selected packages before the next image
build. A longer expiry only postpones that failure. The retained copies use
numeric release asset IDs and SHA-256 filenames. Consumers never select `latest`
or accept replacement bytes under the same filename.

## What remains authoritative

[`retained-build-inputs.json`](retained-build-inputs.json) maps each original
artifact ID to one retained asset and its existing component lock. The fetcher
requires the ID, exact length and SHA-256 to match that lock before connecting.
It streams at most 600 MiB into a new direct cache file, rejecting truncated,
oversized or altered content. It does not extract or execute downloaded files.
The existing component validators and native package signature checks run next.

The manifest's source commit identifies the previous input-selection baseline.
The refreshed media entry separately records its exact producer commit and the
GitHub API observation checked when its archive was retained. Its successful run,
repository, workflow, original artifact, expiry, length and digest must match the
media lock. This is historical evidence, not a new freshness or signature claim.
All 12 binary RPMs and both source RPMs match the previous media selection.

## Reuse and maintenance

From the repository root, with read access to the public repository:

```sh
python3 -m image.toolchain.retained_inputs 16442768927 elephant-runtime-rpms.zip
```

Select new inputs through their existing producer and review process. Preserve
the original archive bytes, inspect their contents, upload a new digest-named
asset, verify its stored size and digest, then update the manifest and component
selection together. Never overwrite a selected asset or edit a checksum to make
a different download pass. A missing retained asset fails the build clearly.

Keep archives out of Git. Delete redundant local copies only after the remote
copy has been checked. Small manifests and summaries stay in the repository;
raw diagnostics keep their separate retention policy. This change retains
component inputs, not the large OCI images or QCOW2 test disks.
