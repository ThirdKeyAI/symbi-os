# Requested terminal applications

The current test image selects Yazi, Glum and Tootles. The owner deferred Tolaria
on 27 December after its native Git tests failed. A selection must contain the
terminal bundle; Tolaria is optional and unknown bundles remain forbidden.
Every selected bundle still requires the same exact producer, source hashes,
offline signature verification and installed-image acceptance. Omitting Tolaria
does not bypass a verifier or admit its failed build.

This directory binds the first reviewed candidate versions for Yazi, Glum and
Tootles. They are now included in the selected experimental OCI image from
run `52043360630`: real offline provenance verification and all 39 installed-image
checks passed. Hosted run `52044967837` then booted that exact image through SDDM
into Hyprland and retained a structurally checked qcow2 after guest shutdown;
see the [preview receipt](../../docs/security/reports/P0-06-preview/52044967837/README.md).
Interactive application tests and security/release qualification remain pending.
The source records pin Yazi v26.9.1, Glum
v0.4.1 and Tootles v0.2.0 to exact commits, archive bytes, required files,
licences and complete Cargo dependency identities.

The manual `desktop-source-intake.yml` workflow now accepts
`build_terminal_apps=true`. This selects the source-build job instead of
repeating passive intake. It builds the exact three source candidates with
Rust 1.100.0, unchanged Cargo locks, one Cargo job and one application at a
time. Fetching and compilation run in separate resource units; compilation
and tests have no network, no capabilities and no privilege escalation.
Only the private build directory is writable. Compilation is capped at
6 GiB, two CPUs and zero swap on a disposable hosted runner.

The resulting binaries, source-backed assets, generated Glum completions/man
page and manifest are development candidates admitted through `source_payload.py`
and the selected provenance lock. The historical release-backed staging path
remains disabled. The Glum source-built candidate is separate from the historical official binary
candidate below; its binary hash cannot be substituted into that release lock.

The prepared `attest_candidates=true` mode uses a separate clean job with an
ephemeral GitHub identity. It downloads only a fixed, reviewed build selection,
checks the successful producer, exact archive and manifest, and uses the pinned
publisher-authenticated Cosign to attest that intake. It never executes the
applications or receives an OS release key. The retained Sigstore bundle must
verify offline against its TUF-authenticated trust root, exact workflow/ref/SHA,
subject digest and source bindings. Wrong subject, identity and commit are
required negative controls. This is an intake attestation, not a claim that the
original compilation meets a SLSA assurance level.

`source_payload.py` is the new source-built layout. It preserves the fifteen-file
allowlist, source-backed licences and exclusion of `ya`; Glum's binary and
generated assets come from its source build. The packaged Tootles entry runs
demo content with private disposable configuration; it cannot select real
accounts. The historical release-backed `payload.py` below remains disabled.
The selected build/provenance locks and durable artifacts passed actual offline
signature verification in intake run `52040018678` and again during image
assembly. Neither local schema tests nor a self-reported `verified` field
selects a payload.

`desktop-source-intake.yml` passively downloads and inventories these archives
beside the existing Tolaria intake. It does not extract, execute, compile or
install candidate code. The combined workflow replaces the former Tolaria-only
workflow, so this work does not add another workflow to the hosted queue. Each
inspector runs unprivileged with one CPU, 512 MiB memory, no swap, 32 tasks and
no capabilities.

The Yazi tag is lightweight. The Glum and Tootles tags are annotated but
unsigned. Exact commit and archive hashes prevent silent input changes after
review, but the source intake does not claim release authenticity or security
qualification. `glum-release-inputs.json` separately fixes Glum's official
v0.4.1 x86_64 Linux release asset, GitHub release and asset IDs, exact archive
inventory, detached signature bytes and supplied certificate. A raw detached
signature check was observed over the exact asset using that certificate's
public key. The untrusted certificate fields state the expected release
workflow, tag and source commit, but its Fulcio trust chain and transparency-log
entry have not been verified. Full Sigstore publisher trust is therefore not
established, and this historical release-backed candidate remains unselected
and unqualified. The current source-built bundle uses the separately verified
intake attestation described above.

Yazi is the terminal file manager launched in Kitty. Only the `yazi` binary is
in the selected payload: the `ya` package manager is explicitly excluded, and
the immutable profile ships no downloaded plugins or themes. Its one pinned Git
dependency and 557-package Cargo lock remain review inputs. Glum is the local
terminal Markdown reader. Tootles is the human's Mastodon and Bluesky client,
starts with Tokyo Night, and may use the already-requested mpv for explicit
media playback. Tootles real-account support stays blocked until its credentials
are stored through a qualified secret boundary and cannot enter governed
sessions.

The convenience installation commands in upstream documentation are never OS
build inputs. Dependency reachability review, native desktop interaction,
real-account storage and release qualification remain open.

## Historical release-backed payload boundary

`payload-contract.json` fixes the only files a future hosted build may add to
an image payload. The allowlist contains the three ELF executables, the exact
Yazi and Tootles desktop files from their pinned source archives, the Glum and
Tootles man pages, Glum's shipped Bash, Fish and Zsh completions, and the
upstream licence and notice files. It excludes Yazi's `ya`
package manager and every updater, plugin and downloaded-theme path. The
contract is hash-bound to `source-inputs.json` and
`glum-release-inputs.json`. Source-backed and Glum release-backed files must
retain the exact size and digest recorded for their authenticated input.

`payload.py` records the future lock and installed-file checks, but staging is
explicitly disabled. A JSON field that calls itself verified is not provenance.
No archive is extracted and no destination is created, copied or cleaned until
an offline verifier checks the actual signature/bundle bytes, expected source
repository, workflow and subject digest. Installed-tree verification now
requires that authenticated lock and an external expected source commit; a
manifest cannot authenticate its own commit. The static file check requires
the exact full mode, including absence of setuid, setgid and sticky bits.

The desktop preparer uses `source_payload.py` and does not call this historical
release-backed path. Even a self-consistent development
payload, lock and self-reported attestation are refused. Source intake is not
executable payload authentication. The contract, security and OS qualification
flags remain false until the verifier exists, a separately attested build is
retained, dependencies are reviewed, and native image tests cover launches,
file operations, previews, desktop entries, media handoff, egress and Tootles
credential storage. Real accounts remain disabled until that final
secret-storage gate passes.
