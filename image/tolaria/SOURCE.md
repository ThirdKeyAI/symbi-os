# Tolaria corresponding source

This image contains Tolaria under its own AGPL-3.0-or-later licence. The full
licence is installed at `/usr/share/licenses/tolaria/LICENSE`.

Upstream source:
https://github.com/refactoringhq/tolaria/tree/a87d074c0f35acd6475b6e37145ccbfd6fbecffd

The exact source archive and dependency-manager pins are in the adjacent
`source.json`. Both downstream patches and the removal-only lock adjustment
are installed beside this notice. The patches disable direct agent launches,
provider access, harness configuration writes, the writable loopback MCP
listener, runtime adapter downloads and self-update. Human Markdown vault
editing and Git history remain the application's purpose.

Build instructions, pinned compiler packages and the managed build controller
are published in the Symbi OS source repository:
https://github.com/ThirdKeyAI/symbi-os

The adjacent `build-provenance.json` names the exact producer commit and its
immutable source link, along with the authenticated artifact digest.

Use `build_managed_app=true` in the manual Tolaria build workflow. The build
uses the exact signed compiler RPM selection, unchanged JavaScript lockfile,
and the original Rust lockfile with only the disabled updater dependencies
removed. The build fetches dependencies separately, then compiles offline.
No signing key is required to rebuild the application. Final OS image release
qualification is a separate process.

The exact upstream archive is also retained alongside the development inputs:
https://github.com/ThirdKeyAI/symbi-os/releases/download/development-inputs-2026-12-16/application-source-5c1ce4b2eec123589e02f8a99352356652ceb53a10626a7196a12921d60828b9.tar.gz

SHA-256: `5c1ce4b2eec123589e02f8a99352356652ceb53a10626a7196a12921d60828b9`. Apply the two adjacent patches to that
archive using the pinned compiler inputs above. This retained copy does not
change the selected source revision or imply release qualification.
