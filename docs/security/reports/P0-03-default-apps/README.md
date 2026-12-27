# Requested application build evidence

The terminal source build [52012775611](https://github.com/ThirdKeyAI/symbi-os/actions/runs/52012775611)
passed at `76fcae367b01658310a04a036d5c6f10f6e44356`. It fetched the pinned
sources and unchanged Cargo locks, then built offline as an unprivileged user
with one Cargo job and one application at a time. The build unit peaked at
5,270,835,200 bytes under its 6 GiB limit, with zero swap and zero OOM events.
The [compact receipt](52012775611/summary.json) binds the source, artifact,
manifest, versions, tests and resource records.

Glum passed 103 tests and Tootles passed 184. The selected Yazi binary package
contains zero unit tests: its successful `cargo test` exit is not unit-test
coverage of the Yazi workspace. Installed-image loader, version and private-PTY
fixture checks are required separately. The terminal smoke harness requires
fixture text to render and the application to exit normally; its deadline and
output-limit failure cases were checked with small local Python fixtures.

The candidate archive contains exactly fifteen source-bound files: three
binaries, licence/notice files, desktop definitions, man pages and generated
Glum completions. Yazi's `ya` package helper is excluded. Tootles' default
launcher uses a disposable demo configuration; real-account storage remains
unqualified. No native application code was executed on the development host.

The cve.bz lookup of the exact public Cargo locks matched 17 packages in Yazi,
4 in Glum, 5 in Tootles and 25 in the final managed Tolaria lock. Tolaria's
613-package lock has 36 advisory entries across those 25 matched packages. The
[advisory record](advisories-2026-12-26.json) retains request/response hashes and
the returned advisory identities. These include maintenance advisories and
platform/feature-dependent dependencies; the counts do not establish shipped
vulnerabilities or reachability. The service marked an SSH-agent-server issue
and two QUIC issues high. Their enabled features and call paths still need
review. JavaScript dependencies and native runtime packages are outside this
Cargo-only lookup. No audit exemptions or security clearance are granted.

Tolaria attempt [52016999266](https://github.com/ThirdKeyAI/symbi-os/actions/runs/52016999266)
authenticated and installed the compiler inputs, then stopped before compilation
because Cargo rejected the manually pruned updater lock. No OOM event occurred.
A separate, non-compiling discovery mode retains an unselected lock proposal;
production fetch and build operations still require the reviewed lock.
Discovery [52018432080](https://github.com/ThirdKeyAI/symbi-os/actions/runs/52018432080)
passed. Its [comparison](52018432080/summary.json) removes seventeen packages in
total, including eight omitted by the manual proposal. Only five explicitly
reviewed updater-enabled reqwest edges are removed from retained packages; JNI
reference spelling is normalized without changing the resolved version. No
package is added and every retained version and checksum remains unchanged.

Tolaria compilation, actual intake-signature verification and the new installed
image are pending. All OS, security and release qualification flags remain
false. Full build logs remain hosted artifacts, rather than committed log trees.
