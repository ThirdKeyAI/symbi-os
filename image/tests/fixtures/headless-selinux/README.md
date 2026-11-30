# Historical headless SELinux fixtures

These files reconstruct the exact selected package state that preceded the
current Atomic update launcher. They exist only to exercise selected-input and
two-pass build validation after the live contracts returned to
`pending-discovery`.

Production code reads `image/headless/selinux-build-rpms.lock.json` and
`image/headless/selinux-artifact-build.json`. It never selects these fixtures.
The historical helper copies them into an isolated temporary repository and
rebinds the test-only execution contract to the controller sources under test.
