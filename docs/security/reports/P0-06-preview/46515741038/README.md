# Desktop-preview hosted failure 46515741038

This compact record covers the manual **HIGHLY EXPERIMENTAL** desktop-preview
workflow at source commit `ebdab4f72742049f9bd703ddcef91e94c3f9402c` and tree
`7134fc20c41104a5d4c192342c5928d921af95f5`.

Exact artifact download and source verification passed. The graphical observation
step then exited before the Atomic controller created its result. The selected
`xvfb-run` error target was `/dev/stderr`, which the transient service exposed as
an inherited journald socket. The Ubuntu runner's script could not reopen that
socket and never executed the controller. This behavior is documented by the
[Debian xserver fix](https://salsa.debian.org/xorg-team/xserver/xorg-server/-/merge_requests/14).
The finalizer retained an `initialization` / `UnknownFailure` receipt. No guest boot
was attempted, no qcow2 was published, and every OS, release, signature, security,
containment, update, rollback, Landlock, and container qualification flag remains
false.

- Workflow run: `46515741038`, attempt `1`
- Receipt artifact: `15424846679`
- Artifact archive SHA-256: `19d31534ea2bf45f206bdd8f5248f04982fde87e5603218b6958a4dc69abae1d`
- `receipt.json` SHA-256: `00156f6b366961bf10d9011fc401cf5e8896839960eedb8b0153b1ea443ce937`
- Failure: `initialization` / `UnknownFailure`
- Guest diagnostic: `not-applicable`

Only the validated compact [receipt](receipt.json) is retained. Raw workflow,
display, controller, guest, and serial logs are deliberately excluded.
