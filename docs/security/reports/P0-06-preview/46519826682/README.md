# Desktop-preview hosted failure 46519826682

This compact record covers the manual **HIGHLY EXPERIMENTAL** desktop-preview
workflow at source commit `ee31b9578f5860d20f00f5e6c389e1c8bb90b5b6` and tree
`34aca37cd1a16a63a68857a238e3042506cb6ae4`.

Exact artifact download and source verification passed. The graphical step then
ran for four minutes before the Atomic controller returned a
`CalledProcessError`. This proves the preceding Xvfb initialization failure was
removed, but the retained schema reduced every completed pre-guest command
failure except the preview producer to `initialization`. The receipt therefore
does not prove which private controller command failed. No guest boot was
attempted, no qcow2 was published, and every OS, release, signature, security,
containment, update, rollback, Landlock, and container qualification flag remains
false.

Static review found that the wrapper's `UMask=0077` also applied to worker input
directories and files that previously relied on the service default. The
unprivileged signer could therefore receive a root-owned `0700` input directory
containing `0600` files. The follow-up keeps the private umask, explicitly opens
only the exact reviewed read-only worker inputs, and maps allowlisted controller
operations to the existing closed failure-stage vocabulary.

- Workflow run: `46519826682`, attempt `1`
- Receipt artifact: `15426931573`
- Artifact archive SHA-256: `4c915b739a6da98b0781718d356cf18ec67a0de8b43dc57f4b3e972723c942e2`
- `receipt.json` SHA-256: `ee1daaa0f5806b58f8c71c3ca3e91503fc3198f3cfad21b218aa972cea63320b`
- Failure: `initialization` / `CalledProcessError`
- Guest diagnostic: `not-applicable`

Only the validated compact [receipt](receipt.json) is retained. Raw workflow,
display, controller, guest, and serial logs are deliberately excluded.
