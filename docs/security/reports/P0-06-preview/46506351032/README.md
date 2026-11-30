# Desktop-preview hosted failure 46506351032

This compact record covers the manual **HIGHLY EXPERIMENTAL** desktop-preview
workflow at source commit `0f660d5ec784a178d074a57482a4ced2681f1046` and tree
`ed7b21e8867eaaef7ed5ec9d415ccb786bdc55c9`.

Exact artifact download, source verification, installation and verifier startup
completed far enough for the verifier to emit a source-bound failure frame. The
historical `desktop-not-ready` code establishes only that the combined
SDDM-and-Hyprland readiness predicate failed. It does not identify which component
was unobserved. No qcow2 was published, and every OS, release, signature, security,
containment, update, rollback, Landlock, and container qualification flag remains
false.

- Workflow run: `46506351032`, attempt `1`
- Receipt artifact: `15421544249`
- Artifact archive SHA-256: `8c14c789a767a65ec6f630a8328aa34f54b054d09e794abd5283842ef3db08d7`
- `receipt.json` SHA-256: `f7f67a8ef71a445c58e07150a5b8f29db9f85913abfded499de0871685f671bc`
- Failure: `guest-boot` / `RuntimeError`
- Guest diagnostic: `validated-failure` / `verifier` / `desktop-not-ready`

Only the validated compact [receipt](receipt.json) is retained. Raw workflow,
guest, controller, serial and Xvfb logs are deliberately excluded.
