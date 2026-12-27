# Desktop-preview hosted failure 46498977882

This compact record covers the manual **HIGHLY EXPERIMENTAL** desktop-preview
workflow at source commit `96296ea24f382713fc51e193df811c5d3163e49d` and tree
`919e564edce4005b03fce59c1efa3e73eb46adfb`.

Exact artifact download and source verification passed. The guest then reached
the eight-minute boot deadline after QEMU created an empty guest-report channel.
The finalizer retained the source-bound receipt and removed the failed disk. No
qcow2 was published, and every OS, release, signature, security, containment,
update, rollback, Landlock, and container qualification flag remains false.

- Workflow run: `46498977882`, attempt `1`
- Receipt artifact: `15418188307`
- Artifact archive SHA-256: `7eb0a9ad5b57ce984ad284debf2038115f45d78aeca2294da707f25156082f62`
- `receipt.json` SHA-256: `865e57ebaced9ce3e475b4b5ec502d131350a35b8aaf3632f429a93e3ff2eb44`
- Failure: `guest-boot` / `TimeoutError`
- Guest diagnostic: `empty`

Only the validated compact [receipt](receipt.json) is retained. Raw workflow,
guest, controller, and serial logs are deliberately excluded.
