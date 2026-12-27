# Desktop-preview hosted success 46523705138

This compact record covers the manual **HIGHLY EXPERIMENTAL** desktop-preview
workflow at source commit `ecdce0d948210c089a4c909b3acca603539369cf` and tree
`8d633d48e2e67c233c99cf99a1167520b6b83a17`.

Exact selected-image download and source verification passed. The disposable
no-NIC guest booted once, and the workflow accepted a source-bound
`validated-success` report asserting active SDDM and Hyprland with all four
Linux UID fields equal to 1000. QMP then emitted exactly `SHUTDOWN` with
`guest=true` and `reason=guest-shutdown`; QEMU exited zero. The success gate
retained a qcow2 only after its structural check passed.

This is evidence for the narrow experimental preview only. It does not cover the
complete file/package inventory, portals, Walker, an independent second boot,
native isolation, update/rollback, release signing, or OS qualification. The
`container_qualified`, `containment_qualified`, `landlock_qualified`,
`os_qualified`, `release_qualified`, `rollback_qualified`,
`security_qualified`, `signature_qualified`, and `update_qualified` flags
all remain false.

- Workflow run: `46523705138`, attempt `1`
- Receipt artifact: `15430986703`, 1,232 bytes, expires `2026-12-07T22:34:58Z`
- Receipt artifact SHA-256: `581ecbcbe22f13ca41badea5f34500c0d28ab9c7e6ccc9a76a8b4c92296829bd`
- `receipt.json` SHA-256: `adf967fd539fe97a7a51e56b76cfa9ffee05f58ba4bdaf6a6e368e463eb50817`
- Qcow2 artifact: `15430687310`, 4,532,079,327 archive bytes, expires `2026-12-02T22:34:58Z`
- Qcow2 artifact SHA-256: `a6eb548f27fa043fce3cd6917c46ab67f4b36d72dc87da11e88236824c5c6d3a`
- Qcow2 payload: 4,532,076,544 bytes, virtual size 25,769,803,776 bytes
- Qcow2 payload SHA-256: `85a649164452c0cc901fa05b884491dc3d25ba8f1fd258ea170a2dec94ab32a7`
- Installed raw SHA-256: `e96349ca6a20758bc97c8e67d33d781ce39ae874282d0431ee33ea2fe5473683`
- OCI manifest digest: `sha256:0284640c665dafa900c68caa5753d77acec8e526d8799db2691c1ecd19a6b578`
- Guest report SHA-256: `886f169445a3af8178068b1a234be70f91c14e4a4f9ab823eb517798dfd320a0`

Only the validated compact [receipt](receipt.json) is retained in Git. The 4.53 GB
qcow2, raw workflow output, display output, controller output, guest output, and
serial output are deliberately excluded.
