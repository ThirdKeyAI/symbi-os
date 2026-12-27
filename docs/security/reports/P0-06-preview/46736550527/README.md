# Desktop-preview hosted success 46736550527

This compact record covers the manual **HIGHLY EXPERIMENTAL** desktop-preview
workflow at source commit `fd37a98e2fb3ce82248ace16c88546859420abb1` and tree
`e7bf0a59b375785da3b61f6d93da68ee18b09c1d`.

Exact selected-image download and source verification passed. The disposable
no-NIC guest booted once, and the workflow accepted a source-bound
`validated-success` report asserting active SDDM plus a Hyprland process whose
four Linux UID fields were 1000. QMP then emitted exactly `SHUTDOWN` with
`guest=true` and `reason=guest-shutdown`; QEMU exited zero. The success gate
retained a qcow2 only after its structural check passed.

The selected image source is branded generic image run `46728112092`. Its image
evidence separately verifies the installed Symbiont splash and wallpaper bytes
and the initramfs inputs; this preview receipt does not visually attest either
theme. This is evidence for the narrow experimental preview only. It does not
cover the complete file/package inventory, portals, Walker, an independent second
boot, native isolation, update/rollback, release signing, or OS qualification.
The `container_qualified`, `containment_qualified`, `landlock_qualified`,
`os_qualified`, `release_qualified`, `rollback_qualified`,
`security_qualified`, `signature_qualified`, and `update_qualified` flags all
remain false.

- Workflow run: `46736550527`, attempt `1`
- Receipt artifact: `15539405351`, 1,229 bytes, expires `2026-12-08T20:54:12Z`
- Receipt artifact SHA-256: `7793b1620b7baeedd41c9e328300842c9d2420ad6b5d1e186ce1da43dbc5106a`
- `receipt.json` SHA-256: `630ae4ca571be508c4f77fd4173ab05a50f1f64795f710fced09acfe3fe9761e`
- Qcow2 artifact: `15539700671`, 4,777,380,575 archive bytes, expires `2026-12-03T20:54:13Z`
- Qcow2 artifact SHA-256: `bb2a6210da4831a90be3e1f6344a033e84f3bdbe6ce112a125252d7eafd00b5f`
- Qcow2 payload: 4,777,377,792 bytes, virtual size 25,769,803,776 bytes
- Qcow2 payload SHA-256: `91d18f4ee19533fb682dcb4a37765cf2ab07d0c26448fe1baa8b406f942bfe63`
- Installed raw SHA-256: `f15fd4a19146aa1fe03be2eaaa547ab1c2aaddfe591907c6dc142b57fcfe5c43`
- OCI manifest digest: `sha256:4e3908707f74959f4d06e6057c4593ee08d47448b08f9d2d9949d4568ae444e6`
- Guest report SHA-256: `7a9637c8e49fdea2f96d98c4e00c9a6b2558b66a82997c72833667c55ed06e19`

Only the validated compact [receipt](receipt.json) is retained in Git. The 4.78 GB
qcow2, raw workflow output, display output, controller output, guest output, and
serial output are deliberately excluded.
