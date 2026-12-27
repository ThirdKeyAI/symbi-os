# Desktop-preview hosted success 46709423228

This compact record covers the manual **HIGHLY EXPERIMENTAL** desktop-preview
workflow at source commit `94a3e050b1240ee1bf469d99d3cc5af72b7f1412` and tree
`00e853ac7c0423d48cb00d2e826013384a18a510`.

Exact selected-image download and source verification passed. The disposable
no-NIC guest booted once, and the workflow accepted a source-bound
`validated-success` report asserting active SDDM and Hyprland with all four Linux
UID fields equal to 1000. QMP then emitted exactly `SHUTDOWN` with `guest=true`
and `reason=guest-shutdown`; QEMU exited zero. The success gate retained a qcow2
only after its structural check passed.

This is evidence for the narrow experimental preview only. It does not cover the
complete file/package inventory, portals, Walker, an independent second boot,
native isolation, update/rollback, release signing, or OS qualification. The
`container_qualified`, `containment_qualified`, `landlock_qualified`,
`os_qualified`, `release_qualified`, `rollback_qualified`,
`security_qualified`, `signature_qualified`, and `update_qualified` flags all
remain false.

- Workflow run: `46709423228`, attempt `1`
- Receipt artifact: `15523264753`, 1,234 bytes, expires `2026-12-08T18:32:17Z`
- Receipt artifact SHA-256: `a71c656dc383ff037f2722cffcfb58004766a1dac059ef5849dfc3fc3e609c42`
- `receipt.json` SHA-256: `d29f69c73cc668d1de768dcca07074529ef1a90abf809c4260f00ebba82f5481`
- Qcow2 artifact: `15522854805`, 4,535,749,343 archive bytes, expires `2026-12-03T18:32:19Z`
- Qcow2 artifact SHA-256: `f6c615500d2fc54410adbb9fc932380c5ad5768ed078aaa81e48ca0fe48cf701`
- Qcow2 payload: 4,535,746,560 bytes, virtual size 25,769,803,776 bytes
- Qcow2 payload SHA-256: `be0e2abad0626f0da9a965109ae757dc4704523c390bb891a1b7007cd01bfd2c`
- Installed raw SHA-256: `878e173dac53f74429700d07c1faf85c88a3423058dca44c7deab2d38317a199`
- OCI manifest digest: `sha256:3a0dbae7b0e9472477cc9cc8de75b3ae920ee10bfd0fb2f2798c3cce9c40e39f`
- Guest report SHA-256: `3e6de2084799e4b46f5e35efc2f795f70c373ee199e7ded1ed36b6886a277817`

Only the validated compact [receipt](receipt.json) is retained in Git. The 4.54 GB
qcow2, raw workflow output, display output, controller output, guest output, and
serial output are deliberately excluded.
