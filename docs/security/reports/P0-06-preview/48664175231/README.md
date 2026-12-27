# Desktop-preview hosted success 48664175231

This compact record covers the manual **HIGHLY EXPERIMENTAL** desktop-preview
workflow at source commit `d8854197afd141ab21726e71c4e61f1bcfc7b727` and tree
`a33ece6d8e4d398b85bec9731d2a34b44d13ec23`, dispatched on 2026-12-10.

Exact selected-image download and source verification passed. The disposable
no-NIC guest booted once, and the workflow accepted a source-bound
`validated-success` report asserting active SDDM plus a Hyprland process whose
four Linux UID fields were 1000. The receipt binds the `SHUTDOWN` event with
`guest=true` and `reason=guest-shutdown`. The success gate retained a qcow2
only after its structural check passed.

The selected image source is generic image run `48661462966` at commit
`73533703bef267331f03c522ffaccb06c23abf48`, assembled from the rebuilt
component, runtime and signed package inputs as an explicit manual preview
without an update-successor marker. This is evidence for the narrow
experimental preview only. It does not cover the complete file/package
inventory, portals, Walker, an independent second boot, native isolation,
update/rollback, release signing, or OS qualification, and it does not visually
attest the splash or wallpaper. The `container_qualified`,
`containment_qualified`, `landlock_qualified`, `os_qualified`,
`release_qualified`, `rollback_qualified`, `security_qualified`,
`signature_qualified`, and `update_qualified` flags all remain false.

- Workflow run: `48664175231`, attempt `1`, job `149572756279`
- Receipt artifact: `16465858049`, 1,233 bytes, expires `2026-12-17T23:08:48Z`
- Receipt artifact SHA-256: `07bdc7e898df715f574fe110fcf0109cd7eecd3b1995a1d2a75f6977c7cacf1d`
- `receipt.json` SHA-256: `3a232ad95cd28a3d8fa22d5af8857ce91beef86886d912a6b6a354391fe7d50b`
- Qcow2 artifact: `16466782010`, 4,885,383,903 archive bytes, expires `2026-12-12T23:08:49Z`
- Qcow2 artifact SHA-256: `5e840c07b1793eb92369c81b29ec519805ad17401fc597cab1f8d92c0a746fce`
- Qcow2 payload: 4,885,381,120 bytes, virtual size 25,769,803,776 bytes
- Qcow2 payload SHA-256: `edc5b42a454d2af1a97e93a99cdbb34181e0e93725bdec9d5b3bf0d572c7fe87`
- Installed raw SHA-256: `b29e3b00ccd1063e3d8ffea677037472965d00670c9b077bc0a77c3ab0bc7196`
- OCI manifest digest: `sha256:b830970475de53df5d8127b3340e8de63138d39e60abc95fc560ef3618b1b659`
- Guest report SHA-256: `6aeab4cbf67fbd77faa5959077a6e30e47758dd56adc3c0eefb298b31a36afd5`

Only the compact [receipt](receipt.json) is retained in Git, byte for byte as
uploaded. The 4.89 GB qcow2 was not downloaded for this record; its identity
above comes from the receipt and the artifact metadata. Raw workflow, display,
controller, guest and serial output are deliberately excluded.
