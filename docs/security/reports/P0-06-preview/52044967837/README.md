# Desktop-preview hosted success 52044967837

The manual **HIGHLY EXPERIMENTAL** desktop-preview workflow passed on
27 December 2026 at commit `d1d35506ddb9b4417a9f103734c107f29f318a69`
and tree `bb64fed406613d4ef3f5e535ac03720f90c6e35b`.

It authenticated the exact selected generic image, installed it offline, and
booted the no-NIC guest once. The bound `validated-success` report records
active SDDM and a Hyprland process with all four Linux UID fields equal to 1000.
The receipt binds the `SHUTDOWN` event with `guest=true` and
`reason=guest-shutdown`. The workflow retained the qcow2 only after its
structural check passed.

The selected image is from [assembly run 52043360630](https://github.com/ThirdKeyAI/symbi-os/actions/runs/52043360630)
at `667c8caeb65c9db7e83c02619057be36999cf310`. Its
[separate installed-image evidence](../../P0-03-desktop/52043360630/summary.json)
covers 606 installed files, 2,219 packages and 39 checks, including authenticated
Yazi, Glum and demo-only Tootles. The runtime is upstream revision `3ea446e`.
Tolaria is excluded by owner decision. The preview does not turn those
container checks into interactive desktop acceptance. In particular,
Trivalent launch, application interaction and visual splash/wallpaper checks
remain for the booted desktop.

This is one hosted graphical boot. It does not cover an independent second
boot, current-image Atomic preflight, native isolation, signed update/rollback,
release signing or OS qualification. All nine qualification flags in the
receipt remain false. The preview has no network or host shares, uses a locked
autologin fixture account, and must not hold real data or accounts.

- [Workflow run](https://github.com/ThirdKeyAI/symbi-os/actions/runs/52044967837): `52044967837`, attempt `1`, job `160922287736`
- Receipt artifact: `17951266426`, 1,231 bytes, expires `2027-01-03T02:58:15Z`
- Receipt artifact SHA-256: `9c39eb8b33c4f4dd859847693e54b1a358366975d9b8c4b3afe042c5a67f41e1`
- `receipt.json` SHA-256: `ea2af1a68cb809ced0fac5aacea4d1287e841faba1baf6fa8d3525635df2c205`
- Qcow2 artifact: `17950634844`, 4,919,593,695 archive bytes, expires `2026-12-29T02:58:17Z`
- Qcow2 artifact SHA-256: `0436cc32d963cefe90dcc8264d3527668a45f47de20eecfa7d17b6b5fa1392f4`
- Qcow2 payload: 4,919,590,912 bytes, virtual size 25,769,803,776 bytes
- Qcow2 payload SHA-256: `182cbdbadc557dcefef05abeb350da07af77244a53f4482d0c0ac3c1e023277c`
- Installed raw SHA-256: `75f3d44aa047bc75ef64eabc81269e56557619c86af9ca9ed9514800f05ab3a7`
- OCI manifest digest: `sha256:cd8981f91a540b1f7a5dc09ef9a7557863d3cf8f0e4f0a0a4762ca4d785c1bd6`
- Guest report SHA-256: `fb5574309b951dd089d099ff358397bdeea5eae500e75db4013e7d1e84ac5b84`

Only this summary and the byte-for-byte [receipt](receipt.json) are retained in
Git. Archive identities and expiry times above come from the successful
producer's artifact metadata; payload and installation identities are bound
by the receipt. Raw controller, guest, serial and display output are excluded.
