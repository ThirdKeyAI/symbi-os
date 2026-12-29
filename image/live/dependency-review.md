# Live-only dependency review

Discovery run `52610997438` authenticated the selected desktop producer and
resolved 84 Fedora-signed RPMs (152,712,096 bytes). All candidate signatures and
payload hashes passed with the isolated pinned Fedora 45 key. The missing-key
and changed-payload controls failed as required; the installed desktop inventory
was unchanged. `packages.lock.json` binds the exact artifact, source, package
bytes, licences and verification result. Raw logs remain in the Actions artifact.

Anaconda 45.30 and its Web UI 90 are live-only dependencies, as are the additional
boot and filesystem packaging tools. Their required updates to NetworkManager,
GRUB, GLib, NSS and SELinux policy affect only the disposable live filesystem.
The original installation image remains a separate authenticated payload.
No Rust crate dependencies, runtime grants or network trust roots are added.

Inspected files from the hash-verified RPM archive:

| File | SHA-256 |
| --- | --- |
| Anaconda `rpm_ostree/installation.py` | `4ec0f7bf8030db24ea4d09696531bc55609787b8f7b571812059d3a0115a7166` |
| `webui-desktop` | `d63f8ef8bec003e78c32ad34aa2c435be970ebcb1c6a5e0bf7548bcc5ebbe332` |
| `liveinst` | `99fa227f7ec0e2ae79dcf648fafa316b79c384d173c886385cb9879c890eef59` |
| `gcdx64.efi` from grub2-efi-x64-cdboot 2.12-84.fc45 | `af233763f7f4d161f04865bfbfc6bd8dab0ffb8e0b79ef281a2a99893033003c` |
| `livesys-main` from livesys-scripts 0.9.7-2.fc45 | `6d68881cc0da60b31707d6fa499ed5d298b4f4ec89e9ca270af665f5450391aa` |

The CD variant looks for its configuration in EFI/BOOT. The live filesystem
masks both livesys units because their generic initialization includes a
second account and changes to the root password lock.

The bootc call gets an explicit `--enforce-container-sigpolicy` argument; the
patch requires the exact reviewed source hash. The general-purpose `liveinst`
Polkit entry is removed. The fixed Symbi launcher rejects extra arguments,
excludes the boot source, preserves SELinux enforcement and invokes Anaconda's
Web UI helper with the fixed live UID. That maintained helper starts its backend
as root and drops the browser to the live user. The ordinary Cockpit socket is
masked; the installer-specific service still needs native integration testing.

This review establishes input identity and a narrow intended integration. It
does not establish installer success, Secure Boot, hardware compatibility,
vulnerability freedom or a release-signing identity.
