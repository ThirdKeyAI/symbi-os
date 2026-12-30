# Experimental live USB implementation

P0-08 is in progress. The first ISO assembled at 7.92 GiB. Live boot, physical
USB, installer and persistent-storage acceptance are still pending. The first
candidate failed to start the desktop. Do not use it to install a system
or store real data. The USB utility refuses writes without the corresponding
media receipt's successful boot/persistence checks.

When present, `candidate.lock.json` selects one exact retained ISO for test-only changes.
The runner checks its producing commit, artifact and ISO hashes, desktop image
and live packages. It discards earlier test results and tools. Remove the
selection when changing the delivered image or after artifact expiry to build
fresh media from the authenticated inputs. A missing selected artifact fails
closed.

The hosted discovery job authenticates the existing generic desktop image,
downloads a signed Fedora package delta without changing that image, and retains
exact RPM hashes for a subsequent offline build. The live-only layer adds
Anaconda, a disposable Hyprland account, Symbi OS boot-menu presentation, and a
live initramfs. The installer payload stays separate so live accounts, installer
tools and local transfer keys do not enter the installed OS.

Anaconda's ordinary live launcher temporarily disables SELinux and accepts
installer update arguments. The proposed fixed launcher accepts no arguments,
identifies and excludes the mounted boot medium, and runs the maintained
installer without those behaviors. This needs native integration testing; it is
not an assertion that the installer already works under enforcing SELinux.

The ISO uses signed Fedora shim/GRUB files, an image-owned kernel and SquashFS.
The live layer removes only secureblue's SquashFS module prohibition because
SquashFS contains the live root. The installed image's module restrictions stay
unchanged. This does not establish Secure Boot qualification.

The original OCI installation blobs are retained separately from the compressed
live root. This initial implementation may exceed the proposed 8 GiB target;
measure both payloads before publishing a 16 GB USB profile. No package, firmware
or security feature is silently removed to meet the target.

Source authentication currently reuses the tested ephemeral development-transfer
signer and its rejection controls. It is not the ThirdKey release identity. A
live-media policy permits only that exact local signed source; the installation
payload retains its original enforcing release/update policy.

`usb.py` proposes a USB-only, identity-confirmed preparation/update flow. Device
writes require `--execute` and typing the serial-bound erase/update phrase. The
data partition starts at a fixed reserved boundary, uses ordinary LUKS2 and
ext4, and is never reformatted during updates. The external recovery receipt
holds UUIDs, partition coordinates and hashes, never passphrases or keys.
Preparation, interrupted-update recovery and unlock tests remain pending.
