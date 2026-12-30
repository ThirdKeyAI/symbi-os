# Experimental USB preparation and recovery

**Implementation in progress. These commands are not ready for real data.**
`symbi-usb.py` refuses device writes until the media receipt records the relevant
boot and persistence checks. Never set those fields yourself to bypass a failed
test. The ISO and its receipt must come from the same retained build artifact.

Use a different installed Linux system to prepare or update the stick. The
utility requires Python 3, util-linux, gdisk, cryptsetup and e2fsprogs. It accepts
only an identified, unused USB disk with 512-byte sectors. It rejects mounted
partitions, active encrypted/LVM devices, internal disks and missing serials.

Create a private recovery directory, then review the proposed operation:

```sh
sudo mkdir -m 0700 /root/symbi-usb
sudo python3 symbi-usb.py prepare symbi-os-experimental-live.iso /dev/sdX \
  --receipt /root/symbi-usb/usb.json --persistence
```

Replace `/dev/sdX` with the actual USB disk, not a partition. Without `--execute`,
this only checks inputs and prints the model, serial, capacity and proposed
layout. Adding `--execute` requires typing `ERASE` followed by that disk's exact
serial. Preparation destroys everything already on the selected stick.
Cryptsetup asks for the passphrase directly; the utility never records it.
Preparation is not a secure-erasure procedure for previously stored plaintext.

This ISO uses three GPT entries for the system, EFI and alignment padding.
The preparation tool keeps all three and creates encrypted storage in slot
4. It leaves space for the 248-entry backup GPT and aligns the data region to
whole MiB. Earlier unverified trial layouts are unsupported.

The normal boot choice is **Try Symbi OS**. **Unlock Persistent Storage** is
optional. It opens only the LUKS2 volume recorded for that same booted stick and
mounts documents, projects, notes and reports at
`/run/media/symbi-live/SymbiData`. Skipping unlock keeps it locked. This does not
persist the root filesystem, shell startup files, grants or system policy.

Keep the external recovery receipt on another disk. It contains partition
coordinates, device identities and hashes, not encryption keys. Also keep a
separate backup of your actual documents; the receipt cannot reconstruct files
or recover a forgotten passphrase. Back up while the data is unlocked using
ordinary file-copy tools, verify the copy, then lock the volume again.

To update, boot a different installed OS, unmount the USB, and review:

```sh
sudo python3 symbi-usb.py update symbi-os-experimental-live.iso /dev/sdX \
  --receipt /root/symbi-usb/usb.json
```

Adding `--execute` requires the serial-bound `UPDATE` phrase. The new ISO must fit
before the original reserved data boundary. The utility verifies the existing
LUKS UUID and partition coordinates, replaces and reads back the boot image,
then reconstructs the data partition entry with its original UUID and bounds.
It never runs a format command during update.

If interrupted while writing the boot area, use the same receipt and new ISO
with `recover` in place of `update`. Recovery checks the LUKS header at the saved
offset through a read-only loop before rewriting the boot area. It refuses a
different device, missing header or changed UUID. Do not format a volume to
resolve a recovery error. This recovery flow still needs its interrupted-write
integration test before persistence can be offered for real data.

Raw ISO flashing in other tools does not create this persistent layout.
Reflashing an entire stick containing user data with a generic tool can destroy
its partition metadata and data. The supported update path is separate from
initial preparation.
