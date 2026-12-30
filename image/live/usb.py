#!/usr/bin/python3
"""Explicit USB preparation/update. Never executed by the live boot services."""
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import uuid


LUKS_GUID = "ca7d7ccb-63ed-4c53-861c-1742536059cc"
GiB = 1024**3
UUID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")


def save_receipt(path, receipt, *, initial=False):
    """Keep the last durable recovery coordinates if an update is interrupted."""
    if initial:
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        temporary = None
    else:
        descriptor, name = tempfile.mkstemp(prefix=".symbi-receipt-", dir=path.parent)
        temporary = Path(name)
    try:
        with os.fdopen(descriptor, "w") as stream:
            json.dump(receipt, stream, indent=2)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        if temporary:
            os.replace(temporary, path)
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        if temporary:
            temporary.unlink(missing_ok=True)


def validate_receipt(receipt, device):
    if not isinstance(receipt, dict) or receipt.get("schema") != 1:
        raise ValueError("Unsupported recovery receipt")
    old = receipt.get("device", {})
    if not isinstance(old, dict) or any(old.get(key) != device[key] for key in ("serial", "model", "size")):
        raise ValueError("Backup receipt belongs to another USB disk")
    start, end = receipt.get("data_start_sector"), receipt.get("data_end_sector")
    if (type(start) is not int or start not in (8*GiB//512, 12*GiB//512)
            or type(end) is not int or end != data_end(device["size"]) or end <= start):
        raise ValueError("Recovery receipt has invalid data boundaries")
    guid, luks = receipt.get("data_partuuid"), receipt.get("luks_uuid")
    if ((guid is None and luks is not None) or (guid is not None and
            (not isinstance(guid, str) or not UUID.fullmatch(guid)
             or not isinstance(luks, str) or not UUID.fullmatch(luks)))):
        raise ValueError("Recovery receipt lacks valid partition and encryption identities")
    return receipt


def run(command, *, capture=True):
    return subprocess.run(command, check=True, text=True,
                          stdout=subprocess.PIPE if capture else None,
                          stderr=subprocess.PIPE if capture else None,
                          timeout=300)


def validate_device(row):
    if (row.get("type") != "disk" or row.get("tran") != "usb" or row.get("ro") is not False
            or not isinstance(row.get("serial"), str) or not row["serial"].strip()
            or type(row.get("size")) is not int or row["size"] < 14*GiB
            or row.get("log-sec") != 512
            or not re.fullmatch(r"/dev/sd[a-z]+", row.get("path", ""))):
        raise ValueError("Select an identified USB disk with 512-byte sectors and at least 14 GiB")
    def unused(node):
        if any(node.get("mountpoints") or []) or node.get("type") not in {"disk", "part"}:
            raise ValueError("Refusing a mounted or active USB disk")
        for child in node.get("children", []):
            unused(child)
    unused(row)
    return {key: row[key] for key in ("path", "model", "serial", "size", "maj:min")}


def inventory(device):
    result = json.loads(run(["lsblk", "--json", "--tree", "--bytes", "--output",
        "PATH,TYPE,TRAN,RO,SERIAL,MODEL,SIZE,LOG-SEC,MAJ:MIN,MOUNTPOINTS", "--", device]).stdout)
    rows = result.get("blockdevices", [])
    if len(rows) != 1:
        raise ValueError("Ambiguous USB disk inventory")
    return validate_device(rows[0])


def data_start(iso_bytes):
    if type(iso_bytes) is not int or not 0 < iso_bytes < 12*GiB:
        raise ValueError("ISO exceeds the supported USB media size")
    return (8 if iso_bytes < 8*GiB else 12)*GiB//512


def data_end(device_bytes):
    # xorriso writes 248 GPT entries (62 sectors) and a backup header.
    # Align the exclusive end down to a whole MiB before that backup.
    if type(device_bytes) is not int or device_bytes < 14*GiB or device_bytes % 512:
        raise ValueError("Unsupported USB capacity")
    return ((device_bytes//512 - 63)//2048)*2048 - 1


def partition_command(device, start, end, guid):
    command = ["sgdisk", "--move-second-header"]
    if guid is not None:
        if (not UUID.fullmatch(guid) or start not in (8*GiB//512, 12*GiB//512)
                or type(end) is not int or end <= start or (end+1) % 2048):
            raise ValueError("Invalid persistent partition parameters")
        # Slots 1 through 3 are the ISO, EFI system and xorriso padding.
        command += [f"--new=4:{start}:{end}", "--typecode=4:"+LUKS_GUID,
                    "--change-name=4:SymbiData", "--partition-guid=4:"+guid]
    return command+[str(device)]


def verify_iso(path, media):
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or path.is_symlink()
            or info.st_size != media.get("bytes") or path.name != media.get("filename")):
        raise ValueError("ISO identity or size differs from media.json")
    with path.open("rb") as stream:
        value = hashlib.file_digest(stream, "sha256").hexdigest()
    if value != media.get("sha256"):
        raise ValueError("ISO checksum differs from media.json")
    return info


def copy_image(iso, descriptor, expected):
    with iso.open("rb") as source:
        observed = os.fstat(source.fileno())
        if (observed.st_dev, observed.st_ino, observed.st_size, observed.st_mtime_ns) != expected:
            raise ValueError("ISO changed before writing")
        h = hashlib.sha256()
        while chunk := source.read(1024*1024):
            h.update(chunk)
            view = memoryview(chunk)
            while view:
                count = os.write(descriptor, view)
                if count <= 0:
                    raise OSError("USB write made no progress")
                view = view[count:]
        os.fsync(descriptor)
        return h.hexdigest()


def main():
    parser = argparse.ArgumentParser(description="Prepare or update a Symbi OS USB; explicit confirmation required")
    parser.add_argument("operation", choices=("prepare", "update", "recover"))
    parser.add_argument("iso", type=Path)
    parser.add_argument("device")
    parser.add_argument("--receipt", required=True, type=Path,
                        help="External backup receipt path; keep it off the selected USB")
    parser.add_argument("--persistence", action="store_true")
    parser.add_argument("--execute", action="store_true", help="Without this flag, only print the proposed operation")
    args = parser.parse_args()
    if os.geteuid() != 0:
        raise SystemExit("Run this preparation utility as root from a different installed OS")
    args.receipt = args.receipt.absolute()
    for parent in (args.receipt.parent, *args.receipt.parent.parents):
        info = parent.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise ValueError("Keep the recovery receipt in a root-owned private directory, such as /root/symbi-usb")
    device = inventory(args.device)
    media = json.loads(args.iso.with_name("media.json").read_text())
    info = verify_iso(args.iso, media)
    iso_identity = (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns)
    if args.operation == "prepare":
        if args.receipt.exists() or args.receipt.is_symlink():
            raise ValueError("Use a new external backup receipt path")
        receipt = {"schema": 1, "device": device, "media": media,
                   "data_start_sector": data_start(media["bytes"]),
                   "data_end_sector": data_end(device["size"]),
                   "data_partuuid": str(uuid.uuid4()) if args.persistence else None,
                   "luks_uuid": None}
    else:
        if args.persistence:
            raise ValueError("An update preserves existing persistence; it never creates or formats it")
        receipt_info = args.receipt.lstat()
        if (not stat.S_ISREG(receipt_info.st_mode) or receipt_info.st_uid != 0
                or receipt_info.st_nlink != 1 or receipt_info.st_mode & 0o077
                or not 0 < receipt_info.st_size < 1024*1024):
            raise ValueError("Unsafe external recovery receipt")
        receipt = validate_receipt(json.loads(args.receipt.read_text()), device)
        if receipt.get("data_partuuid") and args.operation == "recover":
            # An interrupted boot-area write may leave an incomplete GPT. Check
            # the preserved LUKS header at its saved byte offset, read-only,
            # before reconstructing any partition metadata.
            loop = run(["losetup", "--find", "--show", "--read-only", "--offset",
                        str(receipt["data_start_sector"]*512), "--sizelimit",
                        str((receipt["data_end_sector"]-receipt["data_start_sector"]+1)*512),
                        args.device]).stdout.strip()
            try:
                if not re.fullmatch(r"/dev/loop[0-9]+", loop):
                    raise ValueError("Unexpected read-only recovery loop device")
                if run(["cryptsetup", "luksUUID", loop]).stdout.strip() != receipt["luks_uuid"]:
                    raise ValueError("Saved data region does not contain the expected LUKS header")
            finally:
                if re.fullmatch(r"/dev/loop[0-9]+", loop):
                    run(["losetup", "--detach", loop])
        elif receipt.get("data_partuuid"):
            part = Path("/dev/disk/by-partuuid")/receipt["data_partuuid"]
            observed_uuid = run(["cryptsetup", "luksUUID", str(part)]).stdout.strip()
            table = json.loads(run(["sfdisk", "--json", args.device]).stdout)["partitiontable"]
            rows = [p for p in table["partitions"] if p.get("uuid", "").lower() == receipt["data_partuuid"]]
            if (len(rows) != 1 or observed_uuid != receipt["luks_uuid"]
                    or rows[0]["start"] != receipt["data_start_sector"]
                    or rows[0]["start"]+rows[0]["size"]-1 != receipt["data_end_sector"]):
                raise ValueError("Existing encrypted partition identity or boundaries differ")
        if media["bytes"] >= receipt["data_start_sector"]*512:
            raise ValueError("New image does not fit before the reserved data area")
    print(json.dumps({"operation": args.operation, "device": device,
                      "iso_bytes": media["bytes"], "data_start_sector": receipt["data_start_sector"],
                      "encrypted_data": bool(receipt["data_partuuid"]),
                      "effect": "ERASE ALL DATA" if args.operation == "prepare" else "REPLACE BOOT SYSTEM; PRESERVE DATA PARTITION"}, indent=2))
    if not args.execute:
        return
    if (media.get("boot_test_passed") is not True
            or (receipt["data_partuuid"] and media.get("persistence_test_passed") is not True)):
        raise ValueError("This media has not passed the required boot/persistence checks; device writes are disabled")
    if not sys.stdin.isatty():
        raise ValueError("USB writes require an interactive terminal")
    phrase = {"prepare": "ERASE ", "update": "UPDATE ", "recover": "RECOVER "}[args.operation]+device["serial"].strip()
    if input("Type '"+phrase+"' to proceed: ") != phrase:
        raise SystemExit("Cancelled; no USB data changed")
    if inventory(args.device) != device:
        raise ValueError("USB device changed during confirmation")
    # Save recovery coordinates before any disk mutation, even for interrupted
    # creation. The receipt contains UUIDs and hashes, never encryption keys.
    if args.operation == "prepare":
        save_receipt(args.receipt, receipt, initial=True)
    descriptor = os.open(args.device, os.O_RDWR | os.O_EXCL | os.O_NOFOLLOW)
    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        observed = os.fstat(descriptor)
        if (not stat.S_ISBLK(observed.st_mode)
                or f"{os.major(observed.st_rdev)}:{os.minor(observed.st_rdev)}" != device["maj:min"]):
            raise ValueError("Opened disk differs from confirmed device")
        if copy_image(args.iso, descriptor, iso_identity) != media["sha256"]:
            raise ValueError("ISO changed during writing; USB system is incomplete")
        os.lseek(descriptor, 0, os.SEEK_SET)
        remaining, written_hash = media["bytes"], hashlib.sha256()
        while remaining:
            block = os.read(descriptor, min(1024*1024, remaining))
            if not block:
                raise ValueError("USB readback ended before the written image")
            written_hash.update(block)
            remaining -= len(block)
        if written_hash.hexdigest() != media["sha256"]:
            raise ValueError("USB readback does not match the authenticated image")
    finally:
        os.close(descriptor)
    run(partition_command(args.device, receipt["data_start_sector"],
                          receipt["data_end_sector"], receipt["data_partuuid"]))
    run(["partprobe", args.device])
    run(["udevadm", "settle", "--timeout=15"])
    if args.operation == "prepare" and receipt["data_partuuid"]:
        part = Path("/dev/disk/by-partuuid")/receipt["data_partuuid"]
        run(["cryptsetup", "luksFormat", "--type", "luks2", "--verify-passphrase", str(part)], capture=False)
        receipt["luks_uuid"] = run(["cryptsetup", "luksUUID", str(part)]).stdout.strip()
        # Record the established encryption identity before filesystem setup.
        # Recovery may repair boot metadata, but never formats this region.
        save_receipt(args.receipt, receipt)
        mapping = "symbi-create-"+receipt["data_partuuid"][:8]
        run(["cryptsetup", "open", str(part), mapping], capture=False)
        try:
            run(["mkfs.ext4", "-m", "0", "-L", "SymbiData", "/dev/mapper/"+mapping])
            with tempfile.TemporaryDirectory(prefix="symbi-data-", dir="/run") as mountpoint:
                run(["mount", "-o", "nodev,nosuid,noexec", "/dev/mapper/"+mapping, mountpoint])
                try:
                    os.chown(mountpoint, 1000, 1000)
                    os.chmod(mountpoint, 0o700)
                    for name in ("Documents", "Projects", "Notes", "Reports"):
                        path = Path(mountpoint)/name
                        path.mkdir(mode=0o700)
                        os.chown(path, 1000, 1000)
                finally:
                    run(["umount", mountpoint])
        finally:
            run(["cryptsetup", "close", mapping])
    receipt["media"] = media
    # Put only the nonsecret device binding in the USB's EFI partition. It is
    # checked against the boot medium and LUKS header before every unlock.
    table = json.loads(run(["sfdisk", "--json", args.device]).stdout)["partitiontable"]
    efi = [row for row in table["partitions"] if row.get("type", "").lower() ==
           "c12a7328-f81f-11d2-ba4b-00a0c93ec93b"]
    if len(efi) != 1:
        raise ValueError("Expected exactly one USB EFI partition")
    with tempfile.TemporaryDirectory(prefix="symbi-efi-", dir="/run") as mountpoint:
        run(["mount", "-t", "vfat", "-o", "nodev,nosuid,noexec,umask=0077", efi[0]["node"], mountpoint])
        try:
            target = Path(mountpoint)/"EFI/Symbi"
            target.mkdir(exist_ok=True)
            (target/"persistence.json").write_text(json.dumps(receipt, indent=2)+"\n")
            run(["sync", "-f", str(target)])
        finally:
            run(["umount", mountpoint])
    save_receipt(args.receipt, receipt)
    print("USB prepared. Keep the external recovery receipt. Persistent storage still needs its first unlock.")


if __name__ == "__main__":
    main()
