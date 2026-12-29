#!/usr/bin/python3
"""Unlock only the encrypted data partition bound to the running live USB."""
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile


MAPPING = "symbi-persistent-data"
MOUNT = Path("/run/media/symbi-live/SymbiData")
UUID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")


def run(command, *, interactive=False):
    result = subprocess.run(command, check=True, text=True, timeout=180,
                            stdout=None if interactive else subprocess.PIPE,
                            stderr=None if interactive else subprocess.PIPE)
    if not interactive and len(result.stdout) > 1024*1024:
        raise ValueError("Unexpected device inventory size")
    return result


def validate_binding(receipt, disk, partitions):
    old = receipt.get("device", {})
    if (receipt.get("schema") != 1 or disk.get("type") != "disk"
            or disk.get("tran") != "usb" or disk.get("log-sec") != 512
            or not isinstance(disk.get("serial"), str) or not disk["serial"].strip()
            or any(old.get(key) != disk.get(key) for key in ("serial", "model", "size"))
            or not UUID.fullmatch(receipt.get("data_partuuid") or "")
            or not UUID.fullmatch(receipt.get("luks_uuid") or "")):
        raise ValueError("Persistent-storage binding differs from the booted USB")
    rows = [p for p in partitions if (p.get("partuuid") or "").lower() == receipt["data_partuuid"]]
    if len(rows) != 1:
        raise ValueError("Persistent partition is absent or ambiguous on this USB")
    row = rows[0]
    start, end = receipt.get("data_start_sector"), receipt.get("data_end_sector")
    if (type(start) is not int or type(end) is not int or start < 8*1024**3//512
            or end < start or end >= disk["size"]//512
            or row.get("start") != start or row.get("size") != (end-start+1)*512
            or row.get("type") != "part" or row.get("fstype") != "crypto_LUKS"
            or row.get("uuid") != receipt["luks_uuid"]
            or (row.get("parttype") or "").lower() != "ca7d7ccb-63ed-4c53-861c-1742536059cc"
            or not re.fullmatch(re.escape(disk["path"])+r"[0-9]+", row.get("path", ""))):
        raise ValueError("Encrypted data partition identity, type or bounds changed")
    return row["path"]


def root_directory(path):
    current = Path("/")
    for part in path.parts[1:]:
        current /= part
        current.mkdir(mode=0o755, exist_ok=True)
        info = current.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise ValueError("Unsafe persistence mount directory")


def boot_disk(boot_source):
    tree = json.loads(run(["lsblk", "--json", "--tree", "--bytes", "--output",
        "PATH,TYPE,TRAN,SERIAL,MODEL,SIZE,LOG-SEC,PARTUUID,UUID,FSTYPE,PARTTYPE,START"]).stdout)
    disks = [disk for disk in tree.get("blockdevices", [])
             if disk.get("type") == "disk" and (disk.get("path") == boot_source
             or any(p.get("path") == boot_source for p in disk.get("children", [])))]
    if len(disks) != 1:
        raise ValueError("This boot medium has no supported persistent USB layout")
    return disks[0]


def main():
    if len(sys.argv) != 2 or sys.argv[1] not in {"unlock", "lock", "status"}:
        raise SystemExit("Choose unlock, lock or status; no devices or extra options are accepted")
    operation = sys.argv[1]
    if os.geteuid() != 0:
        os.execv("/usr/bin/pkexec", ["pkexec", "/usr/libexec/symbi-persistence", operation])
    if "rd.live.image" not in Path("/proc/cmdline").read_text().split():
        raise SystemExit("Persistent live data is available only from the live USB")
    os.environ.clear()
    os.environ.update(PATH="/usr/sbin:/usr/bin:/sbin:/bin", HOME="/root", LANG="C.UTF-8")
    boot_source = run(["findmnt", "--noheadings", "--output", "SOURCE", "--target", "/run/initramfs/live"]).stdout.strip()
    boot_source = str(Path(boot_source).resolve(strict=True))
    disk = boot_disk(boot_source)
    partitions = disk.get("children", [])
    efi = [p for p in partitions if (p.get("parttype") or "").lower() ==
           "c12a7328-f81f-11d2-ba4b-00a0c93ec93b"]
    if len(efi) != 1 or disk.get("tran") != "usb":
        raise ValueError("No unique EFI partition on the booted USB")
    with tempfile.TemporaryDirectory(prefix="symbi-data-binding-", dir="/run") as directory:
        run(["mount", "-t", "vfat", "-o", "ro,nodev,nosuid,noexec,umask=0077", efi[0]["path"], directory])
        try:
            path = Path(directory)/"EFI/Symbi/persistence.json"
            info = path.lstat()
            if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size < 1024*1024:
                raise ValueError("Missing or oversized persistent-storage binding")
            receipt = json.loads(path.read_text())
        finally:
            run(["umount", directory])
    partition = validate_binding(receipt, disk, partitions)
    print(f"Symbi OS encrypted data — {disk['model']} / {disk['serial']}")
    mapper = Path("/dev/mapper")/MAPPING
    if operation == "status":
        print("Unlocked" if mapper.exists() else "Locked; nothing will be restored unless you unlock it")
        return
    if operation == "unlock":
        if mapper.exists():
            raise ValueError("A data mapping already exists; lock it before another unlock")
        run(["cryptsetup", "open", "--type", "luks2", partition, MAPPING], interactive=True)
        try:
            root_directory(MOUNT)
            run(["mount", "-t", "ext4", "-o", "nodev,nosuid,noexec,context=system_u:object_r:removable_t:s0",
                 str(mapper), str(MOUNT)])
        except Exception:
            run(["cryptsetup", "close", MAPPING])
            raise
        print("Data is available at "+str(MOUNT)+". System settings and agent permissions were not restored.")
    else:
        # Match the existing mapping to this same validated partition before
        # closing it. No forced unmount, filesystem repair or formatting occurs.
        status_text = run(["cryptsetup", "status", MAPPING]).stdout
        devices = re.findall(r"^\s*device:\s*(\S+)\s*$", status_text, re.M)
        if len(devices) != 1 or Path(devices[0]).resolve() != Path(partition).resolve():
            raise ValueError("Open mapping belongs to another volume")
        mounted_source = run(["findmnt", "--noheadings", "--output", "SOURCE", "--mountpoint", str(MOUNT)]).stdout.strip()
        if Path(mounted_source).resolve() != mapper.resolve():
            raise ValueError("The data mount belongs to another volume")
        run(["umount", str(MOUNT)])
        run(["cryptsetup", "close", MAPPING])
        print("Persistent storage locked")


if __name__ == "__main__":
    main()
