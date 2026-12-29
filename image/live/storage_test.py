"""Native storage acceptance on a private regular-file fixture, never a host disk."""
import errno
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import uuid

from usb import copy_image, data_start, LUKS_GUID


def run(command, *, check=True):
    result = subprocess.run(command, check=check, capture_output=True, text=True,
                            stdin=subprocess.DEVNULL, timeout=300)
    if len(result.stdout)+len(result.stderr) > 65536:
        raise ValueError("Storage fixture output exceeded its bound")
    return result


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def main():
    if os.geteuid() != 0 or not Path("/run/.containerenv").exists():
        raise SystemExit("Use only the private hosted storage-test container")
    private = Path("/private")
    if private.is_symlink() or not private.is_dir() or private.stat().st_mode & 0o077:
        raise ValueError("Storage fixtures require a private output directory")
    iso = Path("/live-media/symbi-os-experimental-live.iso")
    media = json.loads(Path("/live-media/media.json").read_text())
    if (not iso.is_file() or iso.is_symlink() or iso.stat().st_size != media["bytes"]
            or digest(iso) != media["sha256"]):
        raise ValueError("Storage-test media changed")
    raw, key = private/"usb.raw", private/"test-passphrase"
    if raw.exists() or key.exists():
        raise ValueError("Storage fixture already exists")
    key.write_text(secrets.token_hex(32))
    key.chmod(0o600)
    size = 16_000_000_000
    start, end = data_start(media["bytes"]), size//512-34
    guid = str(uuid.uuid4())
    mapping = "symbi-fixture-"+guid[:8]
    mapper = Path("/dev/mapper")/mapping
    mount = private/"data"
    mount.mkdir(mode=0o700)
    with raw.open("xb") as stream:
        stream.truncate(size)
    info = iso.stat()
    identity = (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns)
    def replace_boot():
        descriptor = os.open(raw, os.O_RDWR | os.O_NOFOLLOW)
        try:
            if copy_image(iso, descriptor, identity) != media["sha256"]:
                raise ValueError("Fixture boot source changed")
        finally:
            os.close(descriptor)
        run(["sgdisk", "--move-second-header", f"--new=3:{start}:{end}",
             "--typecode=3:"+LUKS_GUID, "--change-name=3:SymbiData",
             "--partition-guid=3:"+guid, str(raw)])
    def open_data():
        run(["cryptsetup", "open", "--key-file", str(key), loop, mapping])
        run(["dmsetup", "mknodes", mapping])
    def mount_data():
        run(["mount", "-t", "ext4", "-o", "nodev,nosuid,noexec", str(mapper), str(mount)])
    def close_data():
        if subprocess.run(["mountpoint", "-q", str(mount)]).returncode == 0:
            run(["umount", str(mount)])
        if mapper.exists():
            run(["cryptsetup", "close", mapping])
    loop = None
    result = {"schema": 1, "passed": False, "iso_sha256": media["sha256"], "checks": {}}
    try:
        replace_boot()
        loop = run(["losetup", "--find", "--show", "--offset", str(start*512),
                    "--sizelimit", str((end-start+1)*512), str(raw)]).stdout.strip()
        if not re.fullmatch(r"/dev/loop[0-9]+", loop):
            raise ValueError("Unexpected fixture loop device")
        listing = json.loads(run(["losetup", "--json", "--output", "NAME,BACK-FILE,OFFSET,SIZELIMIT", loop]).stdout)
        rows = listing.get("loopdevices", [])
        if (len(rows) != 1 or rows[0].get("back-file") != str(raw)
                or rows[0].get("offset") != start*512
                or rows[0].get("sizelimit") != (end-start+1)*512):
            raise ValueError("Loop device differs from the private fixture region")
        run(["cryptsetup", "luksFormat", "--batch-mode", "--type", "luks2", "--key-file", str(key), loop])
        luks_uuid = run(["cryptsetup", "luksUUID", loop]).stdout.strip()
        checks = result["checks"]
        wrong = private/"wrong-passphrase"
        wrong.write_text(secrets.token_hex(32)+"\n")
        wrong.chmod(0o600)
        try:
            rejected = run(["cryptsetup", "open", "--key-file", str(wrong), loop, mapping], check=False)
            checks["wrong_passphrase_rejected"] = rejected.returncode != 0 and not mapper.exists()
        finally:
            wrong.unlink()
        open_data()
        run(["mkfs.ext4", "-m", "0", "-L", "SymbiData", str(mapper)])
        mount_data()
        os.chown(mount, 1000, 1000)
        os.chmod(mount, 0o700)
        for name in ("Documents", "Projects", "Notes", "Reports"):
            (mount/name).mkdir(mode=0o700)
            os.chown(mount/name, 1000, 1000)
        payload = b"Symbi OS disposable persistence acceptance\n"*100
        note = mount/"Documents/acceptance.txt"
        note.write_bytes(payload)
        os.chown(note, 1000, 1000)
        backup = private/"backup.txt"
        backup.write_bytes(note.read_bytes())
        note.unlink()
        note.write_bytes(backup.read_bytes())
        os.chown(note, 1000, 1000)
        checks["backup_restore"] = note.read_bytes() == payload
        # Allocating unwritten extents fills the filesystem without retaining
        # gigabytes of synthetic data or using a user-selected host path.
        filler = mount/"fill-test"
        full = False
        with filler.open("xb") as stream:
            for number in range(16_000):
                try:
                    os.posix_fallocate(stream.fileno(), number*1024**2, 1024**2)
                except OSError as error:
                    if error.errno != errno.ENOSPC:
                        raise
                    full = True
                    break
        checks["full_volume_preserves_existing_data"] = full and note.read_bytes() == payload
        filler.unlink()
        close_data()
        checks["locked_mapping_absent"] = not mapper.exists()
        # Normal update and a deliberately interrupted boot-sector write both
        # operate before the reserved data region. Neither path formats it.
        for stage in ("update", "interrupted_update_recovery"):
            if stage == "interrupted_update_recovery":
                with raw.open("r+b") as stream:
                    stream.write(b"\0"*1024**2)
                    stream.flush()
                    os.fsync(stream.fileno())
            if run(["cryptsetup", "luksUUID", loop]).stdout.strip() != luks_uuid:
                raise ValueError("Encrypted header changed before recovery")
            replace_boot()
            open_data()
            mount_data()
            checks[stage] = note.read_bytes() == payload
            close_data()
        table = json.loads(run(["sfdisk", "--json", str(raw)]).stdout)["partitiontable"]
        data = [row for row in table["partitions"] if row.get("uuid", "").lower() == guid]
        checks["partition_bounds_preserved"] = (len(data) == 1 and data[0]["start"] == start
                                                and data[0]["size"] == end-start+1)
        binding = {"schema": 1, "device": {"serial": "SYMBI-PERSIST-TEST", "model": "fixture-pending",
                   "size": size}, "media": media, "data_start_sector": start, "data_end_sector": end,
                   "data_partuuid": guid, "luks_uuid": luks_uuid}
        (private/"binding.json").write_text(json.dumps(binding)+"\n")
        result.update(passed=all(checks.values()), data_bytes=(end-start+1)*512,
                      data_start_sector=start, luks_uuid=luks_uuid, data_partuuid=guid)
        if not result["passed"]:
            raise ValueError("Native storage acceptance failed")
    except Exception as error:
        result["failure"] = type(error).__name__+": "+str(error)
        raise
    finally:
        if loop and re.fullmatch(r"/dev/loop[0-9]+", loop):
            close_data()
            run(["losetup", "--detach", loop])
        (private/"storage-result.json").write_text(json.dumps(result, indent=2)+"\n")


if __name__ == "__main__":
    main()
