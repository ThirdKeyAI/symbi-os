"""Exercise the delivered unlock helper on a disposable USB-backed live boot."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import uuid


def run(command, **options):
    return subprocess.run(command, capture_output=True, check=True, timeout=180, **options)


def fixture_disk():
    tree = json.loads(run(["lsblk", "--json", "--tree", "--bytes", "--output",
        "PATH,TYPE,TRAN,SERIAL,MODEL,SIZE,PARTTYPE"]).stdout)
    disks = [disk for disk in tree["blockdevices"] if disk.get("type") == "disk"
             and disk.get("tran") == "usb" and disk.get("serial") == "SYMBI-PERSIST-TEST"]
    if len(disks) != 1 or disks[0].get("size") != 16_000_000_000:
        raise ValueError("Disposable USB fixture is absent or ambiguous")
    return disks[0]


def exercise(credentials, phase):
    if Path("/sys/class/dmi/id/product_name").read_text().strip() != "Symbi-Live-Smoke":
        raise ValueError("Persistence observer is restricted to its disposable VM")
    checks = {}
    binding = json.loads((credentials/"symbi-live-binding.json").read_text())
    disk = fixture_disk()
    efi = [p for p in disk.get("children", []) if (p.get("parttype") or "").lower()
           == "c12a7328-f81f-11d2-ba4b-00a0c93ec93b"]
    if len(efi) != 1:
        raise ValueError("Fixture has no unique EFI partition")
    binding["device"].update(model=disk["model"])
    mount = Path("/run/symbi-fixture-efi")
    mount.mkdir(mode=0o700)
    def save_binding(value):
        run(["mount", "-t", "vfat", "-o", "nodev,nosuid,noexec,umask=0077", efi[0]["path"], str(mount)])
        try:
            destination = mount/"EFI/Symbi"
            destination.mkdir(exist_ok=True)
            (destination/"persistence.json").write_text(json.dumps(value)+"\n")
            run(["sync", "-f", str(destination)])
        finally:
            run(["umount", str(mount)])
    # This is fixture setup only: a real prepared stick already receives its
    # hardware binding from the explicitly confirmed preparation utility.
    if phase == "first":
        save_binding(binding)
    helper = "/usr/libexec/symbi-persistence"
    mapper = Path("/dev/mapper/symbi-persistent-data")
    status = run([helper, "status"]).stdout
    checks["skipped_unlock_keeps_locked"] = b"Locked" in status and not mapper.exists()
    wrong = subprocess.run([helper, "unlock"], input=b"wrong disposable passphrase\n",
                           capture_output=True, timeout=180)
    checks["wrong_password_no_mapping"] = wrong.returncode != 0 and not mapper.exists()
    password = (credentials/"symbi-live-test-passphrase").read_bytes()
    if not 32 <= len(password) <= 128:
        raise ValueError("Invalid disposable test credential")
    run([helper, "unlock"], input=password+b"\n")
    try:
        data = Path("/run/media/symbi-live/SymbiData")
        options = run(["findmnt", "--noheadings", "--output", "OPTIONS", "--mountpoint", str(data)]).stdout.decode().split(",")
        checks["data_mount_restricted"] = {"nodev", "nosuid", "noexec"}.issubset(set(x.strip() for x in options))
        checks["host_fixture_data_retained"] = (data/"Documents/acceptance.txt").read_bytes() == b"Symbi OS disposable persistence acceptance\n"*100
        note = data/"Notes/live-reboot.txt"
        temporary = Path("/etc/symbi-test-temporary")
        payload = b"Created by the live user's first USB boot\n"
        if phase == "first":
            os.seteuid(1000)
            try:
                note.write_bytes(payload)
            finally:
                os.seteuid(0)
            temporary.write_text("Must not survive the live-system reboot\n")
        else:
            checks["user_file_survives_reboot"] = note.read_bytes() == payload
            checks["live_system_state_not_restored"] = not temporary.exists()
        checks["user_file_hash"] = hashlib.sha256(note.read_bytes()).hexdigest() == hashlib.sha256(payload).hexdigest()
    finally:
        run([helper, "lock"])
    checks["explicit_lock_closes_mapping"] = not mapper.exists()
    changed = dict(binding, luks_uuid=str(uuid.uuid4()))
    save_binding(changed)
    try:
        rejected = subprocess.run([helper, "unlock"], input=password+b"\n", capture_output=True, timeout=30)
        checks["wrong_volume_binding_rejected"] = rejected.returncode != 0 and not mapper.exists()
    finally:
        save_binding(binding)
    return checks
