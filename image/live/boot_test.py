"""UEFI smoke boot of the actual ISO, with an untouched internal-disk sentinel."""
import base64
import hashlib
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import time


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def main():
    if not Path("/run/.containerenv").exists() or os.geteuid() != 0:
        raise SystemExit("Use only the disposable hosted live-media boot container")
    inputs, output = Path("/inputs"), Path("/output")
    expected = json.loads((inputs/"expected.json").read_text())
    iso = Path("/media/symbi-os-experimental-live.iso")
    if digest(iso) != expected["iso_sha256"]:
        raise ValueError("ISO changed before its boot test")
    firmware = Path("/usr/share/edk2/ovmf/OVMF_CODE.fd")
    variables = Path("/usr/share/edk2/ovmf/OVMF_VARS.fd")
    if not firmware.is_file() or not variables.is_file():
        firmware = Path("/usr/share/edk2/ovmf/OVMF_CODE_4M.fd")
        variables = Path("/usr/share/edk2/ovmf/OVMF_VARS_4M.fd")
    if not firmware.is_file() or not variables.is_file():
        raise ValueError("Pinned UEFI firmware is unavailable")
    shutil.copyfile(variables, output/"uefi-vars.fd")
    sentinel = output/"internal-sentinel.raw"
    with sentinel.open("xb") as stream:
        stream.truncate(128*1024**2)
    subprocess.run(["mkfs.ext4", "-F", "-L", "DO_NOT_MODIFY", str(sentinel)], check=True,
                   capture_output=True, timeout=60)
    before = digest(sentinel)
    dropin = base64.b64encode(b"[Unit]\nWants=l.service\n").decode()
    command = ["qemu-system-x86_64", "-machine", "q35,dump-guest-core=off", "-accel", "tcg,thread=multi",
        "-cpu", "max", "-m", "2048M", "-smp", "2", "-nodefaults", "-no-user-config", "-no-reboot",
        "-net", "none", "-smbios", "type=1,manufacturer=Symbi-Test,product=Symbi-Live-Smoke",
        "-drive", f"if=pflash,format=raw,readonly=on,file={firmware}",
        "-drive", "if=pflash,format=raw,file=/output/uefi-vars.fd",
        "-drive", f"file={iso},media=cdrom,format=raw,readonly=on",
        "-drive", f"file={sentinel},format=raw,if=none,id=internal",
        "-device", "virtio-blk-pci,drive=internal", "-boot", "order=d",
        "-device", "virtio-vga-gl", "-device", "qemu-xhci,id=usb",
        "-device", "usb-kbd,bus=usb.0", "-device", "usb-tablet,bus=usb.0",
        "-device", "virtio-rng-pci", "-device", "virtio-serial-pci",
        "-chardev", "file,id=report,path=/output/guest.json",
        "-device", "virtserialport,chardev=report,name=org.symbi.live",
        "-serial", "file:/output/serial.log", "-qmp", "unix:/output/qmp.sock,server=on,wait=off",
        "-monitor", "none", "-display", "sdl,gl=on", "-smbios",
        "type=11,value=io.systemd.credential.binary:systemd.unit-dropin.graphical.target~symbi-live="+dropin]
    for key, filename in (("systemd.extra-unit.l.service", "l.service"),
                          ("symbi-live-probe.py", "guest_probe.py"),
                          ("symbi-live-expected.json", "expected.json")):
        command += ["-fw_cfg", "name=opt/io.systemd.credentials/"+key+",file=/inputs/"+filename]
    environment = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "HOME": "/output", "LANG": "C.UTF-8",
                   "DISPLAY": os.environ["DISPLAY"], "XAUTHORITY": "/inputs/xauthority",
                   "SDL_VIDEODRIVER": "x11", "LIBGL_ALWAYS_SOFTWARE": "1",
                   "GALLIUM_DRIVER": "llvmpipe", "LP_NUM_THREADS": "1"}
    with (output/"qemu.log").open("xb") as log:
        child = subprocess.Popen(command, stdout=log, stderr=log, stdin=subprocess.DEVNULL, env=environment)
        deadline = time.monotonic()+14*60
        try:
            while child.poll() is None and time.monotonic() < deadline:
                for name in ("qemu.log", "serial.log", "guest.json"):
                    path = output/name
                    if path.exists() and path.stat().st_size > (8192 if name == "guest.json" else 2*1024**2):
                        raise ValueError("Live VM evidence exceeded its bound")
                time.sleep(1)
            if child.poll() is None:
                raise TimeoutError("Live ISO did not finish its UEFI boot test")
            if child.returncode != 0:
                raise ValueError("Live ISO VM failed")
        finally:
            if child.poll() is None:
                child.kill()
            child.wait(timeout=15)
    result = json.loads((output/"guest.json").read_text())
    if (result.get("passed") is not True or result.get("nonce") != expected["nonce"]
            or result.get("source_commit") != expected["source_commit"] or digest(sentinel) != before):
        raise ValueError("Live ISO guest checks or internal-disk sentinel failed")
    result.update(iso_sha256=expected["iso_sha256"], internal_sentinel_unchanged=True,
                  uefi_firmware_sha256=digest(firmware), probe_sha256=digest(inputs/"guest_probe.py"))
    (output/"result.json").write_text(json.dumps(result, indent=2)+"\n")


if __name__ == "__main__":
    main()
