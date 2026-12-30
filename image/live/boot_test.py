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


def capture(output):
    """Keep one bounded view of boot failures without altering guest input."""
    pending = output/"boot-next.ppm"
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
            connection.settimeout(5)
            connection.connect(str(output/"qmp.sock"))
            stream = connection.makefile("rwb", buffering=0)
            def response():
                for _ in range(32):
                    raw = stream.readline(65537)
                    if not raw or len(raw) > 65536:
                        raise ValueError("Invalid QMP observation")
                    value = json.loads(raw)
                    if "event" not in value:
                        return value
                raise ValueError("QMP event limit")
            response()
            stream.write(b'{"execute":"qmp_capabilities"}\n')
            response()
            stream.write((json.dumps({"execute": "screendump", "arguments": {
                "filename": str(pending)}})+"\n").encode())
            if "return" in response() and 0 < pending.stat().st_size <= 16*1024**2:
                pending.replace(output/"boot-screen.ppm")
    except (OSError, ValueError):
        # A screenshot is diagnostic, never boot-success evidence.
        pass
    finally:
        pending.unlink(missing_ok=True)


def machine_arguments():
    # Reserve 2.25 GiB of the 5 GiB offline container for QEMU, GL and I/O.
    return ["-machine", "q35,dump-guest-core=off", "-accel", "tcg,thread=multi,tb-size=256",
            "-cpu", "max", "-m", "2816M", "-smp", "2", "-nodefaults", "-no-user-config",
            "-no-reboot", "-net", "none"]


def media_arguments(iso, persistence):
    if persistence:
        return ["-drive", "file=/private/usb.raw,format=raw,if=none,id=live",
                "-device", "usb-storage,drive=live,bus=usb.0,serial=SYMBI-PERSIST-TEST,bootindex=1"]
    return ["-drive", f"file={iso},media=cdrom,format=raw,readonly=on", "-boot", "order=d"]


def verify_sentinel(output, sentinel, before):
    after = digest(sentinel)
    evidence = {"before_sha256": before, "after_sha256": after, "unchanged": after == before}
    (output/"sentinel.json").write_text(json.dumps(evidence)+"\n")
    return evidence["unchanged"]


def main():
    if not Path("/run/.containerenv").exists() or os.geteuid() != 0:
        raise SystemExit("Use only the disposable hosted live-media boot container")
    inputs, output = Path("/inputs"), Path("/output")
    expected = json.loads((inputs/"expected.json").read_text())
    iso = Path("/live-media/symbi-os-experimental-live.iso")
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
    persistence = expected.get("persistence_phase") in {"first", "second"}
    dropin = base64.b64encode(b"[Unit]\nWants=l.service\n").decode()
    command = ["qemu-system-x86_64", *machine_arguments(),
        "-smbios", "type=1,manufacturer=Symbi-Test,product=Symbi-Live-Smoke",
        "-drive", f"if=pflash,format=raw,readonly=on,file={firmware}",
        "-drive", "if=pflash,format=raw,file=/output/uefi-vars.fd",
        "-drive", f"file={sentinel},format=raw,if=none,id=internal",
        "-device", "virtio-blk-pci,drive=internal",
        "-device", "virtio-vga-gl", "-device", "qemu-xhci,id=usb",
        *media_arguments(iso, persistence),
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
    if persistence:
        for key, path in (("symbi-live-persistence.py", "/inputs/persistence_probe.py"),
                          ("symbi-live-binding.json", "/private/binding.json"),
                          ("symbi-live-test-passphrase", "/private/test-passphrase")):
            command += ["-fw_cfg", "name=opt/io.systemd.credentials/"+key+",file="+path]
    if expected.get("installer_interface") is True:
        command += ["-fw_cfg", "name=opt/io.systemd.credentials/symbi-live-installer.py,file=/inputs/installer_probe.py"]
    environment = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "HOME": "/output", "LANG": "C.UTF-8",
                   "DISPLAY": os.environ["DISPLAY"], "XAUTHORITY": "/inputs/xauthority",
                   "SDL_VIDEODRIVER": "x11", "LIBGL_ALWAYS_SOFTWARE": "1",
                   "GALLIUM_DRIVER": "llvmpipe", "LP_NUM_THREADS": "1", "OMP_NUM_THREADS": "1"}
    with (output/"qemu.log").open("xb") as log:
        child = subprocess.Popen(command, stdout=log, stderr=log, stdin=subprocess.DEVNULL, env=environment)
        deadline = time.monotonic()+27*60
        next_capture = time.monotonic()+45
        try:
            while child.poll() is None and time.monotonic() < deadline:
                for name in ("qemu.log", "serial.log", "guest.json"):
                    path = output/name
                    if path.exists() and path.stat().st_size > (8192 if name == "guest.json" else 2*1024**2):
                        raise ValueError("Live VM evidence exceeded its bound")
                if time.monotonic() >= next_capture:
                    capture(output)
                    next_capture = time.monotonic()+60
                time.sleep(1)
            if child.poll() is None:
                raise TimeoutError("Live ISO did not finish its UEFI boot test")
            if child.returncode != 0:
                raise ValueError(f"Live ISO VM exited with status {child.returncode}")
        finally:
            if child.poll() is None:
                child.kill()
            child.wait(timeout=15)
            unchanged = verify_sentinel(output, sentinel, before)
    result = json.loads((output/"guest.json").read_text())
    if (result.get("passed") is not True or result.get("nonce") != expected["nonce"]
            or result.get("source_commit") != expected["source_commit"] or not unchanged):
        raise ValueError("Live ISO guest checks or internal-disk sentinel failed")
    result.update(iso_sha256=expected["iso_sha256"], internal_sentinel_unchanged=True,
                  uefi_firmware_sha256=digest(firmware), probe_sha256=digest(inputs/"guest_probe.py"))
    (output/"result.json").write_text(json.dumps(result, indent=2)+"\n")


if __name__ == "__main__":
    main()
