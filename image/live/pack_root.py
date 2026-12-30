"""Package a stopped filesystem, refusing container runtime mounts."""
import os
from pathlib import Path
import subprocess


def require_stopped_mounts(text):
    sources = 0
    for line in text.splitlines():
        fields = line.split()
        if len(fields) < 6:
            raise ValueError("Invalid packaging mount inventory")
        if fields[4].startswith("/source/"):
            raise ValueError("Runtime mount found inside the filesystem being packaged")
        if fields[4] == "/source":
            sources += 1
            if "ro" not in fields[5].split(","):
                raise ValueError("Packaging source must be mounted read-only")
    if sources != 1:
        raise ValueError("Expected one stopped filesystem at /source")


def verify_library_labels(source):
    link = source/"usr/lib64/libssh.so.4"
    target = link.with_name("libssh.so.4.12.0")
    if not link.is_symlink() or link.resolve() != target or not target.is_file():
        raise ValueError("Unexpected live libssh link or target")
    for path in (link, target):
        label = os.getxattr(path, "security.selinux", follow_symlinks=False).rstrip(b"\0")
        if label != b"system_u:object_r:lib_t:s0":
            raise ValueError("Unexpected live library label: "+str(path))
    print("Verified SELinux labels on both the libssh symlink and its target", flush=True)


def compress(source, output):
    for name in ("proc", "sys", "dev"):
        path = source/name
        if path.is_symlink() or not path.is_dir() or any(path.iterdir()):
            raise ValueError("The stopped live filesystem contains a populated API directory")
    critical = ("etc/shadow", "etc/gshadow", "usr/lib/os-release", "etc/containers/policy.json",
                "usr/libexec/symbi-live-installer", "usr/libexec/symbi-persistence")
    before = {name: (source/name).read_bytes() for name in critical}
    if not all(before.values()):
        raise ValueError("A required live filesystem input is empty")
    subprocess.run(["mksquashfs", source, output, "-comp", "xz", "-b", "1M",
                    "-processors", "1", "-mem", "1G", "-noappend", "-no-progress", "-exit-on-error"],
                   check=True, timeout=3500)
    for name, expected in before.items():
        restored = subprocess.run(["unsquashfs", "-processors", "1", "-cat", output, name],
                                  check=True, capture_output=True, timeout=30).stdout
        if restored != expected:
            raise ValueError("Compressed live filesystem changed a required input: "+name)
    print("Stopped root compressed; protected account files, live helpers and trust policy round-trip exactly")


if __name__ == "__main__":
    require_stopped_mounts(Path("/proc/self/mountinfo").read_text())
    verify_library_labels(Path("/source"))
    compress(Path("/source"), Path("/output/squashfs.img"))
