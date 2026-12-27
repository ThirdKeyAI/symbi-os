"""Bounded snapshot of installed RPM repository and signing-key configuration."""
import hashlib
import os
from pathlib import Path
import stat


def _digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def repository_trust_snapshot(root):
    result = {}
    accounted = set()
    total_bytes = 0
    resolved_root = root.resolve(strict=True)
    bases = ("etc", "usr/etc", "usr/share/factory/etc", "usr/share/secureblue/etc")
    relative_roots = [base + suffix for base in bases
                      for suffix in ("/dnf", "/yum.repos.d", "/pki/rpm-gpg")]
    relative_roots += [
        "usr/share/dnf5/repos.d", "usr/share/dnf/repos.d", "usr/share/pki/rpm-gpg",
        "usr/share/distribution-gpg-keys/fedora",
        "usr/share/distribution-gpg-keys/rpmfusion",
    ]

    def metadata(value):
        return {"uid": value.st_uid, "gid": value.st_gid, "mode": value.st_mode}

    def existing_directory(relative):
        path = resolved_root
        for part in Path(relative).parts:
            path /= part
            try:
                observed = path.lstat()
            except FileNotFoundError:
                return None
            if not stat.S_ISDIR(observed.st_mode):
                raise ValueError("Unexpected repository trust directory path")
        return path

    def remember_directory(path):
        relative = path.relative_to(resolved_root).as_posix()
        if relative not in result:
            result[relative] = {"type": "directory", "lstat": metadata(path.lstat())}
        if len(result) > 1100:
            raise ValueError("Excessive installed RPM trust inputs")

    def count_bytes(path, size):
        nonlocal total_bytes
        resolved = path.resolve(strict=True)
        if resolved not in accounted:
            accounted.add(resolved)
            total_bytes += size
        if total_bytes > 16 * 1024 * 1024:
            raise ValueError("Installed RPM trust inputs exceed their total bound")

    def remember(path):
        relative = path.relative_to(resolved_root).as_posix()
        if relative in result:
            return
        observed = path.lstat()
        if stat.S_ISDIR(observed.st_mode):
            remember_directory(path)
            for child in sorted(path.iterdir()):
                remember(child)
            return
        if stat.S_ISREG(observed.st_mode):
            if observed.st_size > 262144:
                raise ValueError("Oversized installed repository trust input")
            count_bytes(path, observed.st_size)
            result[relative] = {"type": "regular", "lstat": metadata(observed),
                                "bytes": observed.st_size, "sha256": _digest(path)}
        elif stat.S_ISLNK(observed.st_mode):
            try:
                target = path.resolve(strict=True)
                target_observed = target.lstat()
            except (OSError, RuntimeError) as error:
                raise ValueError("Unsafe installed repository trust link") from error
            if (not target.is_relative_to(resolved_root)
                    or not stat.S_ISREG(target_observed.st_mode)
                    or target_observed.st_size > 262144):
                raise ValueError("Unsafe installed repository trust link")
            count_bytes(target, target_observed.st_size)
            result[relative] = {
                "type": "symlink", "lstat": metadata(observed), "link": os.readlink(path),
                "target": target.relative_to(resolved_root).as_posix(),
                "target_lstat": metadata(target_observed), "target_bytes": target_observed.st_size,
                "target_sha256": _digest(target),
            }
        else:
            raise ValueError("Unexpected installed repository trust input")
        if len(result) > 1100:
            raise ValueError("Excessive installed RPM trust inputs")

    for base in bases:
        directory = existing_directory(base)
        if directory is not None:
            remember_directory(directory)
    for relative in relative_roots:
        directory = existing_directory(relative)
        if directory is not None:
            remember(directory)
    return result
