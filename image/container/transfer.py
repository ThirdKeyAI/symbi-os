"""Bound one hosted API response before it reaches the artifact cache."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys


COPY_BYTES = 1024 * 1024
MAX_TRANSFER_BYTES = 13 * 1024**3


def require(condition, message):
    if not condition:
        raise ValueError(message)


def exact_hash(value):
    return (isinstance(value, str)
            and re.fullmatch(r"[a-f0-9]{64}", value) is not None)


def _same_file(left, right):
    return (
        left.st_dev,
        left.st_ino,
        left.st_mode,
        left.st_nlink,
        left.st_uid,
        left.st_gid,
    ) == (
        right.st_dev,
        right.st_ino,
        right.st_mode,
        right.st_nlink,
        right.st_uid,
        right.st_gid,
    )


def receive(root, output, maximum, stream, expected_bytes=None,
            expected_sha256=None):
    """Descriptor-write a direct cache member under one hard byte ceiling."""
    root = Path(root).resolve()
    cache = root / ".cache"
    output = Path(os.path.abspath(os.fspath(output)))
    cache_info = cache.lstat()
    require(not cache.is_symlink() and cache.resolve() == cache
            and stat.S_ISDIR(cache_info.st_mode),
            "hosted transfer cache is not one direct directory")
    require(output.is_absolute() and output.parent == cache
            and output.name not in ("", ".", "..")
            and output.resolve(strict=False) == output
            and not output.exists() and not output.is_symlink(),
            "hosted transfer target is not one new direct cache member")
    require(type(maximum) is int and 0 < maximum <= MAX_TRANSFER_BYTES,
            "hosted transfer byte ceiling is invalid")
    if expected_bytes is None:
        require(expected_sha256 is None,
                "hosted transfer digest lacks an exact byte count")
        hard_limit = maximum
    else:
        require(type(expected_bytes) is int
                and 0 < expected_bytes <= maximum
                and exact_hash(expected_sha256),
                "hosted transfer identity is invalid")
        hard_limit = expected_bytes

    cache_fd = os.open(
        cache, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW)
    descriptor = -1
    created_identity = None
    count = 0
    checksum = hashlib.sha256()
    try:
        require(_same_file(cache_info, os.fstat(cache_fd)),
                "hosted transfer cache changed before intake")
        descriptor = os.open(
            output.name,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC
            | os.O_NOFOLLOW,
            0o600,
            dir_fd=cache_fd,
        )
        created_identity = os.fstat(descriptor)
        require(stat.S_ISREG(created_identity.st_mode)
                and created_identity.st_nlink == 1
                and stat.S_IMODE(created_identity.st_mode) == 0o600,
                "hosted transfer output is not one private regular file")
        while block := stream.read(min(COPY_BYTES, hard_limit + 1 - count)):
            require(isinstance(block, bytes),
                    "hosted transfer stream is not binary")
            count += len(block)
            require(count <= hard_limit,
                    "hosted transfer exceeded its byte ceiling")
            checksum.update(block)
            view = memoryview(block)
            while view:
                written = os.write(descriptor, view)
                require(written > 0, "hosted transfer write stalled")
                view = view[written:]
        os.fsync(descriptor)
        final = os.fstat(descriptor)
        digest = checksum.hexdigest()
        require(count > 0, "hosted transfer response is empty")
        require(_same_file(created_identity, final)
                and stat.S_ISREG(final.st_mode) and final.st_nlink == 1
                and stat.S_IMODE(final.st_mode) == 0o600
                and final.st_size == count,
                "hosted transfer output changed during intake")
        if expected_bytes is not None:
            require(count == expected_bytes and digest == expected_sha256,
                    "hosted transfer bytes differ from the selected identity")
        named = os.stat(output.name, dir_fd=cache_fd, follow_symlinks=False)
        current_cache = cache.lstat()
        require(_same_file(final, named)
                and named.st_size == final.st_size
                and named.st_mtime_ns == final.st_mtime_ns
                and named.st_ctime_ns == final.st_ctime_ns,
                "hosted transfer output name changed during intake")
        require(not cache.is_symlink()
                and _same_file(cache_info, current_cache)
                and _same_file(cache_info, os.fstat(cache_fd)),
                "hosted transfer cache changed during intake")
        os.fsync(cache_fd)
        return {"bytes": count, "sha256": digest}
    except BaseException:
        if descriptor >= 0:
            os.close(descriptor)
            descriptor = -1
        if created_identity is not None:
            try:
                current = os.stat(
                    output.name, dir_fd=cache_fd, follow_symlinks=False)
                if _same_file(created_identity, current):
                    os.unlink(output.name, dir_fd=cache_fd)
                    os.fsync(cache_fd)
            except OSError:
                pass
        raise
    finally:
        if descriptor >= 0:
            os.close(descriptor)
        os.close(cache_fd)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--maximum", required=True, type=int)
    parser.add_argument("--expected-bytes", type=int)
    parser.add_argument("--expected-sha256")
    arguments = parser.parse_args(argv)
    try:
        result = receive(
            arguments.root,
            arguments.output,
            arguments.maximum,
            sys.stdin.buffer,
            arguments.expected_bytes,
            arguments.expected_sha256,
        )
    except (OSError, ValueError) as error:
        parser.exit(1, "Hosted transfer rejected: " + str(error) + "\n")
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
