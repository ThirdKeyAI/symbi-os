#!/usr/bin/env python3
"""Serve two fixed, bounded bootc status observations inside the test VM."""
import hashlib
import json
import os
from pathlib import Path
import re
import socket
import struct
import subprocess
import sys

SOCKET_PATH = Path("/run/symbi-qualification/status.sock")
MAX_STATUS_BYTES = 128 * 1024
MAX_ERROR_BYTES = 32 * 1024
STATUS_COMMAND = ["/usr/bin/bootc", "status", "--json"]
STATUS_ENV = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"}
DIAGNOSTIC_PREFIX = "SYMBI_BOOTC_STATUS_FAILURE="
DIAGNOSTIC_EXCERPT_BYTES = 4096
DIAGNOSTIC_SCOPE = "Fixed bootc status failure; no qualification claim"
SENSITIVE_PATTERNS = (
    re.compile(
        r"(?is)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?"
        r"-----END [A-Z ]*PRIVATE KEY-----"
    ),
    re.compile(r"(?is)-----BEGIN [A-Z ]*PRIVATE KEY-----.*"),
    re.compile(r"(?im)\bauthorization\s*:\s*(?:bearer|basic)\s+[^\r\n]*"),
    re.compile(
        r"(?im)\b[A-Z0-9_]*(?:PASSWORD|PASSWD|TOKEN|SECRET|API_KEY|"
        r"PRIVATE_KEY|ACCESS_KEY)[A-Z0-9_]*\s*[:=][^\r\n]*"
    ),
    re.compile(r"(?i)\b(?:github_pat_|gh[pousr]_|glpat-)[A-Za-z0-9_-]+"),
    re.compile(r"(?i)\bssh-(?:rsa|ed25519)\s+[A-Za-z0-9+/=]+(?:\s+[^\n]+)?"),
)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def unique_json(raw):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate bootc status key")
            result[key] = value
        return result
    result = json.loads(raw, object_pairs_hook=unique)
    require(isinstance(result, dict), "bootc status must be a JSON object")
    require(result.get("apiVersion") == "org.containers.bootc/v1"
            and result.get("kind") == "BootcHost", "unexpected bootc status schema")
    return result


def bounded_diagnostic(raw, maximum):
    """Return one hash-bound, printable, redacted tail under fixed limits."""
    require(isinstance(raw, bytes) and len(raw) <= maximum,
            "bootc status diagnostic output exceeded its bound")
    text = raw.decode("utf-8", errors="replace")
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    redacted = "\ufffd" in text
    text = text.replace("\ufffd", "?")
    for pattern in SENSITIVE_PATTERNS:
        text, count = pattern.subn("<redacted>", text)
        redacted = redacted or count > 0
    printable = "".join(
        character
        if character in "\n\t" or (ord(character) >= 32 and not 127 <= ord(character) <= 159)
        else "?"
        for character in text
    )
    redacted = redacted or printable != text
    encoded = printable.encode("utf-8")
    truncated = len(encoded) > DIAGNOSTIC_EXCERPT_BYTES
    if truncated:
        excerpt = encoded[-DIAGNOSTIC_EXCERPT_BYTES:].decode("utf-8", errors="ignore")
    else:
        excerpt = printable
    require(len(excerpt.encode("utf-8")) <= DIAGNOSTIC_EXCERPT_BYTES,
            "bootc status diagnostic excerpt exceeded its bound")
    return {
        "bytes": len(raw),
        "sha256": hashlib.sha256(raw).hexdigest(),
        "excerpt": excerpt,
        "truncated": truncated,
        "redacted": redacted,
    }


def emit_failure_diagnostic(result):
    command_raw = json.dumps(STATUS_COMMAND, separators=(",", ":")).encode()
    diagnostic = {
        "schema": 1,
        "scope": DIAGNOSTIC_SCOPE,
        "command": STATUS_COMMAND,
        "command_sha256": hashlib.sha256(command_raw).hexdigest(),
        "exit_code": result.returncode,
        "stdout": bounded_diagnostic(result.stdout, MAX_STATUS_BYTES),
        "stderr": bounded_diagnostic(result.stderr, MAX_ERROR_BYTES),
    }
    print(DIAGNOSTIC_PREFIX + json.dumps(
        diagnostic, sort_keys=True, separators=(",", ":")),
        file=sys.stderr, flush=True)


def collect_status():
    result = subprocess.run(STATUS_COMMAND,
                            stdin=subprocess.DEVNULL, capture_output=True, timeout=90,
                            env=STATUS_ENV)
    require(type(result.returncode) is int
            and isinstance(result.stdout, bytes) and isinstance(result.stderr, bytes),
            "fixed bootc status result differs")
    require(len(result.stdout) <= MAX_STATUS_BYTES and len(result.stderr) <= MAX_ERROR_BYTES,
            "bootc status output exceeded its bound")
    if result.returncode != 0:
        emit_failure_diagnostic(result)
        raise ValueError("fixed bootc status command failed")
    unique_json(result.stdout)
    return result.stdout


def serve(path, collector, expected_requests=2, required_peer_uid=None):
    """Accept output-only clients; no request bytes can select a root command."""
    path = Path(path)
    require(type(expected_requests) is int and 1 <= expected_requests <= 2,
            "invalid status request count")
    require(path.is_absolute() and path.parent.is_dir() and not path.exists() and not path.is_symlink(),
            "status socket path must be new under an existing directory")
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    identity = None
    try:
        server.bind(str(path))
        bound = path.lstat()
        identity = (bound.st_dev, bound.st_ino)
        os.chmod(path, 0o666)
        server.listen(1)
        server.settimeout(6000)
        for _ in range(expected_requests):
            connection, _ = server.accept()
            with connection:
                pid, uid, gid = struct.unpack("=iII", connection.getsockopt(
                    socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("=iII")))
                # A peer outside this service's private PID namespace is
                # represented by PID 0; its UID and GID remain authoritative.
                require(pid >= 0, "invalid status client credentials")
                if required_peer_uid is None:
                    require(uid != 0, "root may not be the qualification client")
                else:
                    require(uid == required_peer_uid, "unexpected status client identity")
                connection.settimeout(5)
                require(connection.recv(1) == b"", "status socket accepts no request data")
                raw = collector()
                require(isinstance(raw, bytes) and 0 < len(raw) <= MAX_STATUS_BYTES,
                        "invalid bounded status response")
                unique_json(raw)
                connection.sendall(raw)
    finally:
        server.close()
        try:
            current = path.lstat()
        except FileNotFoundError:
            current = None
        if (identity is not None and current is not None
                and (current.st_dev, current.st_ino) == identity):
            path.unlink()


def main():
    if (os.geteuid() != 0 or Path("/run/.containerenv").exists()
            or Path("/sys/class/dmi/id/product_name").read_text().strip()
            != "Symbi-Hosted-Landlock-Probe"):
        raise SystemExit("Use only the disposable hosted Landlock guest service")
    parent = SOCKET_PATH.parent
    info = parent.stat()
    require(info.st_uid == 0 and info.st_gid == 0 and info.st_mode & 0o777 == 0o755,
            "unsafe status runtime directory")
    serve(SOCKET_PATH, collect_status)


if __name__ == "__main__":
    main()
