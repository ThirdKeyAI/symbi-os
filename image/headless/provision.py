#!/usr/bin/env python3
"""Prepare and verify the qualification-only headless provisioning document.

The committed fixture is JSON, which is a valid Butane YAML document.  Keeping
the source in this closed subset avoids adding a YAML parser to the trusted
local preparation path.  A future hosted boot controller must still run the
real Butane converter with ``--strict`` and pass its Ignition result back to
``verify_ignition`` before installing a disposable VM.

This module does not provision a machine and does not qualify an image or OS.
"""

import argparse
import base64
import binascii
import copy
import hashlib
import json
import os
from pathlib import Path
import stat
import struct
from urllib.parse import unquote_to_bytes


ROOT = Path(__file__).resolve().parents[2]
FIXTURE = ROOT / "image/headless/fixtures/qualification.bu"
PLACEHOLDER = "@SYMBI_QUALIFICATION_SSH_PUBLIC_KEY@"
PROFILE = "headless-qualification-provisioning"
ADMIN = "symbi-admin"
BUTANE_VERSION = "1.6.0"
IGNITION_VERSION = "3.5.0"
MAX_INPUT = 256 * 1024
MAX_KEY = 4 * 1024
LISTEN_ADDRESS = "10.0.2.15"
FILE_CONTENTS = {
    "/etc/ssh/sshd_config.d/50-symbi-qualification-listen.conf": {
        "mode": 0o644,
        "inline": "AddressFamily inet\nListenAddress 10.0.2.15\n",
    },
    "/etc/symbi/headless-provision-request": {
        "mode": 0o600,
        "inline": "qualification-only\n",
    },
    "/etc/symbi/qualification-fixture": {
        "mode": 0o600,
        "inline": "P0-07 qualification fixture; never production\n",
    },
}


def _require(condition, message):
    if not condition:
        raise ValueError(message)


def canonical_bytes(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":"),
                       ensure_ascii=True) + "\n").encode("ascii")


def unique_json(raw, label):
    def pairs(rows):
        value = {}
        for key, item in rows:
            if key in value:
                raise ValueError(f"{label} contains a duplicate JSON key")
            value[key] = item
        return value

    try:
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=pairs)
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise ValueError(f"{label} is not strict JSON") from error
    _require(isinstance(value, dict), f"{label} must be a JSON object")
    return value


def _read_regular(path, maximum, label):
    path = Path(path)
    info = path.lstat()
    _require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1,
             f"{label} must be one regular, unlinked file")
    _require(0 < info.st_size <= maximum, f"{label} size is outside its bound")
    descriptor = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
    try:
        opened = os.fstat(descriptor)
        _require((opened.st_dev, opened.st_ino, opened.st_size)
                 == (info.st_dev, info.st_ino, info.st_size),
                 f"{label} changed while opening")
        raw = b""
        while len(raw) < opened.st_size:
            chunk = os.read(descriptor, min(65536, opened.st_size - len(raw)))
            _require(chunk, f"{label} read made no progress")
            raw += chunk
        _require(os.fstat(descriptor).st_size == len(raw),
                 f"{label} changed while reading")
        return raw
    finally:
        os.close(descriptor)


def _ssh_field(blob, offset):
    _require(offset + 4 <= len(blob), "SSH public key wire value is truncated")
    length = struct.unpack(">I", blob[offset:offset + 4])[0]
    offset += 4
    _require(length <= 1024 and offset + length <= len(blob),
             "SSH public key wire value is malformed")
    return blob[offset:offset + length], offset + length


def validate_public_key(raw):
    _require(len(raw) <= MAX_KEY, "qualification SSH public key is too large")
    try:
        text = raw.decode("ascii")
    except UnicodeDecodeError as error:
        raise ValueError("qualification SSH public key must be ASCII") from error
    _require("\x00" not in text and "\r" not in text,
             "qualification SSH public key contains forbidden bytes")
    text = text[:-1] if text.endswith("\n") else text
    _require("\n" not in text and text == text.strip(),
             "qualification SSH public key must be exactly one line")
    fields = text.split(" ")
    _require(len(fields) == 2 and all(fields),
             "qualification SSH public key must not contain options or a comment")
    _require(fields[0] == "ssh-ed25519",
             "qualification SSH public key must use Ed25519")
    try:
        blob = base64.b64decode(fields[1], validate=True)
    except (binascii.Error, ValueError) as error:
        raise ValueError("qualification SSH public key is not canonical base64") from error
    kind, offset = _ssh_field(blob, 0)
    key, offset = _ssh_field(blob, offset)
    _require(kind == b"ssh-ed25519" and len(key) == 32 and offset == len(blob)
             and any(key), "qualification SSH public key wire value is invalid")
    _require(base64.b64encode(blob).decode("ascii") == fields[1],
             "qualification SSH public key base64 is not canonical")
    fingerprint = base64.b64encode(hashlib.sha256(blob).digest()).decode("ascii").rstrip("=")
    return text, "SHA256:" + fingerprint


def load_public_key(path):
    return validate_public_key(_read_regular(path, MAX_KEY, "qualification SSH public key"))


def validate_template(value):
    _require(set(value) == {"variant", "version", "passwd", "storage", "systemd"}
             and value["variant"] == "fcos"
             and value["version"] == BUTANE_VERSION,
             "qualification Butane document header changed")
    passwd = value["passwd"]
    _require(isinstance(passwd, dict) and set(passwd) == {"users"}
             and isinstance(passwd["users"], list)
             and len(passwd["users"]) == 1,
             "qualification Butane user boundary changed")
    user = passwd["users"][0]
    _require(user == {"name": ADMIN, "groups": ["wheel"],
                      "ssh_authorized_keys": [PLACEHOLDER]},
             "qualification administrator or key placeholder changed")
    storage = value["storage"]
    _require(isinstance(storage, dict) and set(storage) == {"files"}
             and isinstance(storage["files"], list),
             "qualification Butane storage boundary changed")
    observed = {}
    for row in storage["files"]:
        _require(isinstance(row, dict)
                 and set(row) == {"path", "overwrite", "mode", "contents"}
                 and row.get("overwrite") is True
                 and isinstance(row.get("contents"), dict)
                 and set(row["contents"]) == {"inline"},
                 "qualification Butane file boundary changed")
        path = row["path"]
        _require(path not in observed and path in FILE_CONTENTS,
                 "qualification Butane file path changed")
        expected = FILE_CONTENTS[path]
        _require(row["mode"] == expected["mode"]
                 and row["contents"]["inline"] == expected["inline"],
                 "qualification Butane file controls changed")
        observed[path] = True
    _require(set(observed) == set(FILE_CONTENTS),
             "qualification Butane file set changed")
    systemd = value["systemd"]
    _require(isinstance(systemd, dict) and set(systemd) == {"units"}
             and systemd["units"] == [
                 {"name": "symbi-headless-provision.service", "enabled": True},
                 {"name": "sshd.service", "enabled": True},
                 {"name": "sshd.socket", "enabled": False, "mask": True},
             ], "qualification Butane service boundary changed")
    return copy.deepcopy(value)


def load_template(path=FIXTURE):
    return validate_template(unique_json(
        _read_regular(path, MAX_INPUT, "qualification Butane template"),
        "qualification Butane template"))


def materialize_template(template, public_key):
    value = validate_template(template)
    key, fingerprint = validate_public_key((public_key + "\n").encode("ascii"))
    value["passwd"]["users"][0]["ssh_authorized_keys"] = [key]
    raw = canonical_bytes(value)
    _require(PLACEHOLDER.encode("ascii") not in raw,
             "qualification key placeholder survived materialization")
    return value, raw, fingerprint


def _data_url(value):
    _require(isinstance(value, str) and value.startswith("data:"),
             "Ignition file contents must use an inline data URL")
    header, separator, payload = value.partition(",")
    _require(separator == "," and len(payload) <= MAX_INPUT,
             "Ignition inline data URL is malformed")
    try:
        if header.endswith(";base64"):
            return base64.b64decode(payload, validate=True)
        _require(";base64" not in header,
                 "Ignition inline data URL encoding is unsupported")
        return unquote_to_bytes(payload)
    except (binascii.Error, ValueError) as error:
        raise ValueError("Ignition inline data URL is malformed") from error


def verify_ignition(value, public_key):
    key, fingerprint = validate_public_key((public_key + "\n").encode("ascii"))
    _require(set(value) == {"ignition", "passwd", "storage", "systemd"},
             "rendered Ignition top-level boundary changed")
    _require(value["ignition"] == {"version": IGNITION_VERSION},
             "rendered Ignition version or merge boundary changed")
    users = value["passwd"]
    _require(isinstance(users, dict) and set(users) == {"users"}
             and users["users"] == [{"groups": ["wheel"], "name": ADMIN,
                                      "sshAuthorizedKeys": [key]}],
             "rendered Ignition administrator boundary changed")
    storage = value["storage"]
    _require(isinstance(storage, dict) and set(storage) == {"files"}
             and isinstance(storage["files"], list),
             "rendered Ignition storage boundary changed")
    observed = {}
    for row in storage["files"]:
        _require(isinstance(row, dict)
                 and set(row) == {"path", "overwrite", "mode", "contents"}
                 and row.get("overwrite") is True
                 and isinstance(row.get("contents"), dict)
                 and set(row["contents"]) == {"source"},
                 "rendered Ignition file boundary changed")
        path = row["path"]
        _require(path not in observed and path in FILE_CONTENTS,
                 "rendered Ignition file path changed")
        expected = FILE_CONTENTS[path]
        _require(row["mode"] == expected["mode"]
                 and _data_url(row["contents"]["source"])
                 == expected["inline"].encode("utf-8"),
                 "rendered Ignition file controls changed")
        observed[path] = True
    _require(set(observed) == set(FILE_CONTENTS),
             "rendered Ignition file set changed")
    systemd = value["systemd"]
    _require(isinstance(systemd, dict) and set(systemd) == {"units"}
             and systemd["units"] == [
                 {"enabled": True, "name": "symbi-headless-provision.service"},
                 {"enabled": True, "name": "sshd.service"},
                 {"enabled": False, "mask": True, "name": "sshd.socket"},
             ], "rendered Ignition service boundary changed")
    return {
        "administrator": ADMIN,
        "public_key_fingerprint": fingerprint,
        "management_listen_address": LISTEN_ADDRESS,
        "password_authentication": False,
        "root_login": False,
        "sshd_service_enabled": True,
        "sshd_socket_masked": True,
        "authorized_key_runtime_path":
            "/home/symbi-admin/.ssh/authorized_keys.d/ignition",
        "authorized_key_runtime_path_observed": False,
        "qualification_fixture": True,
    }


def _write_new(path, raw, mode):
    path = Path(path)
    _require(path.is_absolute(), "output path must be absolute")
    parent = path.parent
    _require(path.name not in ("", ".", "..") and Path(path.name).name == path.name,
             "output target must be one basename")
    parent_info = parent.lstat()
    _require(stat.S_ISDIR(parent_info.st_mode) and not stat.S_ISLNK(parent_info.st_mode),
             "output parent must be a real directory")
    parent_descriptor = os.open(
        parent, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW)
    descriptor = None
    try:
        opened_parent = os.fstat(parent_descriptor)
        _require((opened_parent.st_dev, opened_parent.st_ino)
                 == (parent_info.st_dev, parent_info.st_ino),
                 "output parent changed while opening")
        descriptor = os.open(
            path.name, os.O_WRONLY | os.O_CREAT | os.O_EXCL
            | os.O_CLOEXEC | os.O_NOFOLLOW, mode, dir_fd=parent_descriptor)
        view = memoryview(raw)
        while view:
            written = os.write(descriptor, view)
            _require(written > 0, "output write made no progress")
            view = view[written:]
        os.fchmod(descriptor, mode)
        os.fsync(descriptor)
        created = os.stat(path.name, dir_fd=parent_descriptor,
                          follow_symlinks=False)
        _require(stat.S_ISREG(created.st_mode) and created.st_nlink == 1
                 and stat.S_IMODE(created.st_mode) == mode,
                 "output controls changed")
        os.fsync(parent_descriptor)
    finally:
        if descriptor is not None:
            os.close(descriptor)
        os.close(parent_descriptor)


def prepare(public_key_path, output, template_path=FIXTURE):
    key, fingerprint = load_public_key(public_key_path)
    template = load_template(template_path)
    _, raw, observed = materialize_template(template, key)
    _require(observed == fingerprint, "qualification key identity changed")
    _write_new(output, raw, 0o600)
    return {"public_key_fingerprint": fingerprint,
            "butane_sha256": hashlib.sha256(raw).hexdigest()}


def verify(ignition_path, public_key_path, evidence_path):
    key, fingerprint = load_public_key(public_key_path)
    raw = _read_regular(ignition_path, MAX_INPUT, "rendered Ignition document")
    result = verify_ignition(unique_json(raw, "rendered Ignition document"), key)
    _require(result["public_key_fingerprint"] == fingerprint,
             "rendered Ignition key identity changed")
    evidence = {
        "schema": 1,
        "profile": PROFILE,
        "fixture_sha256": hashlib.sha256(FIXTURE.read_bytes()).hexdigest(),
        "ignition_sha256": hashlib.sha256(raw).hexdigest(),
        **result,
        "rendered_ignition_structure_verified": True,
        "butane_strict_conversion_observed": False,
        "image_built": False,
        "vm_booted": False,
        "os_qualified": False,
        "release_qualified": False,
        "scope": ("Qualification fixture input and rendered-Ignition structure; "
                  "no image, boot, SSH, OS, or release qualification"),
    }
    evidence_raw = canonical_bytes(evidence)
    _require(key.encode("ascii") not in evidence_raw,
             "public key bytes entered retained evidence")
    _write_new(evidence_path, evidence_raw, 0o644)
    return evidence


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)
    prepare_parser = subparsers.add_parser("prepare")
    prepare_parser.add_argument("--public-key", required=True, type=Path)
    prepare_parser.add_argument("--output", required=True, type=Path)
    verify_parser = subparsers.add_parser("verify")
    verify_parser.add_argument("--public-key", required=True, type=Path)
    verify_parser.add_argument("--ignition", required=True, type=Path)
    verify_parser.add_argument("--evidence", required=True, type=Path)
    args = parser.parse_args()
    try:
        if args.command == "prepare":
            result = prepare(args.public_key, args.output)
        else:
            result = verify(args.ignition, args.public_key, args.evidence)
    except (OSError, ValueError) as error:
        parser.exit(1, f"Headless qualification provisioning refused: {error}\n")
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
