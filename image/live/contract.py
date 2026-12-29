"""Small fail-closed contracts for live media inputs."""
from pathlib import PurePosixPath
import re


def discovery_summary(value):
    """Retain pins and trust results, not raw command transcripts, in Git."""
    return {key: value[key] for key in ("schema", "passed", "os_qualified", "requirements",
            "key", "packages", "installed_packages_unchanged", "negative_controls")}


def validate_preparation(value, source, lock_hash, archive):
    if (value.get("passed") is not True or value.get("variant") != "generic"
            or value.get("source_commit") != source or value.get("lock_sha256") != lock_hash
            or value.get("verified_archive") != archive):
        raise ValueError("Live-media source preparation does not match this run")


def validate_packages(value, requirements, fingerprint):
    if (value.get("passed") is not True or value.get("os_qualified") is not False
            or value.get("requirements") != requirements
            or value.get("installed_packages_unchanged") is not True
            or value.get("negative_controls") != {
                "missing_key_rejected": True, "tampered_package_rejected": True}):
        raise ValueError("Live-media signed package discovery is incomplete")
    rows = value.get("packages")
    if not isinstance(rows, list) or not 0 < len(rows) <= 512:
        raise ValueError("Unexpected live-media package count")
    names, identities, total = set(), set(), 0
    for row in rows:
        name = row.get("filename", "")
        size = row.get("bytes")
        nevra = row.get("nevra")
        if (not isinstance(name, str) or PurePosixPath(name).name != name
                or not re.fullmatch(r"[A-Za-z0-9+_.~:^\-]+\.rpm", name)
                or name in names or not isinstance(nevra, str) or not nevra
                or nevra in identities or type(size) is not int or size <= 0
                or row.get("signature_verified") is not True
                or row.get("key_fingerprint") != fingerprint
                or not re.fullmatch(r"[0-9a-f]{64}", row.get("sha256", ""))):
            raise ValueError("Invalid, duplicate or unauthenticated live-media RPM")
        names.add(name)
        identities.add(nevra)
        total += size
    if total > 2 * 1024**3:
        raise ValueError("Live-media package delta exceeds 2 GiB")
    return rows
