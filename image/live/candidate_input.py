"""Reuse an exact retained ISO for test-only revisions, without recompressing it."""
import json
import os
from pathlib import Path
import re
import shutil
import zipfile

from image.preview.download import API_ROOT, _api_json, _download_redirect, _stream_zip, _validate_metadata
from image.toolchain.reuse import digest, exact_hash, unique_json


MEDIA_FIELDS = ("schema", "filename", "bytes", "sha256", "source_commit", "image_id",
                "image_digest", "package_lock_sha256", "release_qualified")


def validate_candidate(media, selected, image_id, image_digest, packages_hash):
    frozen = selected.get("media", {})
    if (not isinstance(media, dict) or not isinstance(frozen, dict)
            or any(media.get(field) != frozen.get(field) for field in MEDIA_FIELDS)
            or type(media.get("schema")) is not int or media["schema"] != 1
            or media.get("filename") != "symbi-os-experimental-live.iso"
            or type(media.get("bytes")) is not int or not 0 < media["bytes"] < 12*1024**3
            or not exact_hash(media.get("sha256")) or not exact_hash(media.get("source_commit"), 40)
            or not all(re.fullmatch(r"sha256:[a-f0-9]{64}", str(v)) for v in (image_id, image_digest))
            or media["source_commit"] != selected.get("tested_commit")
            or media.get("image_id") != image_id or media.get("image_digest") != image_digest
            or media.get("package_lock_sha256") != packages_hash or media.get("release_qualified") is not False):
        raise ValueError("Retained ISO differs from its frozen producer or current desktop inputs")


def main():
    root = Path.cwd().resolve()
    selected = unique_json((root/"image/live/candidate.lock.json").read_bytes())
    artifact = selected["artifact"]
    if (artifact["name"] != "live-media-candidate" or type(artifact["id"]) is not int
            or artifact["id"] <= 0):
        raise ValueError("Unexpected retained live-media artifact")
    url = API_ROOT+str(artifact["id"])
    token = os.environ["GITHUB_TOKEN"]
    metadata, _ = _api_json(url, token)
    _validate_metadata(metadata, selected)
    archive = root/".cache/live-candidate.zip"
    _stream_zip(_download_redirect(url+"/zip", token), archive, artifact["bytes"], artifact["sha256"])
    unpack(archive, root/".cache/live-candidate", selected, digest(root/"image/live/packages.lock.json"))
    archive.unlink()


def unpack(archive, destination, selected, packages_hash):
    frozen = selected["media"]
    validate_candidate(frozen, selected, frozen["image_id"], frozen["image_digest"], packages_hash)
    allowed = {"symbi-os-experimental-live.iso", "media.json", "SHA256SUMS", "symbi-usb.py",
               "boot-evidence.json", "storage-evidence.json", "persistence-first.json", "persistence-second.json"}
    with zipfile.ZipFile(archive) as source:
        files = source.infolist()
        names = [entry.filename for entry in files]
        if (len(names) != len(set(names)) or not set(names).issubset(allowed)
                or not {"symbi-os-experimental-live.iso", "media.json", "SHA256SUMS"}.issubset(names)):
            raise ValueError("Unexpected retained media archive inventory")
        for entry in files:
            if (entry.is_dir() or entry.external_attr >> 16 & 0o170000 not in (0, 0o100000)
                    or not 0 < entry.file_size <= (selected["media"]["bytes"]
                        if entry.filename.endswith(".iso") else 1024**2)):
                raise ValueError("Invalid retained media archive entry")
        media = unique_json(source.read("media.json"))
        validate_candidate(media, selected, frozen["image_id"], frozen["image_digest"], packages_hash)
        destination.mkdir(mode=0o700)
        iso = destination/media["filename"]
        with source.open(iso.name) as stream, iso.open("xb") as output:
            shutil.copyfileobj(stream, output, 1024*1024)
    if iso.stat().st_size != media["bytes"] or digest(iso) != media["sha256"]:
        raise ValueError("Retained ISO checksum changed")
    # Only the original media identity carries over to the next verification.
    receipt = {name: media[name] for name in MEDIA_FIELDS}
    receipt.update(boot_test_passed=False, installer_test_passed=False, persistence_test_passed=False,
                   installer_interface_passed=False, signature_scope="Ephemeral development transfer only")
    (destination/"media.json").write_text(json.dumps(receipt, indent=2)+"\n")
    (destination/"SHA256SUMS").write_text(media["sha256"]+"  "+iso.name+"\n")


if __name__ == "__main__":
    main()
