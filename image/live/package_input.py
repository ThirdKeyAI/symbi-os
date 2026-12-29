"""Download and unpack only the frozen live-package artifact."""
import json
import os
from pathlib import Path
import shutil
import zipfile

from image.preview.download import (
    API_ROOT, _api_json, _download_redirect, _stream_zip, _validate_metadata,
)
from image.live.contract import validate_packages, discovery_summary
from image.toolchain.reuse import digest, unique_json


def unpack(archive, destination, lock, trust, requirements):
    rows = validate_packages(lock["discovery"], requirements, trust["key"]["fingerprint"])
    expected = {"manifest.json": None}
    expected.update({"rpms/"+r["filename"]: r for r in rows})
    if (archive.is_symlink() or archive.stat().st_size != lock["artifact"]["bytes"]
            or digest(archive) != lock["artifact"]["sha256"]):
        raise ValueError("Live-package archive differs from frozen input")
    destination.mkdir(mode=0o700)
    try:
        with zipfile.ZipFile(archive) as source:
            files = [item for item in source.infolist() if not item.is_dir()]
            if len(files) != len(expected) or {i.filename for i in files} != set(expected):
                raise ValueError("Live-package archive inventory differs")
            for item in files:
                mode = item.external_attr >> 16
                if mode & 0o170000 not in (0, 0o100000):
                    raise ValueError("Nonregular live-package archive entry")
                row = expected[item.filename]
                if item.file_size != (row["bytes"] if row else lock["manifest_bytes"]):
                    raise ValueError("Live-package archive entry size differs")
                target = destination/item.filename
                target.parent.mkdir(exist_ok=True)
                with source.open(item) as stream, target.open("xb") as output:
                    shutil.copyfileobj(stream, output, 1024*1024)
                if row and digest(target) != row["sha256"]:
                    raise ValueError("Live-package payload hash differs")
        if (digest(destination/"manifest.json") != lock["manifest_sha256"]
                or discovery_summary(unique_json((destination/"manifest.json").read_bytes())) != lock["discovery"]):
            raise ValueError("Live-package discovery manifest differs")
    except Exception:
        shutil.rmtree(destination)
        raise


def main():
    root = Path.cwd().resolve()
    lock = unique_json((root/"image/live/packages.lock.json").read_bytes())
    token = os.environ["GITHUB_TOKEN"]
    artifact = lock["artifact"]
    url = API_ROOT+str(artifact["id"])
    metadata, _ = _api_json(url, token)
    _validate_metadata(metadata, lock)
    archive = root/".cache/live-packages.zip"
    _stream_zip(_download_redirect(url+"/zip", token), archive,
                artifact["bytes"], artifact["sha256"])
    unpack(archive, root/".cache/live-frozen-packages", lock,
           unique_json((root/"image/hyprland/fedora-package-trust.json").read_bytes()),
           unique_json((root/"image/live/requirements.json").read_bytes()))
    archive.unlink()


if __name__ == "__main__":
    main()
