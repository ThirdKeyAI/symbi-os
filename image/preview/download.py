"""Bound the selected desktop-image artifact before it reaches preview tooling."""
import hashlib
import os
from pathlib import Path
import signal
import stat
import time
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import build_opener, HTTPRedirectHandler, Request

from image.boot.inputs import require_desktop_image
from image.preview.contract import unique_json


REPOSITORY = "ThirdKeyAI/symbi-os"
REPOSITORY_ID = 1472078858
API_ROOT = "https://api.github.com/repos/" + REPOSITORY + "/actions/artifacts/"
MAX_API_BYTES = 1024 * 1024
MAX_ARTIFACT_BYTES = 13 * 1024**3
TRANSFER_SECONDS = 15 * 60
CHUNK_BYTES = 1024 * 1024
USER_AGENT = "SymbiOS-desktop-preview/1"


def require(condition, message):
    if not condition:
        raise ValueError(message)


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, request, file_pointer, code, message, headers,
                         new_url):
        return None


def _canonical_api_url(value):
    if not isinstance(value, str):
        return False
    try:
        parsed = urlsplit(value)
    except ValueError:
        return False
    return (parsed.scheme == "https"
            and parsed.hostname == "api.github.com" and parsed.port in (None, 443)
            and parsed.username is None and parsed.password is None
            and parsed.query == "" and parsed.fragment == ""
            and parsed.path.startswith("/repos/ThirdKeyAI/symbi-os/"))


def _trusted_artifact_redirect(value):
    if (not isinstance(value, str) or not value or "\\" in value
            or any(character.isspace() or ord(character) < 33
                   for character in value)):
        return False
    try:
        parsed = urlsplit(value)
        port = parsed.port
    except ValueError:
        return False
    host = parsed.hostname or ""
    return (parsed.scheme == "https" and parsed.username is None
            and parsed.password is None and parsed.fragment == ""
            and port in (None, 443) and parsed.path.startswith("/")
            and host.endswith((
                ".blob.core.windows.net", ".githubusercontent.com")))


def _headers(token=None):
    result = {
        "Accept-Encoding": "identity", "User-Agent": USER_AGENT,
    }
    if token is not None:
        result.update({
            "Accept": "application/vnd.github+json",
            "Authorization": "Bearer " + token,
            "X-GitHub-Api-Version": "2022-11-28",
        })
    return result


def _api_json(url, token, opener=None):
    require(_canonical_api_url(url) and isinstance(token, str) and token,
            "Desktop-preview API request is malformed")
    opener = build_opener(_NoRedirect) if opener is None else opener
    request = Request(url, headers=_headers(token))
    with opener.open(request, timeout=30) as response:
        length = response.headers.get("Content-Length")
        require(response.status == 200 and response.geturl() == url
                and isinstance(length, str) and length.isdigit()
                and 0 < int(length) <= MAX_API_BYTES,
                "Desktop-preview API response identity changed")
        raw = response.read(MAX_API_BYTES + 1)
    require(0 < len(raw) <= MAX_API_BYTES and len(raw) == int(length),
            "Desktop-preview API response exceeded its bound")
    return unique_json(raw), raw


def _validate_metadata(value, selected):
    artifact = selected["artifact"]
    workflow = value.get("workflow_run") if isinstance(value, dict) else None
    require(type(value) is dict
            and value.get("id") == artifact["id"]
            and value.get("name") == artifact["name"]
            and value.get("size_in_bytes") == artifact["bytes"]
            and value.get("digest") == "sha256:" + artifact["sha256"]
            and value.get("expired") is False
            and type(workflow) is dict
            and workflow.get("id") == selected["run_id"]
            and workflow.get("head_sha") == selected["tested_commit"]
            and workflow.get("repository_id") == REPOSITORY_ID
            and workflow.get("head_repository_id") == REPOSITORY_ID,
            "Desktop-preview artifact API record differs from the selected lock")
    return value


def _download_redirect(url, token, opener=None):
    require(_canonical_api_url(url) and isinstance(token, str) and token,
            "Desktop-preview artifact endpoint is malformed")
    opener = build_opener(_NoRedirect) if opener is None else opener
    request = Request(url, headers=_headers(token))
    try:
        response = opener.open(request, timeout=30)
    except HTTPError as error:
        try:
            require(error.code in {302, 307}
                    and isinstance(error.headers.get("Location"), str),
                    "Desktop-preview artifact endpoint did not redirect")
            location = error.headers["Location"]
        finally:
            error.close()
    else:
        response.close()
        raise ValueError("Desktop-preview artifact endpoint bypassed its redirect")
    require(_trusted_artifact_redirect(location),
            "Desktop-preview artifact redirect host is not trusted")
    return location


def _real_directory(path):
    path = Path(path)
    info = path.lstat()
    require(path.is_absolute() and stat.S_ISDIR(info.st_mode)
            and not path.is_symlink() and path.resolve() == path
            and info.st_uid == os.geteuid() and not info.st_mode & 0o022,
            "Desktop-preview transfer directory is unsafe")
    return path


def _write_all(descriptor, raw):
    view = memoryview(raw)
    while view:
        count = os.write(descriptor, view)
        require(count > 0, "Desktop-preview artifact write stalled")
        view = view[count:]


def _file_identity(info):
    return (info.st_dev, info.st_ino, stat.S_IFMT(info.st_mode),
            info.st_uid, info.st_gid)


def _unlink_identity(path, identity):
    if identity is None:
        return False
    try:
        info = Path(path).lstat()
    except FileNotFoundError:
        return False
    if _file_identity(info) != identity:
        return False
    Path(path).unlink()
    return True


def _atomic_publish_bytes(destination, raw, *, ownership=None, ownership_key=None):
    destination = Path(destination)
    parent = _real_directory(destination.parent)
    require(isinstance(raw, bytes) and 0 < len(raw) <= MAX_API_BYTES
            and ((ownership is None and ownership_key is None)
                 or (isinstance(ownership, dict) and isinstance(ownership_key, str)
                     and ownership_key not in ownership))
            and not destination.exists() and not destination.is_symlink(),
            "Desktop-preview transfer destination exists")
    partial = destination.with_name("." + destination.name + ".partial")
    descriptor = None
    partial_identity = None
    try:
        descriptor = os.open(
            partial, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC
            | os.O_NOFOLLOW, 0o600)
        partial_identity = _file_identity(os.fstat(descriptor))
        _write_all(descriptor, raw)
        os.fsync(descriptor)
        os.close(descriptor)
        descriptor = None
        require(_file_identity(partial.lstat()) == partial_identity,
                "Desktop-preview metadata partial file changed")
        os.link(partial, destination, follow_symlinks=False)
        require(_file_identity(destination.lstat()) == partial_identity,
                "Desktop-preview metadata publish identity changed")
        require(_unlink_identity(partial, partial_identity),
                "Desktop-preview metadata partial file changed")
        descriptor = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        os.fsync(descriptor)
        info = destination.lstat()
        require(_file_identity(info) == partial_identity
                and stat.S_ISREG(info.st_mode) and info.st_nlink == 1
                and info.st_size == len(raw),
                "Desktop-preview metadata publish identity changed")
        if ownership is not None:
            ownership[ownership_key] = partial_identity
    except BaseException:
        _unlink_identity(destination, partial_identity)
        raise
    finally:
        if descriptor is not None:
            os.close(descriptor)
        _unlink_identity(partial, partial_identity)


def _stream_zip(url, destination, expected_bytes, expected_sha256, *,
                opener=None, clock=time.monotonic, ownership=None,
                ownership_key=None):
    require(_trusted_artifact_redirect(url)
            and type(expected_bytes) is int
            and 0 < expected_bytes <= MAX_ARTIFACT_BYTES
            and isinstance(expected_sha256, str) and len(expected_sha256) == 64
            and all(character in "0123456789abcdef"
                    for character in expected_sha256)
            and ((ownership is None and ownership_key is None)
                 or (isinstance(ownership, dict) and isinstance(ownership_key, str)
                     and ownership_key not in ownership)),
            "Desktop-preview artifact transfer selection is invalid")
    opener = build_opener(_NoRedirect) if opener is None else opener
    destination = Path(destination)
    parent = _real_directory(destination.parent)
    require(not destination.exists() and not destination.is_symlink(),
            "Desktop-preview ZIP destination exists")
    partial = destination.with_name("." + destination.name + ".partial")
    descriptor = None
    partial_identity = None
    checksum = hashlib.sha256()
    total = 0
    deadline = clock() + TRANSFER_SECONDS
    try:
        descriptor = os.open(
            partial, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC
            | os.O_NOFOLLOW, 0o600)
        partial_identity = _file_identity(os.fstat(descriptor))
        request = Request(url, headers=_headers())
        try:
            response = opener.open(request, timeout=30)
        except HTTPError as error:
            error.close()
            raise ValueError(
                "Desktop-preview artifact storage redirected or refused") from None
        with response:
            length = response.headers.get("Content-Length")
            require(response.status == 200 and response.geturl() == url
                    and isinstance(length, str) and length.isdigit()
                    and int(length) == expected_bytes,
                    "Desktop-preview artifact response identity changed")
            while True:
                require(clock() <= deadline,
                        "Desktop-preview artifact transfer exceeded its deadline")
                block = response.read(min(CHUNK_BYTES, expected_bytes - total + 1))
                if not block:
                    break
                total += len(block)
                require(total <= expected_bytes,
                        "Desktop-preview artifact transfer exceeded its byte ceiling")
                checksum.update(block)
                _write_all(descriptor, block)
        require(total == expected_bytes and checksum.hexdigest() == expected_sha256,
                "Desktop-preview artifact bytes differ from the selected lock")
        os.fsync(descriptor)
        os.close(descriptor)
        descriptor = None
        require(_file_identity(partial.lstat()) == partial_identity,
                "Desktop-preview artifact partial file changed")
        os.link(partial, destination, follow_symlinks=False)
        require(_file_identity(destination.lstat()) == partial_identity,
                "Desktop-preview artifact publish identity changed")
        require(_unlink_identity(partial, partial_identity),
                "Desktop-preview artifact partial file changed")
        descriptor = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        os.fsync(descriptor)
        info = destination.lstat()
        require(_file_identity(info) == partial_identity
                and stat.S_ISREG(info.st_mode) and info.st_nlink == 1
                and info.st_size == expected_bytes,
                "Desktop-preview published artifact identity changed")
        if ownership is not None:
            ownership[ownership_key] = partial_identity
    except BaseException:
        _unlink_identity(destination, partial_identity)
        raise
    finally:
        if descriptor is not None:
            os.close(descriptor)
        _unlink_identity(partial, partial_identity)


def download_selected(root, token, *, opener=None):
    root = Path(root).resolve()
    lock = unique_json((root / "image/desktop-images.lock.json").read_bytes())
    pins = unique_json((root / "image/base-images.json").read_bytes())
    require_desktop_image(lock, pins, "generic")
    selected = lock["images"]["generic"]
    artifact = selected["artifact"]
    require(artifact["bytes"] <= MAX_ARTIFACT_BYTES,
            "Desktop-preview selected artifact is too large")
    cache = _real_directory(root / ".cache")
    metadata_path = cache / "atomic-image-artifact.json"
    zip_path = cache / "atomic-development-image.zip"
    require(not metadata_path.exists() and not zip_path.exists(),
            "Desktop-preview transfer outputs already exist")
    artifact_url = API_ROOT + str(artifact["id"])
    ownership = {}
    try:
        metadata, metadata_raw = _api_json(artifact_url, token, opener)
        _validate_metadata(metadata, selected)
        location = _download_redirect(artifact_url + "/zip", token, opener)
        _stream_zip(location, zip_path, artifact["bytes"], artifact["sha256"],
                    opener=opener, ownership=ownership, ownership_key="zip")
        _atomic_publish_bytes(
            metadata_path, metadata_raw, ownership=ownership,
            ownership_key="metadata")
    except BaseException:
        _unlink_identity(metadata_path, ownership.get("metadata"))
        _unlink_identity(zip_path, ownership.get("zip"))
        raise
    return metadata_path, zip_path


def main():
    token = os.environ.pop("GITHUB_TOKEN", None)
    if (os.environ.get("GITHUB_ACTIONS") != "true"
            or os.environ.get("GITHUB_REPOSITORY") != REPOSITORY):
        raise SystemExit("Desktop-preview artifact transfer requires its hosted workflow")
    root = Path.cwd().resolve()
    cache = root / ".cache"
    cache.mkdir(mode=0o700, exist_ok=True)

    def interrupted(_signum, _frame):
        raise InterruptedError("Desktop-preview artifact transfer interrupted")

    previous = {
        name: signal.signal(name, interrupted)
        for name in (signal.SIGINT, signal.SIGTERM)
    }
    try:
        download_selected(root, token)
    except BaseException:
        raise SystemExit("Desktop-preview artifact transfer failed") from None
    finally:
        for name, handler in previous.items():
            signal.signal(name, handler)


if __name__ == "__main__":
    main()
