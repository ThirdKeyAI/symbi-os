"""Authenticate a retained desktop producer before downloading its large artifact."""
import os
from pathlib import Path
import stat
import sys

from image.boot.inputs import (require_desktop_image,
                               validate_desktop_artifact_metadata,
                               validate_desktop_producer_metadata)
from image.toolchain.reuse import unique_json


MAX_API_BYTES = 4 * 1024 * 1024
RUN_API_ROOT = ('https://api.github.com/repos/ThirdKeyAI/symbi-os/'
                'actions/runs/')


def _identity(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_nlink,
            info.st_uid, info.st_gid, info.st_size, info.st_mtime_ns,
            info.st_ctime_ns)


def _api(root, name):
    path = root / '.cache' / name
    try:
        info = path.lstat()
        identity = _identity(info)
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                or not 0 < info.st_size <= MAX_API_BYTES):
            raise ValueError('Unsafe desktop producer API input')
        raw = path.read_bytes()
        if len(raw) != info.st_size or _identity(path.lstat()) != identity:
            raise ValueError('Desktop producer API input changed while reading')
        return unique_json(raw)
    except OSError as error:
        raise ValueError('Desktop producer API input is unavailable') from error


def validate_cached_metadata(root, variant, producer_only=False):
    if type(producer_only) is not bool:
        raise ValueError('Invalid desktop producer metadata gate mode')
    root = Path(root).resolve()
    lock = unique_json((root / 'image/desktop-images.lock.json').read_bytes())
    pins = unique_json((root / 'image/base-images.json').read_bytes())
    require_desktop_image(lock, pins, variant)
    selected = lock['images'][variant]
    producer = validate_desktop_producer_metadata(
        root, _api(root, 'atomic-image-run.json'),
        _api(root, 'atomic-image-jobs.json'), selected)
    if not producer_only:
        validate_desktop_artifact_metadata(
            _api(root, 'atomic-image-artifact.json'), selected)
    return producer


def fetch_and_validate_producer_metadata(root, variant, token, opener=None):
    """Use the preview downloader's bounded API transport for producer records."""
    from image.preview.download import _api_json, _atomic_publish_bytes

    root = Path(root).resolve()
    lock = unique_json((root / 'image/desktop-images.lock.json').read_bytes())
    pins = unique_json((root / 'image/base-images.json').read_bytes())
    require_desktop_image(lock, pins, variant)
    run_id = lock['images'][variant]['run_id']
    for suffix, name in (
            ('', 'atomic-image-run.json'),
            ('/jobs', 'atomic-image-jobs.json')):
        _, raw = _api_json(RUN_API_ROOT + str(run_id) + suffix, token, opener)
        _atomic_publish_bytes(root / '.cache' / name, raw)
    return validate_cached_metadata(root, variant, producer_only=True)


def main():
    mode = sys.argv[2] if len(sys.argv) == 3 else None
    producer_only = mode == '--producer-only'
    fetch_producer_only = mode == '--fetch-producer-only'
    if (os.environ.get('GITHUB_ACTIONS') != 'true'
            or os.environ.get('RUNNER_ENVIRONMENT') != 'github-hosted'
            or os.environ.get('GITHUB_REPOSITORY') != 'ThirdKeyAI/symbi-os'
            or len(sys.argv) not in (2, 3)
            or sys.argv[1] not in ('generic', 'nvidia')
            or (len(sys.argv) == 3
                and not (producer_only or fetch_producer_only))):
        raise SystemExit('Use the hosted desktop producer metadata gate')
    root = Path.cwd().resolve()
    if fetch_producer_only:
        token = os.environ.pop('GITHUB_TOKEN', None)
        if not token:
            raise SystemExit('Use the hosted desktop producer metadata gate')
        fetch_and_validate_producer_metadata(root, sys.argv[1], token)
    else:
        validate_cached_metadata(
            root, sys.argv[1], producer_only=producer_only)


if __name__ == '__main__':
    main()
