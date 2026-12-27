"""Fetch preserved development inputs without changing their selected identity."""
import argparse
import os
from pathlib import Path
import re
import signal
import stat
import subprocess

from image.container.transfer import receive
from image.toolchain.reuse import exact_hash, unique_json

REPOSITORY = 'ThirdKeyAI/symbi-os'
MAX_BYTES = 600 * 1024**2


def read_json(root, relative):
    path = root / relative
    if (not isinstance(relative, str) or not relative.startswith('image/')
            or '..' in Path(relative).parts or path.resolve() != path
            or not path.is_file() or not 0 < path.stat().st_size <= 512 * 1024):
        raise ValueError('Expected bounded direct metadata inside the image tree')
    return unique_json(path.read_bytes())


def selection(root, artifact_id):
    """A release asset is storage; the original component lock is authority."""
    root = Path(root).resolve()
    if not isinstance(artifact_id, str) or not re.fullmatch('[1-9][0-9]*', artifact_id):
        raise ValueError('Expected a canonical artifact ID')
    manifest = read_json(root, 'image/retained-build-inputs.json')
    if (manifest.get('schema') != 1 or manifest.get('repository') != REPOSITORY
            or not exact_hash(manifest.get('source_commit'), 40)
            or not isinstance(manifest.get('release_tag'), str)
            or not manifest['release_tag'].startswith('development-inputs-')):
        raise ValueError('Unexpected retained-input storage manifest')
    try:
        row = manifest['artifacts'][artifact_id]
        if (type(row['id']) is not int or str(row['id']) != artifact_id
                or type(row['bytes']) is not int or not 0 < row['bytes'] <= MAX_BYTES
                or not exact_hash(row['sha256']) or type(row['asset_id']) is not int
                or row['asset_id'] <= 0 or row['asset_name'] != row['sha256'] + '.zip'
                or not isinstance(row['keys'], list) or not row['keys']
                or any(not isinstance(key, str) or not key for key in row['keys'])):
            raise ValueError('Invalid retained artifact identity')
        locked = read_json(root, row['lock'])
        for key in row['keys']:
            locked = locked[key]
        if any(type(locked[key]) is not type(row[key]) or locked[key] != row[key]
               for key in ('id', 'bytes', 'sha256')):
            raise ValueError('Retained input differs from the current component selection')
    except (KeyError, TypeError, AttributeError) as error:
        raise ValueError('Artifact is absent or its retained selection is malformed') from error
    return row


def stop_process(process):
    if process.poll() is not None:
        return
    try:
        os.killpg(process.pid, signal.SIGTERM)
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        os.killpg(process.pid, signal.SIGKILL)
        process.wait(timeout=5)
    except ProcessLookupError:
        process.wait(timeout=5)


def verify_media_provenance(root, artifact_id):
    """Recheck the API observation saved when the media archive was retained.

    This is historical producer evidence, not a claim about today's Actions
    expiry. The component lock still selects the bytes and downstream native
    installation still verifies every package signature.
    """
    from image.desktop_packages.media_contract import require_media_artifact_metadata

    root = Path(root).resolve()
    row = selection(root, artifact_id)
    if (row['lock'] != 'image/desktop_packages/media-rpms.lock.json'
            or row['keys'] != ['closure', 'artifact']):
        raise ValueError('Media provenance must describe the selected media lock')
    try:
        record = row['producer_record']
        return require_media_artifact_metadata(
            read_json(root, row['lock']), record['artifact'], record['run'])
    except (KeyError, TypeError) as error:
        raise ValueError('Missing retained media producer observation') from error


def fetch(root, artifact_id, filename, *, media_provenance=False):
    root = Path(root).resolve()
    row = selection(root, artifact_id)
    if media_provenance:
        verify_media_provenance(root, artifact_id)
    if not isinstance(filename, str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]*\.zip', filename):
        raise ValueError('Expected one cache ZIP filename')
    cache = root / '.cache'
    cache.mkdir(mode=0o700, exist_ok=True)
    output = cache / filename
    if (cache.resolve() != cache or not stat.S_ISDIR(cache.lstat().st_mode)
            or output.exists() or output.is_symlink()):
        raise ValueError('Use a new direct file in the artifact cache')
    command = ['timeout', '--signal=TERM', '--kill-after=5s', '600',
               'gh', 'api', '--hostname', 'github.com', '-H', 'Accept: application/octet-stream',
               f'repos/{REPOSITORY}/releases/assets/{row["asset_id"]}']
    environment = dict(os.environ, GOMAXPROCS='1', GOMEMLIMIT='128MiB')
    process = subprocess.Popen(command, stdout=subprocess.PIPE, start_new_session=True, env=environment)
    try:
        result = receive(root, output, MAX_BYTES, process.stdout, row['bytes'], row['sha256'])
        if process.wait(timeout=10) != 0:
            # receive publishes only fully verified bytes, even if the transport
            # exits unsuccessfully afterward. Never silently treat that as success.
            raise ValueError('Retained input transport failed')
        return result
    except BaseException:
        stop_process(process)
        raise
    finally:
        process.stdout.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('artifact_id')
    parser.add_argument('filename', help='New ZIP filename directly beneath .cache')
    parser.add_argument('--media-provenance', action='store_true',
                        help='Require the retained successful media producer observation')
    args = parser.parse_args()
    result = fetch(Path.cwd(), args.artifact_id, args.filename,
                   media_provenance=args.media_provenance)
    print(f'Verified {args.artifact_id}: {result["bytes"]} bytes, SHA-256 {result["sha256"]}')


if __name__ == '__main__':
    main()
