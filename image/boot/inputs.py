"""Verify a retained development image before any hosted boot installer sees it."""
import hashlib
import os
from pathlib import Path
import shutil
import stat
import zipfile

from image.toolchain.reuse import digest, exact_hash, unique_json


REPOSITORY = {'id': 1472078858, 'full_name': 'ThirdKeyAI/symbi-os'}
WORKFLOW = {
    'id': 431169773,
    'name': 'Desktop image assembly',
    'path': '.github/workflows/desktop-image.yml',
    'sha256': '7270c1ac80185143399ec5479a80a45e9677edc9ac47443d06179a149d2aae87',
}

# These immutable images predate the current workflow bytes. Their exact
# run, commit, artifact and historical workflow identities remain consumable;
# no other producer may use the historical workflow hash.
LEGACY_WORKFLOW_PRODUCERS = frozenset({
    (
        52009312331, '593edc61ed6586a5b614302042a3b2868632a5e7',
        17936323933, 'desktop-development-image-generic', 4529711573,
        'ba831b5ab9ee3442145e4b8acfb20c350aeeb2c9f9062bf1aca77524b9770895',
        '155e320b26e2ccee6e7a1ae7d4a084ed4ebca092d52d07f8f2272033ac192702',
    ),
    (
        46594762002, 'c3ff681741d4115a121d1ea18b7f5fb2998442b8',
        15462300060, 'desktop-development-image-generic', 4178111956,
        '5a501026e331cc6ca48d51bbd117a474e648269a0b79f4656e62422fa62e5b80',
        '43bbad770bf3c1dbb8c85c4c06f889c61a28acaa142ae427d573aa76850523ea',
    ),
    (
        48661462966, '73533703bef267331f03c522ffaccb06c23abf48',
        16464795609, 'desktop-development-image-generic', 4527656475,
        '1273d4119b99eec73e8d76d87e32c3d845b71b65497a86b6ba4f04cc365640a3',
        '54a1abbe35193866bfcc62d38dc1ef5394a4218165e2ddac35736f6b87743cac',
    ),
    (
        46728112092, '81d099c4183228ebfcb39427d8a86cc9c629c41d',
        15533213663, 'desktop-development-image-generic', 4430184332,
        '96ed11aad4f8aacd7593d940cc4140acc6d1fba350ad44aff462997f7c19cff1',
        '43bbad770bf3c1dbb8c85c4c06f889c61a28acaa142ae427d573aa76850523ea',
    ),
    (
        46592299296, 'd86e77d89669c075afab08cb6679d7f9e926d4c9',
        15459898876, 'desktop-development-image-nvidia', 5175034497,
        'a1392b956b582549b121b4f6e9c49e97927da806d9335ab186b5790c5af60b5b',
        '43bbad770bf3c1dbb8c85c4c06f889c61a28acaa142ae427d573aa76850523ea',
    ),
})


def _legacy_workflow_producer(selected, workflow):
    try:
        artifact = selected['artifact']
        if (set(workflow) != set(WORKFLOW)
                or type(workflow['id']) is not int
                or type(workflow['name']) is not str
                or type(workflow['path']) is not str
                or type(workflow['sha256']) is not str
                or type(selected['run_id']) is not int
                or type(selected['tested_commit']) is not str
                or type(artifact['id']) is not int
                or type(artifact['name']) is not str
                or type(artifact['bytes']) is not int
                or type(artifact['sha256']) is not str):
            return False
        identity = (
            selected['run_id'], selected['tested_commit'], artifact['id'],
            artifact['name'], artifact['bytes'], artifact['sha256'],
            workflow['sha256'],
        )
        return (workflow['id'] == WORKFLOW['id']
                and workflow['name'] == WORKFLOW['name']
                and workflow['path'] == WORKFLOW['path']
                and identity in LEGACY_WORKFLOW_PRODUCERS)
    except (KeyError, TypeError, AttributeError):
        return False


def _repository(value):
    return (isinstance(value, dict)
            and value.get('id') == REPOSITORY['id']
            and value.get('full_name') == REPOSITORY['full_name'])


def _workflow_digest(root, workflow):
    """Hash one regular, bounded workflow file beneath the checked-out tree."""
    root = Path(root).resolve()
    path = root / workflow['path']
    try:
        info = path.lstat()
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                or path.is_symlink() or path.resolve() != path
                or not 0 < info.st_size <= 1024 * 1024):
            raise ValueError('Desktop image producer workflow path is unsafe')
        return digest(path)
    except OSError as error:
        raise ValueError('Desktop image producer workflow is unavailable') from error


def require_desktop_producer(selected, allow_legacy=False):
    """Validate the immutable producer identity retained with an image."""
    if type(allow_legacy) is not bool:
        raise ValueError('Invalid legacy desktop producer option')
    producer = selected.get('producer') if isinstance(selected, dict) else None
    if producer is None and allow_legacy:
        return None
    try:
        workflow, job = producer['workflow'], producer['job']
        if (set(producer) != {'repository', 'head_repository', 'workflow',
                             'run_id', 'run_attempt', 'event', 'head_sha',
                             'head_branch', 'head_tree', 'status', 'conclusion', 'job'}
                or producer['repository'] != REPOSITORY
                or producer['head_repository'] != REPOSITORY
                or (workflow != WORKFLOW
                    and not _legacy_workflow_producer(selected, workflow))
                or type(producer['run_id']) is not int
                or producer['run_id'] != selected['run_id']
                or producer['event'] not in ('push', 'workflow_dispatch')
                or type(producer['run_attempt']) is not int
                or producer['run_attempt'] <= 0
                or producer['head_sha'] != selected['tested_commit']
                or not isinstance(producer['head_branch'], str)
                or not producer['head_branch']
                or any(character.isspace() for character in producer['head_branch'])
                or not exact_hash(producer['head_tree'], 40)
                or producer['status'] != 'completed'
                or producer['conclusion'] != 'success'
                or set(job) != {'id', 'name', 'status', 'conclusion'}
                or type(job['id']) is not int or job['id'] <= 0
                or job['name'] != 'image' or job['status'] != 'completed'
                or job['conclusion'] != 'success'):
            raise ValueError('Desktop image producer identity changed')
    except (KeyError, TypeError, AttributeError) as error:
        raise ValueError('Malformed desktop image producer identity') from error
    return producer


def validate_desktop_producer_metadata(root, run, jobs, selected):
    """Bind live API metadata and the checked-out workflow to the retained producer."""
    producer = require_desktop_producer(selected)
    workflow, job = producer['workflow'], producer['job']
    try:
        repository = run['repository']
        head_repository = run['head_repository']
        head_commit = run['head_commit']
        rows = jobs['jobs']
        if (type(jobs['total_count']) is not int or jobs['total_count'] != 1
                or not isinstance(rows, list) or len(rows) != 1
                or not isinstance(rows[0], dict)):
            raise ValueError('Live desktop image producer job inventory changed')
        observed_job = rows[0]
        if (type(run['id']) is not int or run['id'] != producer['run_id']
                or type(run['workflow_id']) is not int
                or run['workflow_id'] != workflow['id']
                or run['name'] != workflow['name'] or run['path'] != workflow['path']
                or run['event'] != producer['event']
                or type(run['run_attempt']) is not int
                or run['run_attempt'] != producer['run_attempt']
                or run['head_sha'] != producer['head_sha']
                or run['head_branch'] != producer['head_branch']
                or run['status'] != producer['status']
                or run['conclusion'] != producer['conclusion']
                or not _repository(repository) or not _repository(head_repository)
                or head_commit['id'] != producer['head_sha']
                or head_commit['tree_id'] != producer['head_tree']
                or type(observed_job['id']) is not int
                or observed_job['id'] != job['id']
                or type(observed_job['run_id']) is not int
                or observed_job['run_id'] != producer['run_id']
                or type(observed_job['run_attempt']) is not int
                or observed_job['run_attempt'] != producer['run_attempt']
                or observed_job['workflow_name'] != workflow['name']
                or observed_job['head_sha'] != producer['head_sha']
                or observed_job['name'] != job['name']
                or observed_job['status'] != job['status']
                or observed_job['conclusion'] != job['conclusion']
                or _workflow_digest(root, WORKFLOW) != WORKFLOW['sha256']
                or (workflow != WORKFLOW
                    and not _legacy_workflow_producer(selected, workflow))):
            raise ValueError('Live desktop image producer metadata differs from the reviewed lock')
    except (KeyError, TypeError, AttributeError, IndexError) as error:
        raise ValueError('Malformed live desktop image producer metadata') from error
    return producer


def validate_desktop_artifact_metadata(metadata, selected):
    """Bind live artifact metadata to the exact retained producer and archive."""
    producer = require_desktop_producer(selected)
    try:
        artifact, workflow = selected['artifact'], metadata['workflow_run']
        if (type(metadata['id']) is not int or metadata['id'] != artifact['id']
                or metadata['name'] != artifact['name']
                or type(metadata['size_in_bytes']) is not int
                or metadata['size_in_bytes'] != artifact['bytes']
                or metadata['digest'] != 'sha256:' + artifact['sha256']
                or metadata['expired'] is not False
                or type(workflow['id']) is not int
                or workflow['id'] != producer['run_id']
                or workflow['head_sha'] != producer['head_sha']
                or workflow['head_branch'] != producer['head_branch']
                or type(workflow['repository_id']) is not int
                or workflow['repository_id'] != REPOSITORY['id']
                or type(workflow['head_repository_id']) is not int
                or workflow['head_repository_id'] != REPOSITORY['id']):
            raise ValueError('Hosted image artifact metadata differs from the reviewed lock')
    except (KeyError, TypeError, AttributeError) as error:
        raise ValueError('Malformed hosted image artifact metadata') from error
    return metadata


def require_desktop_image(lock, pins, variant, allow_legacy_producer=False):
    try:
        if (variant not in ('generic', 'nvidia') or type(lock['schema']) is not int or lock['schema'] != 1
                or lock['os_qualified'] is not False or lock['signature_qualified'] is not False
                or not isinstance(lock['images'], dict) or not set(lock['images']).issubset({'generic', 'nvidia'})):
            raise ValueError('Select an explicitly retained, unqualified development image')
        selected = lock['images'][variant]
        require_desktop_producer(selected, allow_legacy_producer)
        manifest, artifact = selected['manifest'], selected['artifact']
        if (not exact_hash(selected['tested_commit'], 40) or not exact_hash(selected['manifest_sha256'])
                or type(selected['run_id']) is not int or selected['run_id'] <= 0
                or type(artifact['id']) is not int or artifact['id'] <= 0
                or artifact['name'] != 'desktop-development-image-'+variant
                or not exact_hash(artifact['sha256']) or type(artifact['bytes']) is not int
                or not 0 < artifact['bytes'] <= 13*1024**3
                or type(manifest['schema']) is not int or manifest['schema'] != 1
                or manifest['built'] is not True or manifest['os_qualified'] is not False
                or manifest['source_commit'] != selected['tested_commit']
                or manifest['base'] != pins['variants'][variant]['image'] or manifest['variant'] != variant
                or not exact_hash(manifest['preparation_sha256'])):
            raise ValueError('Development image source, base, build or artifact identity changed')
        image = manifest['archive']
        if (image['name'] != 'symbiont-os-'+variant+'.oci.tar.gz'
                or type(image['bytes']) is not int or not 0 < image['bytes'] <= 12*1024**3
                or not exact_hash(image['sha256']) or not image['image_id'].startswith('sha256:')
                or not exact_hash(image['image_id'].removeprefix('sha256:'))):
            raise ValueError('Invalid bounded development OCI archive identity')
    except (KeyError, TypeError, AttributeError) as error:
        raise ValueError('Malformed development image lock') from error
    return manifest


def unpack_desktop_image(archive, lock, pins, variant, destination,
                         allow_legacy_producer=False):
    """Stream opaque OCI bytes; never extract their internal filesystem here."""
    manifest = require_desktop_image(
        lock, pins, variant, allow_legacy_producer=allow_legacy_producer)
    selected = lock['images'][variant]
    artifact, image = selected['artifact'], manifest['archive']
    if (archive.is_symlink() or not archive.is_file() or archive.resolve() != archive
            or archive.stat().st_size != artifact['bytes'] or digest(archive) != artifact['sha256']):
        raise ValueError('Development image artifact bytes changed')
    if (destination.exists() or destination.is_symlink() or not destination.parent.is_dir()
            or destination.parent.resolve() != destination.parent):
        raise ValueError('Use a new image destination under a regular existing parent')
    created = False
    try:
        with zipfile.ZipFile(archive) as bundle:
            rows = bundle.infolist()
            if len(rows) != 2 or {row.filename for row in rows} != {'manifest.json', image['name']}:
                raise ValueError('Unexpected, missing or duplicate development image ZIP member')
            for row in rows:
                maximum = 65536 if row.filename == 'manifest.json' else image['bytes']
                if (row.flag_bits & 1 or stat.S_IFMT(row.external_attr >> 16) not in (0, stat.S_IFREG)
                        or row.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED)
                        or not 0 < row.file_size <= maximum):
                    raise ValueError('Unsafe or oversized development image ZIP member')
            raw = bundle.read('manifest.json')
            if hashlib.sha256(raw).hexdigest() != selected['manifest_sha256'] or unique_json(raw) != manifest:
                raise ValueError('Development image manifest differs from reviewed bytes')
            if bundle.getinfo(image['name']).file_size != image['bytes']:
                raise ValueError('Development OCI archive length changed')
            destination.mkdir(mode=0o700); created = True
            target = destination/image['name']
            checksum = hashlib.sha256(); total = pending = 0
            with bundle.open(image['name']) as incoming, target.open('xb') as outgoing:
                while chunk := incoming.read(64*1024):
                    total += len(chunk); pending += len(chunk)
                    if total > image['bytes']: raise ValueError('Development OCI stream exceeded its bound')
                    checksum.update(chunk); outgoing.write(chunk)
                    if pending >= 16*1024**2:
                        outgoing.flush(); os.fsync(outgoing.fileno())
                        os.posix_fadvise(outgoing.fileno(), 0, 0, os.POSIX_FADV_DONTNEED)
                        pending = 0
                outgoing.flush(); os.fsync(outgoing.fileno())
                os.posix_fadvise(outgoing.fileno(), 0, 0, os.POSIX_FADV_DONTNEED)
            if total != image['bytes'] or checksum.hexdigest() != image['sha256']:
                raise ValueError('Development OCI archive content changed')
            target.chmod(0o644)
            (destination/'manifest.json').write_bytes(raw)
            (destination/'manifest.json').chmod(0o644)
        return manifest
    except BaseException:
        if created: shutil.rmtree(destination)
        raise
