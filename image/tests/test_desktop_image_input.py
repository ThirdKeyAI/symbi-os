"""A boot harness must consume only the exact reviewed development image."""
import copy
import hashlib
import json
from pathlib import Path
import stat
import tempfile
import unittest
import zipfile

from image.boot.inputs import (LEGACY_WORKFLOW_PRODUCERS, REPOSITORY, WORKFLOW,
                               require_desktop_image,
                               require_desktop_producer,
                               unpack_desktop_image,
                               validate_desktop_artifact_metadata,
                               validate_desktop_producer_metadata)
from image.boot.producer_metadata import validate_cached_metadata
from image.desktop.controller_inputs import (PACKAGE_NAMES,
                                             load_controller_inputs)


def sha(data): return hashlib.sha256(data).hexdigest()


ROOT = Path(__file__).resolve().parents[2]


def changed(source, path, value):
    result = copy.deepcopy(source)
    target = result
    for part in path[:-1]:
        target = target[part]
    target[path[-1]] = value
    return result


class DesktopImageInput(unittest.TestCase):
    def producer(self, selected):
        return {
            'repository': copy.deepcopy(REPOSITORY),
            'head_repository': copy.deepcopy(REPOSITORY),
            'workflow': copy.deepcopy(WORKFLOW),
            'run_id': selected['run_id'],
            'event': 'workflow_dispatch',
            'run_attempt': 1,
            'head_sha': selected['tested_commit'],
            'head_branch': 'card/test-image',
            'head_tree': 'f' * 40,
            'status': 'completed',
            'conclusion': 'success',
            'job': {'id': 1, 'name': 'image', 'status': 'completed',
                    'conclusion': 'success'},
        }

    def fixture(self, root, variant='generic', mutate=None):
        payload = b'opaque development-image fixture; never executed'
        name = 'symbiont-os-'+variant+'.oci.tar.gz'
        pins = {'variants': {'generic': {'image': 'registry/generic@sha256:'+'a'*64},
                             'nvidia': {'image': 'registry/nvidia@sha256:'+'b'*64}}}
        manifest = {'schema': 1, 'built': True, 'os_qualified': False, 'source_commit': 'c'*40,
                    'base': pins['variants'][variant]['image'], 'variant': variant,
                    'preparation_sha256': 'd'*64, 'archive': {'name': name, 'bytes': len(payload),
                    'sha256': sha(payload), 'image_id': 'sha256:'+'e'*64}}
        raw = (json.dumps(manifest)+'\n').encode()
        members = [('manifest.json', raw), (name, payload)]
        if mutate: members = mutate(members)
        archive = root/'image.zip'
        with zipfile.ZipFile(archive, 'w') as bundle:
            for member, data in members: bundle.writestr(member, data)
        selected = {'tested_commit': 'c'*40, 'run_id': 1, 'manifest': manifest,
                    'manifest_sha256': sha(raw), 'artifact': {'id': 1,
                    'name': 'desktop-development-image-'+variant, 'bytes': archive.stat().st_size,
                    'sha256': sha(archive.read_bytes())}}
        selected['producer'] = self.producer(selected)
        lock = {'schema': 1, 'os_qualified': False, 'signature_qualified': False, 'images': {variant: selected}}
        return archive, lock, pins, variant

    def api_fixture(self, selected):
        producer = selected['producer']
        workflow, job = producer['workflow'], producer['job']
        run = {
            'id': producer['run_id'],
            'workflow_id': workflow['id'],
            'name': workflow['name'],
            'path': workflow['path'],
            'event': producer['event'],
            'run_attempt': producer['run_attempt'],
            'head_sha': producer['head_sha'],
            'head_branch': producer['head_branch'],
            'status': producer['status'],
            'conclusion': producer['conclusion'],
            'repository': copy.deepcopy(producer['repository']),
            'head_repository': copy.deepcopy(producer['head_repository']),
            'head_commit': {'id': producer['head_sha'],
                            'tree_id': producer['head_tree']},
        }
        jobs = {'total_count': 1, 'jobs': [{
            'id': job['id'],
            'run_id': producer['run_id'],
            'run_attempt': producer['run_attempt'],
            'workflow_name': workflow['name'],
            'head_sha': producer['head_sha'],
            'name': job['name'],
            'status': job['status'],
            'conclusion': job['conclusion'],
        }]}
        artifact = selected['artifact']
        metadata = {
            'id': artifact['id'],
            'name': artifact['name'],
            'size_in_bytes': artifact['bytes'],
            'digest': 'sha256:' + artifact['sha256'],
            'expired': False,
            'workflow_run': {
                'id': producer['run_id'],
                'head_sha': producer['head_sha'],
                'head_branch': producer['head_branch'],
                'repository_id': producer['repository']['id'],
                'head_repository_id': producer['head_repository']['id'],
            },
        }
        return run, jobs, metadata

    def test_retained_producer_is_exact_and_rejects_identity_mutations(self):
        with tempfile.TemporaryDirectory() as directory:
            _, lock, _, variant = self.fixture(Path(directory).resolve())
            selected = lock['images'][variant]
            self.assertEqual(require_desktop_producer(selected),
                             selected['producer'])
            mutations = (
                (('repository', 'id'), REPOSITORY['id'] + 1),
                (('repository', 'full_name'), 'ThirdKeyAI/other'),
                (('head_repository', 'id'), REPOSITORY['id'] + 1),
                (('head_repository', 'full_name'), 'ThirdKeyAI/other'),
                (('workflow', 'id'), WORKFLOW['id'] + 1),
                (('workflow', 'name'), 'Other workflow'),
                (('workflow', 'path'), '.github/workflows/other.yml'),
                (('workflow', 'sha256'), '0' * 64),
                (('run_id',), 2),
                (('event',), 'pull_request'),
                (('run_attempt',), 0),
                (('head_sha',), '0' * 40),
                (('head_branch',), 'bad branch'),
                (('head_tree',), 'not-a-tree'),
                (('status',), 'in_progress'),
                (('conclusion',), 'failure'),
                (('job', 'id'), 0),
                (('job', 'name'), 'other'),
                (('job', 'status'), 'in_progress'),
                (('job', 'conclusion'), 'failure'),
            )
            for path, value in mutations:
                candidate = copy.deepcopy(selected)
                candidate['producer'] = changed(
                    selected['producer'], path, value)
                with self.subTest(path=path), self.assertRaises(ValueError):
                    require_desktop_producer(candidate)

    def test_live_run_and_job_metadata_must_match_exact_producer(self):
        with tempfile.TemporaryDirectory() as directory:
            _, lock, _, variant = self.fixture(Path(directory).resolve())
            selected = lock['images'][variant]
            run, jobs, _ = self.api_fixture(selected)
            self.assertEqual(
                validate_desktop_producer_metadata(ROOT, run, jobs, selected),
                selected['producer'])
            run_mutations = (
                (('id',), 2),
                (('workflow_id',), WORKFLOW['id'] + 1),
                (('name',), 'Other workflow'),
                (('path',), '.github/workflows/other.yml'),
                (('event',), 'push'),
                (('run_attempt',), 2),
                (('head_sha',), '0' * 40),
                (('head_branch',), 'other'),
                (('status',), 'in_progress'),
                (('conclusion',), 'failure'),
                (('repository', 'id'), REPOSITORY['id'] + 1),
                (('repository', 'full_name'), 'ThirdKeyAI/other'),
                (('head_repository', 'id'), REPOSITORY['id'] + 1),
                (('head_repository', 'full_name'), 'ThirdKeyAI/other'),
                (('head_commit', 'id'), '0' * 40),
                (('head_commit', 'tree_id'), '0' * 40),
            )
            for path, value in run_mutations:
                with self.subTest(run=path), self.assertRaises(ValueError):
                    validate_desktop_producer_metadata(
                        ROOT, changed(run, path, value), jobs, selected)
            job_mutations = (
                (('total_count',), 2),
                (('jobs', 0, 'id'), 2),
                (('jobs', 0, 'run_id'), 2),
                (('jobs', 0, 'run_attempt'), 2),
                (('jobs', 0, 'workflow_name'), 'Other workflow'),
                (('jobs', 0, 'head_sha'), '0' * 40),
                (('jobs', 0, 'name'), 'other'),
                (('jobs', 0, 'status'), 'in_progress'),
                (('jobs', 0, 'conclusion'), 'failure'),
            )
            for path, value in job_mutations:
                with self.subTest(jobs=path), self.assertRaises(ValueError):
                    validate_desktop_producer_metadata(
                        ROOT, run, changed(jobs, path, value), selected)
            extra_job = copy.deepcopy(jobs)
            extra_job['jobs'].append(copy.deepcopy(extra_job['jobs'][0]))
            extra_job['total_count'] = 2
            with self.assertRaises(ValueError):
                validate_desktop_producer_metadata(
                    ROOT, run, extra_job, selected)

            root = Path(directory) / 'changed-workflow'
            workflow = root / WORKFLOW['path']
            workflow.parent.mkdir(parents=True)
            workflow.write_bytes((ROOT / WORKFLOW['path']).read_bytes() + b'\n')
            with self.assertRaises(ValueError):
                validate_desktop_producer_metadata(
                    root, run, jobs, selected)

            root = Path(directory) / 'linked-workflow'
            workflow = root / WORKFLOW['path']
            workflow.parent.mkdir(parents=True)
            workflow.symlink_to(ROOT / WORKFLOW['path'])
            with self.assertRaises(ValueError):
                validate_desktop_producer_metadata(
                    root, run, jobs, selected)

    def test_live_artifact_metadata_must_match_archive_and_producer(self):
        with tempfile.TemporaryDirectory() as directory:
            _, lock, _, variant = self.fixture(Path(directory).resolve())
            selected = lock['images'][variant]
            _, _, metadata = self.api_fixture(selected)
            self.assertEqual(validate_desktop_artifact_metadata(
                metadata, selected), metadata)
            mutations = (
                (('id',), 2),
                (('name',), 'other'),
                (('size_in_bytes',), metadata['size_in_bytes'] + 1),
                (('digest',), 'sha256:' + '0' * 64),
                (('expired',), True),
                (('workflow_run', 'id'), 2),
                (('workflow_run', 'head_sha'), '0' * 40),
                (('workflow_run', 'head_branch'), 'other'),
                (('workflow_run', 'repository_id'), REPOSITORY['id'] + 1),
                (('workflow_run', 'head_repository_id'),
                 REPOSITORY['id'] + 1),
            )
            for path, value in mutations:
                with self.subTest(path=path), self.assertRaises(ValueError):
                    validate_desktop_artifact_metadata(
                        changed(metadata, path, value), selected)

    def test_integer_producer_fields_reject_boolean_aliases(self):
        with tempfile.TemporaryDirectory() as directory:
            _, lock, _, variant = self.fixture(Path(directory).resolve())
            selected = lock['images'][variant]
            run, jobs, metadata = self.api_fixture(selected)
            producer_aliases = (
                (('run_id',), True),
                (('run_attempt',), True),
                (('job', 'id'), True),
            )
            for path, value in producer_aliases:
                candidate = copy.deepcopy(selected)
                candidate['producer'] = changed(
                    selected['producer'], path, value)
                if path == ('run_id',):
                    candidate['run_id'] = True
                with self.subTest(producer=path), self.assertRaises(ValueError):
                    require_desktop_producer(candidate)
            run_aliases = (('id',), ('workflow_id',), ('run_attempt',))
            for path in run_aliases:
                with self.subTest(run=path), self.assertRaises(ValueError):
                    validate_desktop_producer_metadata(
                        ROOT, changed(run, path, True), jobs, selected)
            job_aliases = (
                ('total_count',), ('jobs', 0, 'id'),
                ('jobs', 0, 'run_id'), ('jobs', 0, 'run_attempt'))
            for path in job_aliases:
                with self.subTest(jobs=path), self.assertRaises(ValueError):
                    validate_desktop_producer_metadata(
                        ROOT, run, changed(jobs, path, True), selected)
            for path in (('id',), ('size_in_bytes',),
                         ('workflow_run', 'id'),
                         ('workflow_run', 'repository_id'),
                         ('workflow_run', 'head_repository_id')):
                with self.subTest(artifact=path), self.assertRaises(ValueError):
                    validate_desktop_artifact_metadata(
                        changed(metadata, path, True), selected)

    def test_retained_summaries_match_producer_and_current_workflow_bytes(self):
        lock = json.loads((ROOT / 'image/desktop-images.lock.json').read_text())
        workflow_digest = sha((ROOT / WORKFLOW['path']).read_bytes())
        self.assertEqual(workflow_digest, WORKFLOW['sha256'])
        for variant, selected in lock['images'].items():
            with self.subTest(variant=variant):
                producer = require_desktop_producer(selected)
                summary = json.loads((ROOT / selected['evidence']).read_text())
                self.assertEqual(summary['producer'], producer)
                artifact = selected['artifact']
                if producer['workflow'] == WORKFLOW:
                    self.assertEqual(producer['workflow']['sha256'],
                                     workflow_digest)
                else:
                    self.assertIn((
                        selected['run_id'], selected['tested_commit'],
                        artifact['id'], artifact['name'], artifact['bytes'],
                        artifact['sha256'], producer['workflow']['sha256'],
                    ), LEGACY_WORKFLOW_PRODUCERS)

    def test_historical_workflow_is_limited_to_exact_selected_producers(self):
        lock = json.loads((ROOT / 'image/desktop-images.lock.json').read_text())
        for variant, selected in lock['images'].items():
            with self.subTest(variant=variant):
                producer = require_desktop_producer(selected)
                if producer['workflow'] == WORKFLOW:
                    continue
                for path, value in (
                        (('run_id',), selected['run_id'] + 1),
                        (('run_id',), float(selected['run_id'])),
                        (('tested_commit',), '0' * 40),
                        (('artifact', 'id'), selected['artifact']['id'] + 1),
                        (('artifact', 'id'), float(selected['artifact']['id'])),
                        (('artifact', 'name'), 'desktop-development-image-other'),
                        (('artifact', 'bytes'), selected['artifact']['bytes'] + 1),
                        (('artifact', 'bytes'), float(selected['artifact']['bytes'])),
                        (('artifact', 'sha256'), '0' * 64),
                        (('producer', 'workflow', 'sha256'), '0' * 64)):
                    with self.subTest(path=path), self.assertRaises(ValueError):
                        require_desktop_producer(changed(selected, path, value))
                extra = copy.deepcopy(selected)
                extra['producer']['workflow']['extra'] = 'unexpected'
                with self.assertRaises(ValueError):
                    require_desktop_producer(extra)

    def test_historical_producer_still_requires_current_consumer_workflow(self):
        lock = json.loads((ROOT / 'image/desktop-images.lock.json').read_text())
        selected = next(
            row for row in lock['images'].values()
            if row['producer']['workflow'] != WORKFLOW)
        run, jobs, _ = self.api_fixture(selected)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            with self.assertRaises(ValueError):
                validate_desktop_producer_metadata(root, run, jobs, selected)
            workflow = root / WORKFLOW['path']
            workflow.parent.mkdir(parents=True)
            workflow.write_bytes((ROOT / WORKFLOW['path']).read_bytes())
            self.assertEqual(
                validate_desktop_producer_metadata(root, run, jobs, selected),
                selected['producer'])
            workflow.write_text('changed\n')
            with self.assertRaises(ValueError):
                validate_desktop_producer_metadata(root, run, jobs, selected)

    def test_cached_api_gate_requires_safe_complete_metadata(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            _, lock, pins, variant = self.fixture(root)
            selected = lock['images'][variant]
            run, jobs, metadata = self.api_fixture(selected)
            (root / 'image').mkdir()
            (root / 'image/desktop-images.lock.json').write_text(
                json.dumps(lock) + '\n')
            (root / 'image/base-images.json').write_text(
                json.dumps(pins) + '\n')
            workflow = root / WORKFLOW['path']
            workflow.parent.mkdir(parents=True)
            workflow.write_bytes((ROOT / WORKFLOW['path']).read_bytes())
            cache = root / '.cache'
            cache.mkdir(mode=0o700)
            records = {
                'atomic-image-run.json': run,
                'atomic-image-jobs.json': jobs,
                'atomic-image-artifact.json': metadata,
            }
            for name, value in records.items():
                (cache / name).write_text(json.dumps(value) + '\n')

            self.assertEqual(validate_cached_metadata(root, variant),
                             selected['producer'])
            artifact = cache / 'atomic-image-artifact.json'
            artifact.unlink()
            self.assertEqual(validate_cached_metadata(
                root, variant, producer_only=True), selected['producer'])
            with self.assertRaises(ValueError):
                validate_cached_metadata(root, variant)

            jobs_path = cache / 'atomic-image-jobs.json'
            jobs_path.unlink()
            jobs_path.symlink_to(cache / 'atomic-image-run.json')
            with self.assertRaises(ValueError):
                validate_cached_metadata(root, variant, producer_only=True)
            with self.assertRaises(ValueError):
                validate_cached_metadata(root, variant, producer_only=1)

    def test_every_desktop_artifact_consumer_gates_producer_before_download(self):
        workflows = {
            'atomic-boot.yml': 'actions/artifacts/${selected[0]}/zip',
            'atomic-preflight.yml': 'actions/artifacts/${selected[0]}/zip',
            'container-runtime-image.yml':
                'actions/artifacts/${values[1]}/zip',
            'desktop-preview.yml': 'python3 -m image.preview.download',
            'interactive-appliance.yml':
                'actions/artifacts/${input[0]}/zip',
            'landlock-qualification.yml':
                'actions/artifacts/${selected[0]}/zip',
            'media-playback.yml': 'actions/artifacts/${selected[0]}/zip',
        }
        for name, download in workflows.items():
            workflow = (ROOT / '.github/workflows' / name).read_text()
            with self.subTest(workflow=name):
                gate = 'image.boot.producer_metadata'
                self.assertIn(gate, workflow)
                self.assertIn(download, workflow)
                self.assertLess(workflow.index(gate), workflow.index(download))
                if name != 'desktop-preview.yml':
                    self.assertIn('.cache/atomic-image-run.json', workflow)
                    self.assertIn('.cache/atomic-image-jobs.json', workflow)

    def test_exact_bounded_opaque_archive_survives_for_either_variant(self):
        for variant in ('generic', 'nvidia'):
            with self.subTest(variant=variant), tempfile.TemporaryDirectory() as directory:
                root = Path(directory).resolve(); args = self.fixture(root, variant)
                manifest = unpack_desktop_image(*args, root/'out')
                self.assertEqual(manifest, args[1]['images'][variant]['manifest'])
                self.assertEqual(sha((root/'out'/manifest['archive']['name']).read_bytes()), manifest['archive']['sha256'])
                self.assertEqual((root/'out').stat().st_mode & 0o777, 0o700)

    def test_legacy_unpack_allowance_is_explicit_and_boolean(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            archive, lock, pins, variant = self.fixture(root)
            del lock['images'][variant]['producer']
            with self.assertRaises(ValueError):
                unpack_desktop_image(
                    archive, lock, pins, variant, root/'strict')
            self.assertFalse((root/'strict').exists())
            manifest = unpack_desktop_image(
                archive, lock, pins, variant, root/'legacy',
                allow_legacy_producer=True)
            self.assertEqual(manifest, lock['images'][variant]['manifest'])

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            archive, lock, pins, variant = self.fixture(root)
            del lock['images'][variant]['producer']
            with self.assertRaisesRegex(
                    ValueError, 'Invalid legacy desktop producer option'):
                unpack_desktop_image(
                    archive, lock, pins, variant, root/'invalid',
                    allow_legacy_producer=1)

    def test_wrong_source_base_variant_flags_or_artifact_identity_is_refused(self):
        for kind in ('source', 'base', 'variant', 'built', 'qualified', 'signature', 'run', 'name', 'size', 'image-id', 'hash'):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as directory:
                archive, lock, pins, variant = self.fixture(Path(directory).resolve())
                selected = lock['images'][variant]; manifest = selected['manifest']
                if kind == 'source': manifest['source_commit'] = 'f'*40
                elif kind == 'base': manifest['base'] = pins['variants']['nvidia']['image']
                elif kind == 'variant': manifest['variant'] = 'nvidia'
                elif kind == 'built': manifest['built'] = 1
                elif kind == 'qualified': manifest['os_qualified'] = True
                elif kind == 'signature': lock['signature_qualified'] = True
                elif kind == 'run': selected['run_id'] = True
                elif kind == 'name': selected['artifact']['name'] = 'unrelated'
                elif kind == 'size': manifest['archive']['bytes'] = 14*1024**3
                elif kind == 'image-id': manifest['archive']['image_id'] = 'latest'
                else: selected['manifest_sha256'] = 'bad'
                with self.assertRaises(ValueError): require_desktop_image(lock, pins, variant)

    def test_corrupt_archive_manifest_or_image_leaves_no_partial_destination(self):
        for member in ('zip', 'manifest.json', 'symbiont-os-generic.oci.tar.gz'):
            with self.subTest(member=member), tempfile.TemporaryDirectory() as directory:
                root = Path(directory).resolve(); args = self.fixture(root); archive, lock = args[:2]
                if member == 'zip': archive.write_bytes(archive.read_bytes()+b'changed')
                else:
                    with zipfile.ZipFile(archive) as bundle: contents = {n: bundle.read(n) for n in bundle.namelist()}
                    contents[member] = b'X'+contents[member][1:]
                    with zipfile.ZipFile(archive, 'w') as bundle:
                        for name, data in contents.items(): bundle.writestr(name, data)
                    lock['images']['generic']['artifact'].update(bytes=archive.stat().st_size, sha256=sha(archive.read_bytes()))
                with self.assertRaises(ValueError): unpack_desktop_image(*args, root/'out')
                self.assertFalse((root/'out').exists())

    def test_alias_extra_duplicate_special_and_oversized_members_are_refused(self):
        for kind in ('traversal', 'absolute', 'extra', 'duplicate', 'special', 'oversized'):
            def mutate(rows):
                if kind == 'traversal': rows[1] = ('../escape', rows[1][1])
                elif kind == 'absolute': rows[1] = ('/absolute', rows[1][1])
                elif kind == 'extra': rows.append(('extra', b'bad'))
                elif kind == 'duplicate': rows.append(rows[0])
                elif kind == 'oversized': rows[0] = (rows[0][0], b' '*65537)
                else:
                    info = zipfile.ZipInfo(rows[1][0]); info.create_system = 3; info.external_attr = (stat.S_IFLNK | 0o777) << 16
                    rows[1] = (info, rows[1][1])
                return rows
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as directory:
                root = Path(directory).resolve(); args = self.fixture(root, mutate=mutate)
                with self.assertRaises(ValueError): unpack_desktop_image(*args, root/'out')
                self.assertFalse((root/'out').exists()); self.assertFalse((root/'escape').exists())

    def test_existing_destination_or_linked_source_or_parent_is_untouched(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve(); args = list(self.fixture(root))
            target = root/'out'; target.mkdir(); (target/'keep').write_bytes(b'keep')
            with self.assertRaises(ValueError): unpack_desktop_image(*args, target)
            (root/'alias').symlink_to(target, target_is_directory=True)
            with self.assertRaises(ValueError): unpack_desktop_image(*args, root/'alias/nested')
            (root/'source-alias.zip').symlink_to(args[0]); args[0] = root/'source-alias.zip'
            with self.assertRaises(ValueError): unpack_desktop_image(*args, root/'new')
            self.assertEqual((target/'keep').read_bytes(), b'keep')

    def test_variant_must_be_explicitly_available(self):
        with tempfile.TemporaryDirectory() as directory:
            args = self.fixture(Path(directory).resolve())
            for variant in ('nvidia', '../generic', '', None):
                with self.subTest(variant=variant), self.assertRaises(ValueError): require_desktop_image(args[1], args[2], variant)

    def test_current_lock_retains_compact_later_controller_inputs(self):
        root = Path(__file__).resolve().parents[2]
        lock = json.loads((root/"image/desktop-images.lock.json").read_text())
        selected = lock["images"]["generic"]
        manifest = require_desktop_image(
            lock, json.loads((root/"image/base-images.json").read_text()),
            "generic")
        report = (root/"docs/security/reports/P0-03-desktop"
                  /str(selected["run_id"]))
        path = report/"controller-inputs.json"
        binding = selected["controller_inputs"]
        self.assertIs(binding["producer_bound"], True)
        self.assertTrue(path.is_file())
        self.assertFalse(path.is_symlink())
        raw = path.read_bytes()
        self.assertEqual(len(raw), binding["bytes"])
        self.assertEqual(sha(raw), binding["sha256"])

        retained = load_controller_inputs(root, lock, manifest, "generic")
        summary = json.loads((root/selected["evidence"]).read_text())
        self.assertEqual(summary["controller_inputs"]["path"],
                         str(path.relative_to(root)))
        self.assertEqual(summary["controller_inputs"]["bytes"],
                         binding["bytes"])
        self.assertEqual(summary["controller_inputs"]["sha256"],
                         binding["sha256"])
        self.assertIs(summary["controller_inputs"]["producer_bound"], True)
        self.assertIs(summary["controller_inputs"]["raw_inputs_committed"],
                      False)
        self.assertIs(retained["passed"], True)
        self.assertIs(retained["os_qualified"], False)
        self.assertEqual(retained["source_commit"], selected["tested_commit"])
        self.assertEqual(retained["preparation_sha256"],
                         selected["manifest"]["preparation_sha256"])
        self.assertTrue(set(retained["payload"]).isdisjoint(
            retained["overlay"]))
        self.assertEqual(len({**retained["payload"], **retained["overlay"]}),
                         summary["checks"]["installed_files_checked"])

        inventory = retained["package_inventory"]
        source = summary["controller_inputs"]["derived_from"][
            "installed_package_inventory"]
        self.assertEqual(inventory["raw_sha256"], source["sha256"])
        self.assertEqual(inventory["entries"], source["entries"])
        self.assertEqual(inventory["unique_entries"], source["unique_entries"])
        self.assertEqual(inventory["sorted_sha256"], source["sorted_sha256"])
        self.assertEqual(set(inventory["identities"]), set(PACKAGE_NAMES))
        self.assertFalse((report/"preparation.json").exists())
        self.assertFalse((report/"install/installed-after-stdout.log").exists())

        preflight = json.loads((root/"image/atomic/preflight.lock.json").read_text())
        next_gate = summary["next_gate"]
        self.assertEqual(preflight["preflight_run"], 46755891276)
        self.assertEqual(preflight["source_commit"],
                         "64c217d634475a3caa8a994c7b667af181110d12")
        reconciliation = json.loads((
            root/"docs/security/reports/P0-03-atomic-preflight"
            /f'{preflight["preflight_run"]}-reconciled.json').read_text())
        self.assertEqual(reconciliation["image_binding"]["image_source_run"],
                         46728112092)
        self.assertEqual(reconciliation["image_binding"]["image_artifact"]["id"],
                         15533213663)
        self.assertNotEqual(reconciliation["image_binding"]["image_source_run"],
                            selected["run_id"])
        self.assertNotEqual(reconciliation["image_binding"]["image_artifact"],
                            selected["artifact"])
        # This preview selection deliberately has no matching Atomic preflight.
        self.assertEqual(next_gate["current_preflight_lock_run"],
                         preflight["preflight_run"])
        self.assertEqual(next_gate["current_preflight_lock_source_commit"],
                         preflight["source_commit"])
        self.assertEqual(next_gate["preflight_evidence"],
                         "docs/security/reports/P0-03-atomic-preflight/"
                         "46755891276-reconciled.json")
        self.assertIs(next_gate["atomic_preflight_required"], True)
        self.assertIs(next_gate["atomic_preflight_requirement_satisfied"],
                      False)
        self.assertIs(next_gate["current_preflight_lock_matches_this_image"],
                      False)
        self.assertIs(next_gate["landlock_ready"], False)
        self.assertTrue(summary["claims"])
        self.assertTrue(all(value is False
                            for value in summary["claims"].values()))

    def test_selected_images_include_vm_guest_packages(self):
        """Bind VM package rows to both selected complete inventories."""
        lock = json.loads((ROOT / "image/desktop-images.lock.json").read_text())
        required = {
            "qemu-guest-agent": "qemu-guest-agent\t2\t11.1.3\t1.fc45\tx86_64",
            "spice-vdagent": "spice-vdagent\t0\t0.23.0\t3.fc45\tx86_64",
        }
        selected = lock["images"]["generic"]
        report = (ROOT / "docs/security/reports/P0-03-desktop"
                  / str(selected["run_id"]))
        summary = json.loads((ROOT / selected["evidence"]).read_text())
        controller = json.loads((report / "controller-inputs.json").read_text())
        inventory = controller["package_inventory"]
        reviewed = summary["vm_guest_packages"]

        self.assertEqual(set(reviewed), {
            "reviewed_evidence_artifact_id", "source_member", "inventory",
            "identities",
        })
        self.assertEqual(reviewed["reviewed_evidence_artifact_id"],
                         summary["artifacts"]["evidence"]["id"])
        self.assertEqual(reviewed["source_member"],
                         "install/installed-after-stdout.log")
        self.assertEqual(reviewed["inventory"], {
            name: inventory[name] for name in (
                "raw_sha256", "entries", "unique_entries", "sorted_sha256")
        })
        self.assertEqual(set(reviewed["identities"]), set(required))
        for name, identity in required.items():
            self.assertEqual(reviewed["identities"][name], {
                "identity": identity, "occurrences": 1,
            })

        nvidia_evidence = (
            ROOT / "docs/security/reports/P0-03-desktop/45908299514"
            / "install/installed-after-stdout.log"
        )
        self.assertTrue(nvidia_evidence.is_file())
        self.assertFalse(nvidia_evidence.is_symlink())
        raw = nvidia_evidence.read_bytes()
        rows = raw.decode("utf-8").splitlines()
        selected = lock["images"]["nvidia"]
        controller = json.loads((
            ROOT / "docs/security/reports/P0-03-desktop"
            / str(selected["run_id"]) / "controller-inputs.json"
        ).read_text())
        inventory = controller["package_inventory"]
        self.assertEqual(sha(raw), inventory["raw_sha256"])
        self.assertEqual(len(rows), inventory["entries"])
        self.assertEqual(len(set(rows)), inventory["unique_entries"])
        canonical = ("\n".join(sorted(rows)) + "\n").encode()
        self.assertEqual(sha(canonical), inventory["sorted_sha256"])
        for identity in required.values():
            self.assertEqual(rows.count(identity), 1)



if __name__ == '__main__': unittest.main()
