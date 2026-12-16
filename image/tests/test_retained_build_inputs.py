"""Retained downloads must preserve the selected artifact's exact bytes."""
import copy
import hashlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from image.toolchain import retained_inputs


class RetainedBuildInputs(unittest.TestCase):
    def fixture(self, root):
        data = b'bounded synthetic archive; never executed'
        digest = hashlib.sha256(data).hexdigest()
        (root / '.cache').mkdir()
        (root / 'image').mkdir()
        artifact = {'id': 71, 'bytes': len(data), 'sha256': digest}
        (root / 'image/component.json').write_text(json.dumps({'artifact': artifact}))
        manifest = {'schema': 1, 'repository': 'ThirdKeyAI/symbi-os',
                    'release_tag': 'development-inputs-fixture', 'source_commit': 'a' * 40,
                    'artifacts': {'71': {'lock': 'image/component.json', 'keys': ['artifact'],
                                        **artifact, 'asset_id': 81, 'asset_name': digest + '.zip'}}}
        (root / 'image/retained-build-inputs.json').write_text(json.dumps(manifest))
        return data, manifest

    def test_selected_release_asset_streams_exact_bytes_without_execution(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            data, _ = self.fixture(root)
            process = mock.Mock(stdout=io.BytesIO(data))
            process.wait.return_value = 0
            with mock.patch.object(retained_inputs.subprocess, 'Popen', return_value=process) as launch:
                result = retained_inputs.fetch(root, '71', 'component.zip')
            self.assertEqual((root / '.cache/component.zip').read_bytes(), data)
            self.assertEqual(result, {'bytes': len(data), 'sha256': hashlib.sha256(data).hexdigest()})
            command = launch.call_args.args[0]
            self.assertIn('repos/ThirdKeyAI/symbi-os/releases/assets/81', command)
            self.assertNotIn('shell', launch.call_args.kwargs)

    def test_unknown_or_changed_selection_is_refused_before_network(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            _, manifest = self.fixture(root)
            for artifact_id in ('72', '0', '-1', '71/zip', '071'):
                with self.subTest(artifact_id=artifact_id), mock.patch.object(retained_inputs.subprocess, 'Popen') as launch:
                    with self.assertRaises(ValueError): retained_inputs.fetch(root, artifact_id, 'component.zip')
                    launch.assert_not_called()
            mutations = [('id', 72), ('bytes', 1), ('sha256', 'b' * 64),
                         ('lock', '../outside'), ('keys', ['absent']), ('asset_id', True),
                         ('asset_name', 'moving-latest.zip')]
            for field, value in mutations:
                changed = copy.deepcopy(manifest)
                changed['artifacts']['71'][field] = value
                (root / 'image/retained-build-inputs.json').write_text(json.dumps(changed))
                with self.subTest(field=field), mock.patch.object(retained_inputs.subprocess, 'Popen') as launch:
                    with self.assertRaises(ValueError): retained_inputs.fetch(root, '71', 'component.zip')
                    launch.assert_not_called()

    def test_corrupt_truncated_and_oversized_streams_leave_no_file(self):
        for mutation in ('corrupt', 'short', 'long'):
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                data, _ = self.fixture(root)
                bad = {'corrupt': b'x' * len(data), 'short': data[:-1], 'long': data + b'x'}[mutation]
                process = mock.Mock(stdout=io.BytesIO(bad))
                process.wait.return_value = 0
                with mock.patch.object(retained_inputs.subprocess, 'Popen', return_value=process), \
                        mock.patch.object(retained_inputs, 'stop_process'), self.assertRaises(ValueError):
                    retained_inputs.fetch(root, '71', 'component.zip')
                self.assertFalse((root / '.cache/component.zip').exists())

    def test_existing_output_and_escaping_names_are_refused_before_network(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.fixture(root)
            existing = root / '.cache/keep.zip'
            existing.write_bytes(b'keep existing work')
            for name in ('keep.zip', '../escape.zip', '/tmp/escape.zip', 'child/file.zip'):
                with self.subTest(name=name), mock.patch.object(retained_inputs.subprocess, 'Popen') as launch:
                    with self.assertRaises(ValueError): retained_inputs.fetch(root, '71', name)
                    launch.assert_not_called()
            self.assertEqual(existing.read_bytes(), b'keep existing work')

    def test_media_producer_record_must_match_successful_selected_run(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            _, manifest = self.fixture(root)
            row = manifest['artifacts']['71']
            row['lock'] = 'image/desktop_packages/media-rpms.lock.json'
            row['keys'] = ['closure', 'artifact']
            producer = {'repository': 'ThirdKeyAI/symbi-os',
                        'workflow': '.github/workflows/media-closure.yml',
                        'run_id': 91, 'head_sha': 'c' * 40}
            artifact = {**{k: row[k] for k in ('id', 'bytes', 'sha256')},
                        'name': 'media-rpms-fedora-45-x86_64', 'producer': producer,
                        'resolution_base': 'fixture-base', 'manifest_sha256': 'd' * 64,
                        'expires_at': '2020-01-01T00:00:00Z'}
            lock = {'resolution_base': 'fixture-base', 'closure': {'artifact': artifact}}
            (root / 'image/desktop_packages').mkdir()
            (root / row['lock']).write_text(json.dumps(lock))
            row['producer_record'] = {
                'artifact': {'id': 71, 'name': artifact['name'], 'size_in_bytes': row['bytes'],
                             'digest': 'sha256:' + row['sha256'], 'expired': False,
                             'expires_at': artifact['expires_at'],
                             'workflow_run': {'id': 91, 'head_sha': producer['head_sha']}},
                'run': {'id': 91, 'head_sha': producer['head_sha'], 'path': producer['workflow'],
                        'repository': {'full_name': producer['repository']},
                        'status': 'completed', 'conclusion': 'success'},
            }
            path = root / 'image/retained-build-inputs.json'
            path.write_text(json.dumps(manifest))
            # An expired Actions copy does not invalidate the checked retained bytes.
            self.assertTrue(retained_inputs.verify_media_provenance(root, '71'))
            for section, field, value in (('run', 'conclusion', 'failure'),
                                          ('run', 'head_sha', 'e' * 40),
                                          ('artifact', 'expired', True),
                                          ('artifact', 'size_in_bytes', 1)):
                changed = copy.deepcopy(manifest)
                changed['artifacts']['71']['producer_record'][section][field] = value
                path.write_text(json.dumps(changed))
                with self.subTest(section=section, field=field), \
                        mock.patch.object(retained_inputs.subprocess, 'Popen') as launch:
                    with self.assertRaises(ValueError):
                        retained_inputs.fetch(root, '71', 'media.zip', media_provenance=True)
                    launch.assert_not_called()

    def test_all_repository_records_match_their_selected_locks(self):
        root = Path(__file__).resolve().parents[2]
        manifest = json.loads((root / 'image/retained-build-inputs.json').read_bytes())
        self.assertGreaterEqual(len(manifest['artifacts']), 17)
        for artifact_id in manifest['artifacts']:
            with self.subTest(artifact_id=artifact_id): retained_inputs.selection(root, artifact_id)


if __name__ == '__main__':
    unittest.main()
