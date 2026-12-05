"""The dialog build and desktop consumer stay pinned, bounded and two-file only."""
import copy
import hashlib
import io
import json
from pathlib import Path
import tarfile
import tempfile
import unittest
import zipfile

import yaml

from image.guiutils.inputs import load_inputs
from image.guiutils.hosted_build import missing_shared_libraries
from image.guiutils.prefix_input import (load_prefix, require_manifest,
                                         unpack_prefix)


ROOT = Path(__file__).resolve().parents[2]


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


class GuiutilsInputs(unittest.TestCase):
    def test_retained_source_revision_and_reviewed_files_are_exact(self):
        pins, component, bindings = load_inputs(ROOT)
        self.assertEqual(component['name'], 'hyprland-guiutils')
        self.assertEqual(component['version'], '0.2.2')
        self.assertEqual(
            component['revision'],
            'd038577531e3ab6646b13a82d17e610be34c30cc')
        self.assertEqual(set(component['reviewed_files']), {
            'VERSION', 'CMakeLists.txt', 'LICENSE',
            'utils/dialog/CMakeLists.txt', 'utils/dialog/src/main.cpp'})
        self.assertIn('image/portal/development-prefix.lock.json', bindings)
        self.assertFalse(pins['qualified'])
        args, selected_bindings = load_prefix(
            ROOT, json.loads((ROOT / 'image/base-images.json').read_text())
            ['variants']['generic']['image'])
        self.assertEqual(args[0]['artifact']['id'], 15919572686)
        self.assertIn('image/guiutils/development-prefix.lock.json',
                      selected_bindings)

    def test_compile_uses_an_unprivileged_owned_source_copy(self):
        source = (ROOT / 'image/guiutils/compile.py').read_text()
        self.assertIn("source = output / 'source'", source)
        self.assertIn("shutil.copytree(inputs / 'source', source, symlinks=True)",
                      source)
        self.assertNotIn("source = inputs / 'source'", source)

    def test_unchanged_base_accepts_only_the_known_runtime_addition_gap(self):
        output = '''\
libhyprtoolkit.so.6 => /usr/lib/symbi/portal/lib/libhyprtoolkit.so.6 (0x1)
libiniparser.so.4 => not found
libc.so.6 => /lib64/libc.so.6 (0x2)
'''
        self.assertEqual(missing_shared_libraries(output),
                         ['libiniparser.so.4'])
        with self.assertRaises(ValueError):
            missing_shared_libraries('libiniparser.so.4 => not found extra\n')
        with self.assertRaises(ValueError):
            missing_shared_libraries(
                'libiniparser.so.4 => not found\nlibiniparser.so.4 => not found\n')


class GuiutilsPrefix(unittest.TestCase):
    def fixture(self, root):
        binary = b'bounded non-executed Hyprland dialog fixture'
        license_raw = (ROOT / 'image/guiutils/reviewed/hyprland-guiutils/LICENSE').read_bytes()
        files = {
            'bin/hyprland-dialog': {
                'sha256': sha(binary), 'bytes': len(binary), 'mode': 0o755},
            'share/licenses/hyprland-guiutils/LICENSE': {
                'sha256': sha(license_raw), 'bytes': len(license_raw),
                'mode': 0o644},
        }
        pins = {'component': {'reviewed_files': {'LICENSE': {
            'sha256': sha(license_raw), 'bytes': len(license_raw)}}}}
        manifest = {
            'schema': 1, 'compiled': True, 'os_qualified': False,
            'selected_base_qualified': False, 'source_commit': '1' * 40,
            'base': 'example/base@sha256:' + '2' * 64,
            'source_inputs': pins, 'rpm_lock_sha256': '3' * 64,
            'reused_compositor_manifest_sha256': '4' * 64,
            'reused_portal_manifest_sha256': '5' * 64,
            'compile_report_sha256': '6' * 64, 'help_sha256': '7' * 64,
            'files': files, 'scope': 'fixture',
        }
        payload = io.BytesIO()
        with tarfile.open(fileobj=payload, mode='w:gz') as bundle:
            for name in (
                    'guiutils', 'guiutils/bin', 'guiutils/share',
                    'guiutils/share/licenses',
                    'guiutils/share/licenses/hyprland-guiutils'):
                row = tarfile.TarInfo(name)
                row.type = tarfile.DIRTYPE
                row.mode = 0o755
                bundle.addfile(row)
            for name, raw, mode in (
                    ('guiutils/bin/hyprland-dialog', binary, 0o755),
                    ('guiutils/share/licenses/hyprland-guiutils/LICENSE',
                     license_raw, 0o644)):
                row = tarfile.TarInfo(name)
                row.size = len(raw)
                row.mode = mode
                bundle.addfile(row, io.BytesIO(raw))
        payload_raw = payload.getvalue()
        manifest['payload_sha256'] = sha(payload_raw)
        manifest['payload_bytes'] = len(payload_raw)
        manifest_raw = (json.dumps(manifest, indent=2) + '\n').encode()
        archive = root / 'guiutils.zip'
        with zipfile.ZipFile(archive, 'w') as bundle:
            bundle.writestr('guiutils-prefix.tar.gz', payload_raw)
            bundle.writestr('manifest.json', manifest_raw)
        lock = {
            'schema': 1, 'status': 'selected', 'qualified': False,
            'product_installation': False, 'tested_commit': '1' * 40,
            'manifest_sha256': sha(manifest_raw), 'manifest': manifest,
            'artifact': {
                'id': 1, 'name': 'guiutils-development-prefix',
                'bytes': archive.stat().st_size,
                'sha256': sha(archive.read_bytes()),
            },
        }
        args = (lock, pins, manifest['base'], '3' * 64, '4' * 64, '5' * 64)
        return archive, args

    def test_exact_two_file_prefix_is_consumed(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            archive, args = self.fixture(root)
            result = unpack_prefix(archive, *args, root / 'output')
            self.assertEqual(set(result['files']), {
                'bin/hyprland-dialog',
                'share/licenses/hyprland-guiutils/LICENSE'})
            self.assertEqual(
                (root / 'output/guiutils/bin/hyprland-dialog').read_bytes(),
                b'bounded non-executed Hyprland dialog fixture')

    def test_unselected_extra_or_changed_artifact_is_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            archive, args = self.fixture(root)
            lock, pins, base, rpm, compositor, portal = args
            changed = copy.deepcopy(lock)
            changed['status'] = 'unselected'
            with self.assertRaises(ValueError):
                require_manifest(
                    changed['manifest'], changed, pins, base, rpm,
                    compositor, portal)
            changed = copy.deepcopy(lock)
            changed['manifest']['files']['bin/unreviewed'] = copy.deepcopy(
                changed['manifest']['files']['bin/hyprland-dialog'])
            with self.assertRaises(ValueError):
                require_manifest(
                    changed['manifest'], changed, pins, base, rpm,
                    compositor, portal)
            archive.write_bytes(archive.read_bytes() + b'changed')
            with self.assertRaises(ValueError):
                unpack_prefix(archive, *args, root / 'output')


class GuiutilsWorkflow(unittest.TestCase):
    def test_existing_portal_workflow_routes_only_the_manual_dialog_target(self):
        workflow = yaml.safe_load(
            (ROOT / '.github/workflows/portal-build.yml').read_text())
        dispatch = workflow[True]['workflow_dispatch']['inputs']['target']
        self.assertEqual(dispatch['default'], 'portal')
        self.assertEqual(dispatch['options'], ['guiutils', 'portal'])
        steps = {row['name']: row for row in workflow['jobs']['portal']['steps']}
        self.assertIn(
            "github.event_name != 'workflow_dispatch' || inputs.target == 'portal'",
            steps['Build only the portal and toolkit offline, then run native tests']['if'])
        dialog = steps['Build only hyprland-dialog offline in bounded units']
        self.assertIn("inputs.target == 'guiutils' || inputs.target == ''", dialog['if'])
        self.assertEqual(dialog['run'], 'bash scripts/check-guiutils-build.sh')
        script = (ROOT / 'scripts/check-guiutils-build.sh').read_text()
        for value in ('MemoryMax=8G', 'MemorySwapMax=0', 'CPUQuota=200%',
                      'TasksMax=256', 'RuntimeMaxSec=85min'):
            self.assertIn(value, script)

    def test_desktop_consumes_and_probes_the_exact_dialog_artifact(self):
        workflow = (ROOT / '.github/workflows/desktop-image.yml').read_text()
        prepare = (ROOT / 'image/desktop/prepare.py').read_text()
        verify = (ROOT / 'image/desktop/verify.py').read_text()
        self.assertIn('image/guiutils/**', workflow)
        self.assertIn('.cache/guiutils-development-prefix.zip', workflow)
        self.assertIn("checkpoint('extract-hyprland-dialog')", prepare)
        self.assertIn("dialog.symlink_to('../lib/symbi/guiutils/bin/hyprland-dialog')", prepare)
        self.assertIn("[str(dialog), '--help']", verify)


if __name__ == '__main__':
    unittest.main()
