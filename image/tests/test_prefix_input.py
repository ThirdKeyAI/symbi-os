"""A retained compiler artifact must not escape its prefix or change binaries."""
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest import mock
import zipfile


SPEC = importlib.util.spec_from_file_location('prefix_input', Path(__file__).parents[1] / 'hyprland/prefix_input.py')
prefix = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(prefix)


class PrefixInput(unittest.TestCase):
    def bundle(self, directory, extra=(), change_binary=False, change_watchdog=False,
               include_watchdog_manifest=True):
        payload = io.BytesIO()
        with tarfile.open(fileobj=payload, mode='w:gz') as archive:
            for name in ['hyprland', 'hyprland/bin', 'hyprland/lib']:
                item = tarfile.TarInfo(name)
                item.type = tarfile.DIRTYPE
                item.mode = 0o777
                archive.addfile(item)
            for name, data in [('bin/Hyprland', b'changed' if change_binary else b'compositor'),
                               ('bin/hyprctl', b'controller'),
                               ('bin/start-hyprland', b'changed-watchdog' if change_watchdog else b'watchdog'),
                               ('lib/libexample.so.1', b'library')]:
                item = tarfile.TarInfo('hyprland/'+name)
                item.size, item.mode = len(data), 0o6755
                archive.addfile(item, io.BytesIO(data))
            item = tarfile.TarInfo('hyprland/lib/libexample.so')
            item.type, item.linkname = tarfile.SYMTYPE, 'libexample.so.1'
            archive.addfile(item)
            for item in extra:
                archive.addfile(item, io.BytesIO(b'x'*item.size) if item.isfile() else None)
        raw = payload.getvalue()
        binaries = {name: hashlib.sha256(data).hexdigest() for name, data in
                    [('Hyprland', b'compositor'), ('hyprctl', b'controller')]}
        if include_watchdog_manifest:
            binaries['start-hyprland'] = hashlib.sha256(b'watchdog').hexdigest()
        manifest = {'schema': 1, 'compiled': True, 'os_qualified': False,
                    'native_loading_qualified': False, 'selected_base_qualified': False,
                    'payload_sha256': hashlib.sha256(raw).hexdigest(),
                    'binaries': binaries}
        text = (json.dumps(manifest) + '\n').encode()
        path = directory / 'artifact.zip'
        with zipfile.ZipFile(path, 'w') as archive:
            archive.writestr('manifest.json', text)
            archive.writestr('hyprland-prefix.tar.gz', raw)
        lock = {'artifact': {'bytes': path.stat().st_size, 'sha256': prefix.digest(path)},
                'manifest_sha256': hashlib.sha256(text).hexdigest(), 'manifest': manifest,
                'qualified': False, 'product_installation': False}
        return path, lock

    def test_exact_prefix_preserves_internal_library_links_and_normalizes_modes(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            archive, lock = self.bundle(root)
            target = root / 'prefix'
            prefix.unpack_prefix(archive, lock, target)
            self.assertEqual((target/'hyprland/bin/Hyprland').read_bytes(), b'compositor')
            self.assertEqual((target/'hyprland/lib/libexample.so').read_bytes(), b'library')
            self.assertEqual((target/'hyprland/bin/Hyprland').stat().st_mode & 0o7777, 0o755)
            self.assertEqual((target/'hyprland').stat().st_mode & 0o7777, 0o755)

    def test_only_reviewed_absolute_executable_alias_is_relocated(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            alias = tarfile.TarInfo('hyprland/bin/hyprland')
            alias.type = tarfile.SYMTYPE
            alias.linkname = '/usr/lib/symbi/hyprland/bin/Hyprland'
            archive, lock = self.bundle(root, extra=[alias])
            target, rewrites = root/'prefix', []
            manifest = prefix.unpack_prefix(archive, lock, target)
            link = target/'hyprland/bin/hyprland'
            self.assertEqual(link.readlink(), Path('Hyprland'))
            self.assertEqual(link.read_bytes(), b'compositor')
            self.assertEqual(prefix.digest(link), manifest['binaries']['Hyprland'])
            prefix.unpack_prefix(archive, lock, root/'second-prefix', rewrites)
            self.assertEqual(rewrites, [{'name': alias.name, 'original_target': alias.linkname,
                                         'relative_target': 'Hyprland'}])

    def test_other_absolute_aliases_keep_failing_with_bounded_diagnostics(self):
        cases = [('hyprland/bin/hyprland', '/usr/lib/symbi/hyprland/bin/../bin/Hyprland'),
                 ('hyprland/bin/hyprland', '/usr/lib/symbi/hyprland/bin/hyprctl'),
                 ('hyprland/bin/other', '/usr/lib/symbi/hyprland/bin/Hyprland'),
                 ('hyprland/bin/hyprland', '/etc/shadow'),
                 ('hyprland/bin/escape', '../../../../outside'),
                 ('hyprland/bin/'+'x'*500, '/outside\n'+'y'*500)]
        for name, linkname in cases:
            with self.subTest(name=name), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                alias = tarfile.TarInfo(name)
                alias.type, alias.linkname = tarfile.SYMTYPE, linkname
                archive, lock = self.bundle(root, extra=[alias])
                with self.assertRaises(ValueError) as failure:
                    prefix.unpack_prefix(archive, lock, root/'prefix')
                self.assertIn(repr(name[:160]), str(failure.exception))
                self.assertIn(repr(linkname[:160]), str(failure.exception))
                self.assertLess(len(str(failure.exception)), 400)
                self.assertNotIn('\n', str(failure.exception))
                self.assertFalse((root/'prefix').exists())

    def test_changed_payload_or_binary_does_not_leave_a_reusable_prefix(self):
        for binary in (False, True):
            with self.subTest(binary=binary), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                archive, lock = self.bundle(root, change_binary=binary)
                if not binary:
                    with archive.open('ab') as output:
                        output.write(b'changed')
                with self.assertRaises(ValueError):
                    prefix.unpack_prefix(archive, lock, root/'prefix')
                self.assertFalse((root/'prefix').exists())

    def test_tar_path_escape_special_files_duplicate_and_link_parent_are_refused(self):
        variants = []
        for name, kind, link in [('hyprland/../escape', tarfile.REGTYPE, ''),
                                 ('/outside', tarfile.REGTYPE, ''),
                                 ('hyprland/lib/escape', tarfile.SYMTYPE, '../../../outside'),
                                 ('hyprland/lib/absolute', tarfile.SYMTYPE, '/etc/shadow'),
                                 ('hyprland/lib/device', tarfile.CHRTYPE, ''),
                                 ('hyprland/bin/hyprctl', tarfile.REGTYPE, ''),
                                 ('hyprland/lib/hardlink', tarfile.LNKTYPE, 'hyprland/bin/Hyprland'),
                                 ('hyprland/lib/libexample.so/child', tarfile.REGTYPE, '')]:
            item = tarfile.TarInfo(name)
            item.type, item.linkname = kind, link
            variants.append(item)
        for item in variants:
            with self.subTest(name=item.name), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                archive, lock = self.bundle(root, extra=[item])
                with self.assertRaises(ValueError):
                    prefix.unpack_prefix(archive, lock, root/'prefix')
                self.assertFalse((root/'prefix').exists())

    def test_development_artifact_cannot_self_assert_qualification(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            archive, lock = self.bundle(root)
            lock['qualified'] = True
            with self.assertRaises(ValueError):
                prefix.unpack_prefix(archive, lock, root/'prefix')

    def test_watchdog_launcher_is_required_and_bound_to_its_exact_bytes(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            archive, lock = self.bundle(root, change_watchdog=True)
            with self.assertRaisesRegex(ValueError, 'Compiled executable'):
                prefix.unpack_prefix(archive, lock, root/'prefix')
            self.assertFalse((root/'prefix').exists())

    def test_legacy_manifest_uses_the_exact_retained_watchdog_hash(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            archive, lock = self.bundle(root, include_watchdog_manifest=False)
            retained = hashlib.sha256(b'watchdog').hexdigest()
            with mock.patch.object(prefix, 'LEGACY_START_HYPRLAND_SHA256', retained):
                prefix.unpack_prefix(archive, lock, root/'prefix')
            self.assertEqual(prefix.digest(root/'prefix/hyprland/bin/start-hyprland'), retained)


if __name__ == '__main__':
    unittest.main()
