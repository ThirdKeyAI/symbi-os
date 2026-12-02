"""Refuse unsafe or unauthenticated candidate bundles before any installation."""
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import tarfile
import tempfile
import unittest

from image.kitty.install import (EXPECTED_EXCLUDED_NEVRAS,
                                 extract_reviewed_tree, require_selection,
                                 verify_publisher)

ROOT = Path(__file__).resolve().parents[2]


class KittyBundle(unittest.TestCase):
    def module(self):
        spec = importlib.util.spec_from_file_location('kitty_bundle', ROOT/'image/kitty/bundle.py')
        module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
        return module

    def tar(self, path, extras=()):
        with tarfile.open(path,'w') as archive:
            for name in ('bin/kitty','bin/kitten'):
                item=tarfile.TarInfo(name);item.size=3;item.mode=0o755
                archive.addfile(item,io.BytesIO(b'elf'))
            for name,kind,target in extras:
                item=tarfile.TarInfo(name);item.type=kind
                if kind==tarfile.REGTYPE:
                    item.size=1;archive.addfile(item,io.BytesIO(b'x'))
                else:
                    item.linkname=target;archive.addfile(item)

    def test_inspection_hashes_regular_files_without_extracting_or_executing(self):
        mod=self.module()
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);archive=root/'bundle.tar'
            self.tar(archive,[('bin/link',tarfile.SYMTYPE,'kitty')])
            rows=mod.inspect_archive(archive)
            self.assertEqual(set(rows),{'bin/kitty','bin/kitten','bin/link'})
            self.assertEqual(rows['bin/kitty']['bytes'],3)
            self.assertEqual(rows['bin/link']['target'],'bin/kitty')
            self.assertEqual(list(root.iterdir()),[archive])

    def test_archive_rejects_escaping_duplicate_special_and_dangling_members(self):
        mod=self.module()
        bad=[('../escape',tarfile.REGTYPE,''),('/absolute',tarfile.REGTYPE,''),
             ('bin/kitty',tarfile.REGTYPE,''),('bin/link',tarfile.SYMTYPE,'../../escape'),
             ('bin/link',tarfile.SYMTYPE,'/bin/sh'),('bin/link',tarfile.SYMTYPE,'missing'),
             ('bin/pipe',tarfile.FIFOTYPE,''),('bin/hard',tarfile.LNKTYPE,'bin/kitty'),
             ('etc/profile',tarfile.REGTYPE,''),('bin/\ncontrol',tarfile.REGTYPE,'')]
        with tempfile.TemporaryDirectory() as directory:
            path=Path(directory)/'bundle.tar'
            for member in bad:
                self.tar(path,[member])
                with self.subTest(member=member),self.assertRaises(ValueError):mod.inspect_archive(path)

    def test_archive_rejects_limits_and_missing_programs(self):
        mod=self.module()
        with tempfile.TemporaryDirectory() as directory:
            path=Path(directory)/'bundle.tar';self.tar(path)
            with self.assertRaises(ValueError):mod.inspect_archive(path,max_bytes=5)
            with self.assertRaises(ValueError):mod.inspect_archive(path,max_members=1)
            with tarfile.open(path,'w'):pass
            with self.assertRaises(ValueError):mod.inspect_archive(path)

    def test_link_resolution_cannot_escape_via_an_intermediate_directory_link(self):
        mod=self.module()
        with tempfile.TemporaryDirectory() as directory:
            path=Path(directory)/'bundle.tar'
            self.tar(path,[('share',tarfile.DIRTYPE,''),('lib/alias',tarfile.SYMTYPE,'../share'),
                           ('bin/link',tarfile.SYMTYPE,'../lib/alias/../../bin/kitty')])
            with self.assertRaises(ValueError):mod.inspect_archive(path)
            self.tar(path,[('share',tarfile.DIRTYPE,''),('lib/alias',tarfile.SYMTYPE,'../share'),
                           ('bin/link',tarfile.SYMTYPE,'../lib/alias/../bin/kitty')])
            self.assertEqual(mod.inspect_archive(path)['bin/link']['target'],'bin/kitty')
            self.tar(path,[('bin/link',tarfile.SYMTYPE,'other'),('bin/other',tarfile.SYMTYPE,'link')])
            with self.assertRaises(ValueError):mod.inspect_archive(path)

    def test_payload_cannot_have_a_link_or_regular_file_as_its_parent(self):
        mod=self.module()
        with tempfile.TemporaryDirectory() as directory:
            path=Path(directory)/'bundle.tar'
            for kind,target in [(tarfile.SYMTYPE,'../share'),(tarfile.REGTYPE,'')]:
                self.tar(path,[('share',tarfile.DIRTYPE,''),('lib/alias',kind,target),
                               ('lib/alias/payload',tarfile.REGTYPE,'')])
                with self.subTest(kind=kind),self.assertRaises(ValueError):mod.inspect_archive(path)

    def test_signature_requires_full_identity_and_modern_hash_without_failure_status(self):
        mod=self.module();fp='3CE1780F78DD88DF45194FD706BC317B515ACE7C'
        status='[GNUPG:] VALIDSIG '+fp+' 2026-11-18 1795017600 0 4 0 1 10 00 '+fp+'\n'
        mod.require_signature(0,status,fp)
        for code,text in [(1,status),(0,''),(0,status.replace(fp,'A'*40)),
                          (0,status.replace(' 1 10 00 ',' 1 2 00 ')),
                          (0,status+status),(0,status+'[GNUPG:] REVKEYSIG stale\n')]:
            with self.subTest(code=code,text=text),self.assertRaises(ValueError):mod.require_signature(code,text,fp)

    def runtime_tar(self, path, changed=False):
        rows = [
            ('bin', tarfile.DIRTYPE, b'', 0o755, ''),
            ('lib', tarfile.DIRTYPE, b'', 0o755, ''),
            ('share', tarfile.DIRTYPE, b'', 0o755, ''),
            ('share/terminfo', tarfile.DIRTYPE, b'', 0o755, ''),
            ('share/terminfo/x', tarfile.DIRTYPE, b'', 0o755, ''),
            ('bin/kitty', tarfile.REGTYPE, b'elf', 0o755, ''),
            ('bin/kitten', tarfile.REGTYPE, b'go!', 0o755, ''),
            ('lib/library.so', tarfile.REGTYPE, b'lib' if not changed else b'bad', 0o755, ''),
            ('lib/current.so', tarfile.SYMTYPE, b'', 0o777, 'library.so'),
            ('share/terminfo/x/xterm-kitty', tarfile.REGTYPE, b'term', 0o644, ''),
        ]
        with tarfile.open(path, 'w') as archive:
            for name, kind, data, mode, link in rows:
                item = tarfile.TarInfo(name); item.type = kind; item.mode = mode
                item.uid = item.gid = 0; item.linkname = link
                if kind == tarfile.REGTYPE:
                    item.size = len(data); archive.addfile(item, io.BytesIO(data))
                else:
                    archive.addfile(item)

    def test_selection_binds_exact_assets_inventory_and_rejected_fedora_rpms(self):
        selection, pins, inventory, key = require_selection(ROOT)
        self.assertTrue(selection['development_image_included'])
        self.assertFalse(selection['security_qualified'])
        self.assertFalse(selection['os_qualified'])
        self.assertFalse(selection['release_qualified'])
        self.assertEqual([row['bytes'] for row in pins['assets']], [47103100, 566])
        self.assertEqual([row['sha256'] for row in pins['assets']], [
            'c285daaf1b699997614939c8d1cd92dd8b99302ff12f18efcc3f69382aa72b1d',
            '9131a2df2f75ed8860d2f0479eee4b68f8df4b913fbeb336d8a1cca71c353624'])
        self.assertEqual(len(inventory), 764)
        self.assertEqual(sum(row.get('bytes', 0) for row in inventory.values()), 169261985)
        isolated = {name for name in inventory
                    if name in {'bin', 'lib'} or name.startswith(('bin/', 'lib/'))}
        self.assertEqual(len(isolated), 369)
        self.assertEqual(sum(inventory[name].get('bytes', 0) for name in isolated), 142249728)
        self.assertEqual([name for name in isolated if inventory[name]['kind'] == 'symlink'],
                         ['lib/libslang-compiler.so'])
        self.assertEqual(key, ROOT/'image/kitty/kovid.gpg')
        lock = json.loads((ROOT/'image/desktop_packages/desktop-tools.lock.json').read_text())
        self.assertTrue(EXPECTED_EXCLUDED_NEVRAS <= {
            row['nevra'] for row in lock['excluded_packages']})
        self.assertFalse(EXPECTED_EXCLUDED_NEVRAS & {
            row['nevra'] for row in lock['selected_packages']})

    def test_publisher_verifier_requires_the_exact_primary_identity(self):
        fingerprint = '3CE1780F78DD88DF45194FD706BC317B515ACE7C'
        valid = ('[GNUPG:] VALIDSIG '+fingerprint+
                 ' 2026-11-18 1795017600 0 4 0 1 10 00 '+fingerprint+'\n')
        calls = []

        def runner(command, **kwargs):
            calls.append((command, kwargs))
            return subprocess.CompletedProcess(command, 0, valid, '')

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            result = verify_publisher(root/'archive', root/'signature', root/'key',
                                      fingerprint, root/'home', runner=runner)
        self.assertEqual(result['publisher'], fingerprint)
        self.assertEqual(calls[0][0][0], '/usr/bin/gpgv')
        self.assertEqual(calls[0][1]['timeout'], 60)
        self.assertEqual(calls[0][1]['env'], {'PATH': '/usr/bin:/bin', 'LANG': 'C.UTF-8'})

        def rejected(command, **kwargs):
            return subprocess.CompletedProcess(command, 1, valid, 'bad signature')
        with tempfile.TemporaryDirectory() as directory, self.assertRaises(ValueError):
            root = Path(directory)
            verify_publisher(root/'archive', root/'signature', root/'key',
                             fingerprint, root/'home', runner=rejected)

    def test_manual_extraction_reproduces_only_reviewed_files_and_links(self):
        mod = self.module()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); archive = root/'bundle.tar'
            self.runtime_tar(archive)
            inventory = mod.inspect_archive(archive)
            target = root/'tree'
            result = extract_reviewed_tree(archive, inventory, target, set(inventory))
            self.assertEqual(result['members'], len(inventory))
            self.assertEqual((target/'bin/kitty').read_bytes(), b'elf')
            self.assertEqual(stat_mode(target/'bin/kitty'), 0o755)
            self.assertTrue((target/'lib/current.so').is_symlink())
            self.assertEqual(os.readlink(target/'lib/current.so'), 'library.so')
            self.assertEqual((target/'lib/current.so').resolve().read_bytes(), b'lib')
            self.assertEqual((target/'share/terminfo/x/xterm-kitty').read_bytes(), b'term')

    def test_manual_extraction_refuses_tamper_and_destination_collisions(self):
        mod = self.module()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); archive = root/'bundle.tar'
            self.runtime_tar(archive)
            inventory = mod.inspect_archive(archive)
            self.runtime_tar(archive, changed=True)
            target = root/'tampered'
            with self.assertRaises(ValueError):
                extract_reviewed_tree(archive, inventory, target, set(inventory))
            self.assertFalse(target.exists())
            self.runtime_tar(archive)
            occupied = root/'occupied'; occupied.mkdir()
            with self.assertRaises(ValueError):
                extract_reviewed_tree(archive, inventory, occupied, set(inventory))

    def test_image_defaults_select_controlled_kitty_without_updater_or_uri_handler(self):
        defaults = (ROOT/'image/overlay/usr/share/symbiont/defaults/kitty/kitty.conf').read_text()
        self.assertRegex(defaults, r'(?m)^update_check_interval 0$')
        self.assertNotRegex(defaults, r'(?m)^\s*(allow_remote_control|listen_on|include)\b')
        desktop = (ROOT/'image/kitty/kitty.desktop').read_text()
        self.assertIn('Exec=/usr/bin/kitty\n', desktop)
        self.assertNotRegex(desktop, r'(?im)^(MimeType|NoDisplay)=|%[uUfF]|x-scheme-handler')
        for name in ('kitty-launcher', 'kitten-launcher'):
            launcher = (ROOT/'image/kitty'/name).read_text()
            self.assertIn('update-self', launcher)
            self.assertIn('exit 64', launcher)
            self.assertIn('/usr/lib/symbi/kitty/0.51.0/bin/', launcher)
        commands = (ROOT/'image/overlay/usr/libexec/symbi-desktop-commands.py').read_text()
        self.assertIn('TERMINAL_CANDIDATES = ("/usr/bin/kitty", "/usr/bin/foot")', commands)
        workflow = (ROOT/'.github/workflows/desktop-image.yml').read_text()
        for name, size, checksum in (
                ('kitty-0.51.0-x86_64.txz', '47103100',
                 'c285daaf1b699997614939c8d1cd92dd8b99302ff12f18efcc3f69382aa72b1d'),
                ('kitty-0.51.0-x86_64.txz.sig', '566',
                 '9131a2df2f75ed8860d2f0479eee4b68f8df4b913fbeb336d8a1cca71c353624')):
            self.assertIn('https://github.com/kovidgoyal/kitty/releases/download/v0.51.0/'+name,
                          workflow)
            self.assertIn('--max-filesize '+size, workflow)
            self.assertIn(checksum, workflow)


def stat_mode(path):
    return path.stat().st_mode & 0o777


if __name__=='__main__':unittest.main()
