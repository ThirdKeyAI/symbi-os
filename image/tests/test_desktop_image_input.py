"""A boot harness must consume only the exact reviewed development image."""
import hashlib
import json
from pathlib import Path
import stat
import tempfile
import unittest
import zipfile

from image.boot.inputs import require_desktop_image, unpack_desktop_image
from image.desktop.controller_inputs import (PACKAGE_NAMES,
                                             load_controller_inputs)


def sha(data): return hashlib.sha256(data).hexdigest()


class DesktopImageInput(unittest.TestCase):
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
                    'manifest_sha256': sha(raw), 'artifact': {'id': 2,
                    'name': 'desktop-development-image-'+variant, 'bytes': archive.stat().st_size,
                    'sha256': sha(archive.read_bytes())}}
        lock = {'schema': 1, 'os_qualified': False, 'signature_qualified': False, 'images': {variant: selected}}
        return archive, lock, pins, variant

    def test_exact_bounded_opaque_archive_survives_for_either_variant(self):
        for variant in ('generic', 'nvidia'):
            with self.subTest(variant=variant), tempfile.TemporaryDirectory() as directory:
                root = Path(directory).resolve(); args = self.fixture(root, variant)
                manifest = unpack_desktop_image(*args, root/'out')
                self.assertEqual(manifest, args[1]['images'][variant]['manifest'])
                self.assertEqual(sha((root/'out'/manifest['archive']['name']).read_bytes()), manifest['archive']['sha256'])
                self.assertEqual((root/'out').stat().st_mode & 0o777, 0o700)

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
        self.assertEqual(preflight["preflight_run"], 46540377417)
        self.assertEqual(preflight["source_commit"],
                         "571b6881b6935c42b7c7d3f510d698d4db047f27")
        reconciliation = json.loads((
            root/"docs/security/reports/P0-03-atomic-preflight"
            /f'{preflight["preflight_run"]}-reconciled.json').read_text())
        self.assertEqual(reconciliation["image_binding"]["image_source_run"],
                         selected["run_id"])
        self.assertEqual(reconciliation["image_binding"]["image_artifact"],
                         selected["artifact"])
        # The retained image summary is immutable and records the predecessor
        # preflight that was selected when this image was produced.
        self.assertEqual(next_gate["current_preflight_lock_run"],
                         46329031662)
        self.assertEqual(next_gate["current_preflight_lock_source_commit"],
                         "ee42457a705d7bfcf0307d3a33efc7e75cf0635d")
        self.assertEqual(next_gate["preflight_evidence"],
                         "docs/security/reports/P0-03-atomic-preflight/"
                         "46329031662-reconciled.json")
        self.assertIs(next_gate["atomic_preflight_required"], True)
        self.assertIs(next_gate["atomic_preflight_requirement_satisfied"],
                      False)
        self.assertIs(next_gate["current_preflight_lock_matches_this_image"],
                      False)
        self.assertIs(next_gate["landlock_ready"], False)



if __name__ == '__main__': unittest.main()
