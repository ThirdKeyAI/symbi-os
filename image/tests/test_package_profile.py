"""Keep launcher discovery separate from the authenticated compositor lock."""
import importlib.util
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest

SPEC = importlib.util.spec_from_file_location('package_inventory', Path(__file__).parents[1] / 'hyprland/package_inventory.py')
inventory = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(inventory)


class PackageProfiles(unittest.TestCase):
    def test_profiles_select_separate_fixed_inputs(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for profile, relative in [('hyprland', 'image/hyprland/build-requirements.json'),
                                      ('hyprland-runtime', 'image/hyprland/runtime-requirements.json'),
                                      ('launcher', 'image/launcher/runtime-requirements.json'),
                                      ('elephant-build', 'image/launcher/elephant-build-requirements.json'),
                                      ('walker-build', 'image/launcher/walker-build-requirements.json'),
                                      ('headless-selinux',
                                       'image/headless/selinux-build-requirements.json')]:
                path = root / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text('{"packages": ["' + profile + '"]}')
                self.assertEqual(inventory.requirements_input(root, profile), relative)

    def test_unknown_or_path_profile_is_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            for profile in ('', '../hyprland', '/etc/shadow', 'unreviewed'):
                with self.subTest(profile=profile), self.assertRaises(ValueError):
                    inventory.requirements_input(Path(directory), profile)

    def test_selected_input_cannot_follow_a_symlink(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = root / 'image/launcher/runtime-requirements.json'
            path.parent.mkdir(parents=True)
            other = root / 'unreviewed.json'
            other.write_text('{"packages": ["unexpected"]}')
            path.symlink_to(other)
            with self.assertRaises(ValueError):
                inventory.requirements_input(root, 'launcher')

    def test_hosted_podman_runroot_is_short_and_run_scoped(self):
        self.assertEqual(
            inventory.package_runroot('46767662261', '1'),
            Path('/run/symbi-fpkg-46767662261-1'))
        for run_id, attempt in (
                ('../46767662261', '1'), ('run', '1'), ('46767662261', ''),
                ('46767662261', '../1')):
            with self.subTest(run_id=run_id, attempt=attempt), \
                    self.assertRaises(ValueError):
                inventory.package_runroot(run_id, attempt)
        with self.assertRaises(ValueError):
            inventory.package_runroot('1' * 45, '1')

    def test_hosted_runroot_normal_lifecycle_removes_exact_tree(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory).resolve()
            identity = inventory.create_package_runroot('41', '2', base)
            nested = identity['path'] / 'libpod' / 'tmp'
            nested.mkdir(parents=True)
            (nested / 'state').write_text('owned by this invocation')

            self.assertTrue(
                inventory.cleanup_package_runroot(identity, True))
            self.assertFalse(identity['path'].exists())
            self.assertFalse(identity['path'].is_symlink())

    def test_hosted_runroot_collision_preserves_existing_sentinel(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory).resolve()
            path = inventory.package_runroot('42', '1', base)
            path.mkdir(mode=0o700)
            sentinel = path / 'keep'
            sentinel.write_text('pre-existing')

            with self.assertRaises(ValueError):
                inventory.create_package_runroot('42', '1', base)
            self.assertEqual(sentinel.read_text(), 'pre-existing')

    def test_hosted_runroot_replacement_and_symlink_are_preserved(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory).resolve()

            replaced = inventory.create_package_runroot('43', '1', base)
            original = base / 'original-runroot'
            replaced['path'].rename(original)
            replaced['path'].mkdir(mode=0o700)
            replacement_sentinel = replaced['path'] / 'keep'
            replacement_sentinel.write_text('replacement')
            with self.assertRaises(ValueError):
                inventory.cleanup_package_runroot(replaced, True)
            self.assertEqual(replacement_sentinel.read_text(), 'replacement')
            self.assertTrue(original.is_dir())

            linked = inventory.create_package_runroot('44', '1', base)
            linked_original = base / 'linked-original-runroot'
            linked['path'].rename(linked_original)
            target = base / 'link-target'
            target.mkdir()
            target_sentinel = target / 'keep'
            target_sentinel.write_text('link target')
            linked['path'].symlink_to(target, target_is_directory=True)
            with self.assertRaises(ValueError):
                inventory.cleanup_package_runroot(linked, True)
            self.assertTrue(linked['path'].is_symlink())
            self.assertEqual(target_sentinel.read_text(), 'link target')
            self.assertTrue(linked_original.is_dir())

    def test_hosted_runroot_refuses_unconfirmed_container_absence(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory).resolve()
            identity = inventory.create_package_runroot('45', '1', base)
            sentinel = identity['path'] / 'keep'
            sentinel.write_text('container may be live')

            with self.assertRaises(ValueError):
                inventory.cleanup_package_runroot(identity, False)
            self.assertEqual(sentinel.read_text(), 'container may be live')

    def test_legacy_container_is_force_removed_and_verified_absent(self):
        calls = []
        results = iter((SimpleNamespace(returncode=0),
                        SimpleNamespace(returncode=1)))

        def runner(command, **options):
            calls.append((command, options))
            return next(results)

        podman = ['podman', '--runroot', '/run/owned']
        self.assertTrue(inventory.remove_legacy_discovery_container(
            podman, runner=runner))
        self.assertEqual(calls[0][0], podman + [
            'rm', '--force', '--ignore',
            inventory.LEGACY_DISCOVERY_CONTAINER,
        ])
        self.assertEqual(calls[1][0], podman + [
            'container', 'exists', inventory.LEGACY_DISCOVERY_CONTAINER,
        ])
        self.assertEqual(calls[0][1]['timeout'], 60)
        self.assertEqual(calls[1][1]['timeout'], 30)

        surviving = iter((SimpleNamespace(returncode=0),
                          SimpleNamespace(returncode=0)))
        with self.assertRaises(ValueError):
            inventory.remove_legacy_discovery_container(
                podman, runner=lambda *args, **kwargs: next(surviving))


if __name__ == '__main__':
    unittest.main()
