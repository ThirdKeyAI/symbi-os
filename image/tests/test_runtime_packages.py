"""Runtime packaging may add only the reviewed missing library packages."""
import hashlib
import importlib.util
from pathlib import Path
import unittest


SPEC = importlib.util.spec_from_file_location('runtime_guest', Path(__file__).parents[1] / 'hyprland/runtime_guest.py')
runtime = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(runtime)


class RuntimePackages(unittest.TestCase):
    def test_exact_addition_keeps_every_base_package(self):
        runtime.require_additive(['base\t1', 'mesa\t26'], ['base\t1', 'mesa\t26', 'library\t2'], ['library\t2'])

    def test_replacement_removal_extra_or_missing_package_is_refused(self):
        for after in [['base\t1', 'mesa\t25', 'library\t2'],
                      ['base\t1', 'library\t2'],
                      ['base\t1', 'mesa\t26', 'library\t2', 'unexpected\t1'],
                      ['base\t1', 'mesa\t26'],
                      ['base\t1', 'mesa\t26', 'library\t2', 'library\t2']]:
            with self.subTest(after=after), self.assertRaises(ValueError):
                runtime.require_additive(['base\t1', 'mesa\t26'], after, ['library\t2'])

    def test_watchdog_hash_is_measured_for_legacy_and_current_manifests(self):
        legacy = {'binaries': {'Hyprland': '1' * 64, 'hyprctl': '2' * 64}}
        self.assertEqual(
            runtime.expected_binary_hashes(legacy)['start-hyprland'],
            runtime.LEGACY_START_HYPRLAND_SHA256,
        )
        current_hash = hashlib.sha256(b'current watchdog').hexdigest()
        current = {'binaries': {**legacy['binaries'], 'start-hyprland': current_hash}}
        self.assertEqual(
            runtime.expected_binary_hashes(current)['start-hyprland'], current_hash,
        )
        with self.assertRaises(ValueError):
            runtime.expected_binary_hashes({'binaries': {**current['binaries'], 'extra': '3' * 64}})


if __name__ == '__main__':
    unittest.main()
