"""Refuse any Elephant compiler-stage package change outside the reviewed set."""
import importlib.util
import json
from pathlib import Path
import unittest

LAUNCHER = Path(__file__).parents[1]/'launcher'
SPEC = importlib.util.spec_from_file_location('launcher_toolchain_guest', LAUNCHER/'toolchain_guest.py')
guest = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(guest)


class LauncherToolchain(unittest.TestCase):
    def test_reviewed_set_matches_the_pinned_lock_exactly(self):
        self.assertEqual(guest.REVIEWED_PACKAGE_NAMES, {
            'go-filesystem', 'golang', 'golang-bin', 'golang-src', 'tesseract', 'tesseract-common', 'tesseract-libs'})
        self.assertEqual(guest.REVIEWED_BASE_UPGRADES, {
            'tesseract-common': ('tesseract-common\t0\t5.5.4\t1.fc45\tnoarch', 'tesseract-common\t0\t5.5.5\t1.fc45\tnoarch'),
            'tesseract-libs': ('tesseract-libs\t0\t5.5.4\t1.fc45\tx86_64', 'tesseract-libs\t0\t5.5.5\t1.fc45\tx86_64')})
        lock = json.loads((LAUNCHER/'build-rpms.lock.json').read_text())
        pinned = {row['nevra'] for row in lock['packages']}
        self.assertEqual(len(pinned), len(guest.REVIEWED_PACKAGE_NAMES))
        self.assertEqual({nevra.rsplit('-', 2)[0] for nevra in pinned}, guest.REVIEWED_PACKAGE_NAMES)
        for old, new in guest.REVIEWED_BASE_UPGRADES.values():
            fields = new.split('\t')
            self.assertIn(f'{fields[0]}-{fields[2]}-{fields[3]}.{fields[4]}', pinned)
            self.assertNotEqual(old, new)

    def test_only_reviewed_upgrades_may_replace_base_packages(self):
        upgrades = {'lib': ('lib\t0\t1\t1.fc45\tx86_64', 'lib\t0\t2\t1.fc45\tx86_64')}
        kept = ['base\t0\t1\t1.fc45\tx86_64', 'other\t0\t1\t1.fc45\tx86_64']
        before = kept+[upgrades['lib'][0]]
        expected = ['new\t0\t1\t1.fc45\tx86_64', upgrades['lib'][1]]
        guest.require_reviewed_transaction(before, kept+expected, expected, upgrades)
        guest.require_reviewed_transaction(kept, kept+expected[:1], expected[:1], {})
        other = 'other\t0\t2\t1.fc45\tx86_64'
        changed = ['new\t0\t1\t1.fc45\tx86_64', 'lib\t0\t3\t1.fc45\tx86_64']
        refused = (
            ('old package kept', before, before+expected, expected, upgrades),
            ('unreviewed upgrade', before, [kept[0], other]+expected, expected+[other], upgrades),
            ('unreviewed removal', before, kept[:1]+expected, expected, upgrades),
            ('different new version', before, kept+changed, changed, upgrades),
            ('different old version', kept+['lib\t0\t0\t1.fc45\tx86_64'], kept+expected, expected, upgrades),
            ('reviewed upgrade absent', kept, kept+expected[:1], expected[:1], upgrades),
            ('reviewed package only added', kept, kept+expected, expected, upgrades),
            ('unexpected addition', before, kept+expected+['extra\t0\t1\t1.fc45\tx86_64'], expected, upgrades),
            ('no review', before, kept+expected, expected, {}),
            ('second installed version', before+['lib\t0\t0\t1.fc45\tx86_64'],
             kept+expected+['lib\t0\t0\t1.fc45\tx86_64'], expected, upgrades),
            ('duplicate', before, kept+expected+expected[:1], expected, upgrades),
            ('malformed', before, kept+expected, expected, {'lib': ('lib\t0\t1', upgrades['lib'][1])}),
            ('mislabeled', before, kept+expected, expected, {'other': upgrades['lib']}),
            ('same version', before, kept+expected, expected, {'lib': (upgrades['lib'][1], upgrades['lib'][1])}),
        )
        for case, start, after, wanted, review in refused:
            with self.subTest(case=case), self.assertRaises(ValueError):
                guest.require_reviewed_transaction(start, after, wanted, review)

    def test_host_accepts_only_the_recorded_reviewed_upgrades(self):
        source = (LAUNCHER/'hosted_build.py').read_text()
        self.assertIn("installed['all_base_packages_unchanged'] is False", source)
        self.assertIn("installed['reviewed_base_upgrades'] == reviewed_upgrades", source)


if __name__ == '__main__':
    unittest.main()
