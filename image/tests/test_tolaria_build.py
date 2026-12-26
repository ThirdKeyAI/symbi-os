"""Build preparation must remove only the disabled updater dependency graph."""
import copy
import unittest

from image.tolaria.build_inputs import require_lock_removal


class TolariaBuildInputs(unittest.TestCase):
    def fixture(self):
        before = [
            {"name": "tolaria", "version": "0.1.0", "dependencies": ["kept", "tauri-plugin-updater"]},
            {"name": "kept", "version": "1", "source": "registry", "checksum": "kept"},
            {"name": "tauri-plugin-updater", "version": "2", "source": "registry", "dependencies": ["unused"]},
            {"name": "unused", "version": "1", "source": "registry"},
        ]
        after = copy.deepcopy(before[:2])
        after[0]["dependencies"].remove("tauri-plugin-updater")
        return before, after

    def test_only_newly_unreachable_updater_dependencies_are_removed(self):
        before, after = self.fixture()
        removed = require_lock_removal(before, after)
        self.assertEqual({row[0] for row in removed}, {"tauri-plugin-updater", "unused"})

    def test_new_or_changed_dependency_is_refused(self):
        before, after = self.fixture()
        for mutation in (after + [{"name": "new", "version": "1"}],
                         [after[0], {**after[1], "checksum": "changed"}]):
            with self.assertRaises(ValueError):
                require_lock_removal(before, mutation)

    def test_removing_a_still_needed_package_is_refused(self):
        before, after = self.fixture()
        with self.assertRaises(ValueError):
            require_lock_removal(before, after[:1])
