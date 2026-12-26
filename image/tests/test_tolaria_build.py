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

    def test_cargo_reference_normalization_keeps_the_same_package(self):
        before, after = self.fixture()
        before[0]["dependencies"][0] = "kept 1"
        self.assertEqual(len(require_lock_removal(before, after)), 2)

    def test_reviewed_updater_feature_edges_can_be_pruned(self):
        before, after = self.fixture()
        names = ["hyper-rustls", "rustls", "rustls-pki-types",
                 "rustls-platform-verifier", "tokio-rustls"]
        for rows in (before, after):
            rows[0]["dependencies"].append("reqwest")
            rows.append({"name": "reqwest", "version": "0.13.4",
                         "source": "registry+https://github.com/rust-lang/crates.io-index",
                         "checksum": "same", "dependencies": list(names) if rows is before else []})
        before.extend({"name": name, "version": "1", "source": "registry"} for name in names)
        self.assertEqual(len(require_lock_removal(before, after)), 7)
        # A further feature removal remains forbidden even when versions match.
        for rows in (before, after):
            rows.append({"name": "unrelated", "version": "1", "source": "registry"})
        next(row for row in before if row["name"] == "reqwest")["dependencies"].append("unrelated")
        with self.assertRaises(ValueError):
            require_lock_removal(before, after)
