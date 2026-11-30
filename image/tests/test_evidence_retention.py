"""Adversarial contracts for root-owned public evidence retention."""
import os
from pathlib import Path
import stat
import tempfile
import unittest
from unittest import mock

from image import evidence_retention as retention
from image.atomic import hosted as atomic_hosted


ROOT = Path(__file__).resolve().parents[2]


class BoundedEvidenceRetentionTests(unittest.TestCase):
    def retain(self, source, destination, **overrides):
        limits = {
            "max_files": 8,
            "max_directories": 4,
            "max_depth": 3,
            "max_file_bytes": 64,
            "max_total_bytes": 128,
            "file_mode": 0o600,
            "directory_mode": 0o700,
        }
        limits.update(overrides)
        return retention.retain_bounded_path(
            Path(source).absolute(), Path(destination).absolute(), **limits)

    def test_nested_regular_bytes_are_retained_with_fixed_public_modes(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "source"
            nested = source / "nested"
            nested.mkdir(parents=True)
            (source / "result.json").write_bytes(b'{"passed": false}\n')
            log = nested / "command.log"
            log.write_bytes(b"ok\n")
            log.chmod(0o777)

            observed = self.retain(source, root / "retained")

            self.assertEqual(observed, {
                "directories": 2,
                "files": 2,
                "bytes": len(b'{"passed": false}\n') + len(b"ok\n"),
            })
            self.assertEqual(
                (root / "retained/result.json").read_bytes(),
                b'{"passed": false}\n',
            )
            self.assertEqual(
                (root / "retained/nested/command.log").read_bytes(), b"ok\n")
            self.assertEqual(
                stat.S_IMODE((root / "retained").stat().st_mode), 0o700)
            self.assertEqual(
                stat.S_IMODE((root / "retained/nested").stat().st_mode), 0o700)
            self.assertEqual(
                stat.S_IMODE((root / "retained/nested/command.log").stat().st_mode),
                0o600,
            )

    def test_one_empty_file_is_retained_without_inheriting_executable_mode(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "empty.log"
            source.write_bytes(b"")
            source.chmod(0o777)

            observed = self.retain(source, root / "retained.log")

            self.assertEqual(
                observed, {"directories": 0, "files": 1, "bytes": 0})
            self.assertEqual((root / "retained.log").read_bytes(), b"")
            self.assertEqual(
                stat.S_IMODE((root / "retained.log").stat().st_mode), 0o600)

    def test_link_and_special_file_inputs_are_rejected_without_retention(self):
        def rejected(label, prepare):
            with self.subTest(label=label), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                source = root / "source"
                source.mkdir()
                prepare(root, source)
                with self.assertRaises((OSError, ValueError)):
                    self.retain(source, root / "retained")
                self.assertFalse((root / "retained").exists())

        rejected(
            "symlink",
            lambda root, source: (
                (root / "outside").write_bytes(b"outside"),
                (source / "result.json").symlink_to(root / "outside"),
            ),
        )

        def hardlink(root, source):
            path = source / "result.json"
            path.write_bytes(b"linked")
            os.link(path, root / "second-link")

        rejected("hardlink", hardlink)
        rejected("fifo", lambda _root, source: os.mkfifo(source / "stream"))

    def test_file_count_per_file_and_total_byte_ceilings_are_independent(self):
        cases = (
            ("count", {"max_files": 1}, (b"a", b"b")),
            ("per-file", {"max_file_bytes": 3}, (b"four",)),
            ("total", {"max_total_bytes": 5}, (b"abc", b"def")),
        )
        for label, limits, contents in cases:
            with self.subTest(label=label), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                source = root / "source"
                source.mkdir()
                for index, content in enumerate(contents):
                    (source / (str(index) + ".log")).write_bytes(content)
                with self.assertRaises(ValueError):
                    self.retain(source, root / "retained", **limits)
                self.assertFalse((root / "retained").exists())

    def test_linked_path_components_cannot_escape_source_or_destination(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            real_source = root / "real-source"
            real_source.mkdir()
            (real_source / "result.json").write_bytes(b"safe")
            linked_source = root / "linked-source"
            linked_source.symlink_to(real_source, target_is_directory=True)
            with self.assertRaises((OSError, ValueError)):
                self.retain(linked_source, root / "retained")
            self.assertFalse((root / "retained").exists())

            real_parent = root / "real-parent"
            real_parent.mkdir()
            linked_parent = root / "linked-parent"
            linked_parent.symlink_to(real_parent, target_is_directory=True)
            with self.assertRaises((OSError, ValueError)):
                self.retain(real_source, linked_parent / "retained")
            self.assertFalse((real_parent / "retained").exists())

            outside = root / "outside"
            outside.write_bytes(b"unchanged")
            destination = root / "retained-link"
            destination.symlink_to(outside)
            with self.assertRaises((OSError, ValueError)):
                self.retain(real_source, destination)
            self.assertEqual(outside.read_bytes(), b"unchanged")
            self.assertTrue(destination.is_symlink())

    def test_source_growth_and_name_swap_races_are_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "source"
            source.mkdir()
            changing = source / "result.json"
            changing.write_bytes(b"original")
            real_read = retention.os.read
            changed = False

            def append_after_first_read(descriptor, maximum):
                nonlocal changed
                chunk = real_read(descriptor, maximum)
                if chunk and not changed:
                    changed = True
                    with changing.open("ab") as stream:
                        stream.write(b"changed")
                return chunk

            with mock.patch.object(
                    retention.os, "read", side_effect=append_after_first_read), \
                    self.assertRaises(ValueError):
                self.retain(source, root / "retained-growth")
            self.assertFalse((root / "retained-growth").exists())

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "source"
            source.mkdir()
            changing = source / "result.json"
            changing.write_bytes(b"original")
            real_open = retention.os.open
            swapped = False

            def swap_before_open(path, flags, *args, **kwargs):
                nonlocal swapped
                if path == "result.json" and kwargs.get("dir_fd") is not None and not swapped:
                    swapped = True
                    changing.rename(source / "old-result.json")
                    changing.write_bytes(b"replacement")
                return real_open(path, flags, *args, **kwargs)

            with mock.patch.object(
                    retention.os, "open", side_effect=swap_before_open), \
                    self.assertRaises(ValueError):
                self.retain(source, root / "retained-swap")
            self.assertFalse((root / "retained-swap").exists())

    def test_late_parent_recheck_failure_removes_created_destination(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "source.log"
            destination = root / "retained.log"
            source.write_bytes(b"public evidence")

            with mock.patch.object(
                    retention, "_recheck_directory_path",
                    side_effect=(None, ValueError("late parent change"))), \
                    self.assertRaisesRegex(ValueError, "late parent change"):
                self.retain(source, destination)

            self.assertFalse(destination.exists())

    def test_late_parent_recheck_removes_created_directory_tree(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "source"
            destination = root / "retained"
            (source / "nested").mkdir(parents=True)
            (source / "nested/report.json").write_bytes(b'{"passed": false}\n')

            with mock.patch.object(
                    retention, "_recheck_directory_path",
                    side_effect=(None, ValueError("late parent change"))), \
                    self.assertRaisesRegex(ValueError, "late parent change"):
                self.retain(source, destination)

            self.assertFalse(destination.exists())

    def test_late_parent_fsync_failure_removes_created_destination(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "source.log"
            destination = root / "retained.log"
            source.write_bytes(b"public evidence")
            real_fsync = retention.os.fsync
            calls = 0

            def fail_parent_once(descriptor):
                nonlocal calls
                calls += 1
                if calls == 2:
                    raise OSError("late durability failure")
                return real_fsync(descriptor)

            with mock.patch.object(
                    retention.os, "fsync", side_effect=fail_parent_once), \
                    self.assertRaisesRegex(OSError, "late durability failure"):
                self.retain(source, destination)

            self.assertGreaterEqual(calls, 3)
            self.assertFalse(destination.exists())

    def test_atomic_required_evidence_treats_none_as_failure(self):
        record = {"passed": True}
        with mock.patch.object(
                atomic_hosted, "retain_bounded_path", return_value=None) as retain:
            result = atomic_hosted._retain_public_evidence(
                record, "guest-report", Path("/source"), Path("/destination"),
                required=True, max_files=1, max_directories=1, max_depth=1,
                max_file_bytes=64, max_total_bytes=64)

        self.assertIsNone(result)
        self.assertFalse(record["passed"])
        self.assertEqual(record["evidence_retention_errors"], [{
            "name": "guest-report", "error": "ValueError"}])
        self.assertFalse(retain.call_args.kwargs["missing_ok"])

    def test_atomic_optional_evidence_may_be_absent_before_stage_passes(self):
        record = {"passed": True}
        with mock.patch.object(
                atomic_hosted, "retain_bounded_path", return_value=None) as retain:
            result = atomic_hosted._retain_public_evidence(
                record, "guest-report", Path("/source"), Path("/destination"),
                required=False, max_files=1, max_directories=1, max_depth=1,
                max_file_bytes=64, max_total_bytes=64)

        self.assertIsNone(result)
        self.assertEqual(record, {"passed": True})
        self.assertTrue(retain.call_args.kwargs["missing_ok"])

    def test_atomic_stage_flags_precede_all_later_failure_paths(self):
        source = (ROOT / "image/atomic/hosted.py").read_text()
        signing_acceptance = source.index("record['source_authentication']=signed")
        signing_required = source.index("signing_evidence_required=True")
        update_path = source.index("if qualification=='update':", signing_required)
        signing_retention = source.index(
            "required=signing_evidence_required", update_path)
        self.assertLess(signing_acceptance, signing_required)
        self.assertLess(signing_required, update_path)
        self.assertLess(update_path, signing_retention)

        boot_acceptance = source.index(
            "record['guest_booted']=True;record['boot_id']=report['boot_id']")
        boot_required = source.index("boot_evidence_required=True")
        container_blocker = source.index(
            "if container_candidate is not None:", boot_required)
        landlock_path = source.index("if qualification=='landlock':", boot_required)
        boot_retention = source.index("required=boot_evidence_required", landlock_path)
        self.assertLess(boot_acceptance, boot_required)
        self.assertLess(boot_required, container_blocker)
        self.assertLess(boot_required, landlock_path)
        self.assertLess(landlock_path, boot_retention)
        self.assertEqual(source.count("signing_evidence_required=True"), 1)
        self.assertEqual(source.count("boot_evidence_required=True"), 1)

    def test_all_root_retention_sites_use_the_shared_helper(self):
        atomic = (ROOT / "image/atomic/hosted.py").read_text()
        launcher = (ROOT / "image/launcher/hosted_build.py").read_text()
        runtime = (ROOT / "image/runtime_packages/hosted_discover.py").read_text()
        for source in (atomic, launcher, runtime):
            self.assertIn(
                "from image.evidence_retention import retain_bounded_path", source)
        self.assertNotIn("shutil.copytree(signing_output/'evidence'", atomic)
        self.assertNotIn("shutil.copyfile(path,evidence/('guest-'", atomic)
        self.assertNotIn("shutil.copyfile(path,evidence/('source-'", atomic)
        self.assertIn("required=boot_evidence_required", atomic)
        self.assertEqual(
            atomic.count("required=signing_evidence_required"), 2)
        self.assertNotIn("shutil.copytree(output/", launcher)
        self.assertNotIn("shutil.copytree(source, evidence/name)", launcher)
        self.assertNotIn("shutil.copytree(output/'evidence'", runtime)

        preflight = (ROOT / "image/atomic/preflight_reconcile.py").read_text()
        self.assertIn(
            '("image.evidence_retention", "image/evidence_retention.py")',
            preflight,
        )
        for workflow in (
                "atomic-boot.yml", "atomic-preflight.yml",
                "landlock-qualification.yml",
                "elephant-build.yml", "runtime-packages.yml"):
            text = (ROOT / ".github/workflows" / workflow).read_text()
            self.assertIn('"image/evidence_retention.py"', text)


if __name__ == "__main__":
    unittest.main()
