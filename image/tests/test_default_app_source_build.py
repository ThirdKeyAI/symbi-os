"""The compiler may consume only the already reviewed application archives."""
import io
from pathlib import Path
import tarfile
import tempfile
import unittest

from image.default_apps.source_build import build_directory, extract_regular_source, require_lock, source_plan


class DefaultAppSourceBuildTests(unittest.TestCase):
    def test_standalone_crates_cannot_inherit_the_os_workspace(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            repo = root / "repo"
            repo.mkdir()
            with self.assertRaisesRegex(ValueError, "outside the OS Cargo workspace"):
                build_directory(repo, repo / ".cache/symbi-default-app-build-1-1")
            expected = root / "symbi-default-app-build-1-1"
            self.assertEqual(build_directory(repo, expected), expected)

    def test_only_requested_binaries_are_built(self):
        plan = source_plan()
        self.assertEqual(set(plan), {"yazi", "glum", "tootles"})
        self.assertEqual(plan["yazi"]["package"], "yazi-fm")
        self.assertEqual([p["binary"] for p in plan.values()], ["yazi", "glum", "tootles"])

    def test_changed_lock_is_refused_before_cargo(self):
        with tempfile.TemporaryDirectory() as raw:
            path = Path(raw) / "Cargo.lock"
            path.write_bytes(b"changed dependency selection")
            with self.assertRaisesRegex(ValueError, "Cargo.lock"):
                require_lock(path, "0" * 64)

    def test_extractor_rejects_escape_and_links_without_writing_outside(self):
        for name, kind in (("src/../outside", tarfile.REGTYPE),
                           ("src/link", tarfile.SYMTYPE)):
            with self.subTest(name=name), tempfile.TemporaryDirectory() as raw:
                root = Path(raw)
                archive = root / "input.tar.gz"
                with tarfile.open(archive, "w:gz") as bundle:
                    item = tarfile.TarInfo(name)
                    item.type = kind
                    item.linkname = "../../outside"
                    item.size = 0
                    bundle.addfile(item, io.BytesIO(b""))
                with self.assertRaises(ValueError):
                    extract_regular_source(archive, root / "source", "src", {})
                self.assertFalse((root / "outside").exists())

    def test_known_documentation_alias_is_omitted_not_followed(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            archive = root / "input.tar.gz"
            with tarfile.open(archive, "w:gz") as bundle:
                item = tarfile.TarInfo("src/alias.md")
                item.type = tarfile.SYMTYPE
                item.linkname = "instructions.md"
                bundle.addfile(item)
            extract_regular_source(archive, root / "source", "src",
                                   {"alias.md": "instructions.md"})
            self.assertFalse((root / "source/alias.md").exists())
