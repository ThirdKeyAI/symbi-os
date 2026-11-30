"""Offline tests for bounded hosted API response intake."""

import hashlib
import io
from pathlib import Path
import stat
import tempfile
import unittest

from image.container import transfer


class HostedTransferTest(unittest.TestCase):
    def make_root(self, directory):
        root = Path(directory).resolve()
        cache = root / ".cache"
        cache.mkdir(mode=0o700)
        return root, cache

    def test_exact_response_is_private_and_hash_bound(self):
        with tempfile.TemporaryDirectory() as directory:
            root, cache = self.make_root(directory)
            raw = b"selected hosted bytes"
            target = cache / "artifact.zip"
            result = transfer.receive(
                root, target, len(raw), io.BytesIO(raw), len(raw),
                hashlib.sha256(raw).hexdigest())
            self.assertEqual(result, {
                "bytes": len(raw),
                "sha256": hashlib.sha256(raw).hexdigest(),
            })
            info = target.lstat()
            self.assertTrue(stat.S_ISREG(info.st_mode))
            self.assertEqual(stat.S_IMODE(info.st_mode), 0o600)
            self.assertEqual(info.st_nlink, 1)
            self.assertEqual(target.read_bytes(), raw)

    def test_bounded_metadata_response_does_not_need_a_prior_digest(self):
        with tempfile.TemporaryDirectory() as directory:
            root, cache = self.make_root(directory)
            raw = b'{"status":"completed"}\n'
            result = transfer.receive(
                root, cache / "run.json", 4096, io.BytesIO(raw))
            self.assertEqual(result["bytes"], len(raw))

    def test_overflow_empty_and_identity_mismatch_remove_partial_output(self):
        cases = (
            (b"12345", 4, None, None),
            (b"", 4, None, None),
            (b"1234", 4, 4, "0" * 64),
            (b"1234", 4, 3, hashlib.sha256(b"1234").hexdigest()),
        )
        for raw, maximum, expected_bytes, expected_sha256 in cases:
            with self.subTest(raw=raw, expected_bytes=expected_bytes), \
                    tempfile.TemporaryDirectory() as directory:
                root, cache = self.make_root(directory)
                target = cache / "response"
                with self.assertRaises(ValueError):
                    transfer.receive(
                        root, target, maximum, io.BytesIO(raw),
                        expected_bytes, expected_sha256)
                self.assertFalse(target.exists())
                self.assertFalse(target.is_symlink())

    def test_existing_link_and_outside_target_are_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            root, cache = self.make_root(directory)
            outside = root / "outside"
            outside.write_bytes(b"keep")
            linked = cache / "response"
            linked.symlink_to(outside)
            with self.assertRaises(ValueError):
                transfer.receive(root, linked, 4, io.BytesIO(b"data"))
            self.assertEqual(outside.read_bytes(), b"keep")
            with self.assertRaises(ValueError):
                transfer.receive(root, outside, 4, io.BytesIO(b"data"))

    def test_linked_cache_and_incomplete_identity_are_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            real_cache = root / "real-cache"
            real_cache.mkdir()
            (root / ".cache").symlink_to(real_cache, target_is_directory=True)
            with self.assertRaises(ValueError):
                transfer.receive(
                    root, root / ".cache/response", 4, io.BytesIO(b"data"))
        with tempfile.TemporaryDirectory() as directory:
            root, cache = self.make_root(directory)
            with self.assertRaises(ValueError):
                transfer.receive(
                    root, cache / "response", 4, io.BytesIO(b"data"),
                    expected_sha256="0" * 64)

    def test_cache_name_swap_during_stream_is_refused_and_cleaned(self):
        with tempfile.TemporaryDirectory() as directory:
            root, cache = self.make_root(directory)
            moved = root / "moved-cache"

            class SwappingStream:
                complete = False

                def read(self, maximum):
                    if self.complete:
                        return b""
                    self.complete = True
                    cache.rename(moved)
                    cache.mkdir(mode=0o700)
                    return b"data"[:maximum]

            with self.assertRaisesRegex(ValueError, "cache changed"):
                transfer.receive(
                    root, cache / "response", 4, SwappingStream())
            self.assertFalse((moved / "response").exists())
            self.assertFalse((cache / "response").exists())


if __name__ == "__main__":
    unittest.main()
