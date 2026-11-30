"""Security gates in the hosted BlueBuild driver survive optimized Python."""
import ast
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]
TOOLCHAIN = ROOT / "image/toolchain"
sys.path.insert(0, str(TOOLCHAIN))

import build  # noqa: E402


class ToolchainBuildGateTests(unittest.TestCase):
    def test_hosted_driver_contains_no_assert_statements(self):
        tree = ast.parse((TOOLCHAIN / "build.py").read_text())
        self.assertFalse([node for node in ast.walk(tree) if isinstance(node, ast.Assert)])

    def test_profile_and_resource_limits_are_explicit_gates(self):
        with self.assertRaisesRegex(RuntimeError, "schema 1 and profile dev"):
            build.require_build_profile({"schema": 1, "profile": "release"})
        with self.assertRaisesRegex(RuntimeError, "cgroup limits"):
            build.require_cgroup_limits({"memory.max": "max"})

    def test_source_and_lock_state_are_explicit_gates(self):
        with self.assertRaisesRegex(RuntimeError, "revision"):
            build.require_source_state("bad", "expected", "")
        with self.assertRaisesRegex(RuntimeError, "dirty"):
            build.require_source_state("expected", "expected", " M Cargo.lock")
        with self.assertRaisesRegex(RuntimeError, "Cargo.lock changed"):
            build.require_unchanged_lock(b"before", b"after", "build")

    def test_patch_path_and_digest_are_explicit_gates(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            patches = root / "image/toolchain/patches"
            patches.mkdir(parents=True)
            patch = patches / "fix.patch"
            patch.write_bytes(b"reviewed")
            self.assertEqual(
                build.require_patch_path(root, "image/toolchain/patches/fix.patch"),
                patch,
            )
            with self.assertRaisesRegex(RuntimeError, "relative path"):
                build.require_patch_path(root, "../fix.patch")
            with self.assertRaisesRegex(RuntimeError, "patch directory"):
                outside = root / "outside.patch"
                outside.write_bytes(b"unreviewed")
                build.require_patch_path(root, "outside.patch")
            patch.unlink()
            patch.symlink_to(outside)
            with self.assertRaisesRegex(RuntimeError, "reviewed patch directory"):
                build.require_patch_path(
                    root, "image/toolchain/patches/fix.patch")
            with self.assertRaisesRegex(RuntimeError, "hash mismatch"):
                build.require_digest("0" * 64, "1" * 64, "Downstream patch")

    def test_symlinked_patch_directory_cannot_escape_the_checkout(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            toolchain = root / "image/toolchain"
            toolchain.mkdir(parents=True)
            outside = root / "outside"
            outside.mkdir()
            (outside / "fix.patch").write_bytes(b"unreviewed")
            (toolchain / "patches").symlink_to(
                outside, target_is_directory=True)

            with self.assertRaisesRegex(RuntimeError, "reviewed patch directory"):
                build.require_patch_path(
                    root, "image/toolchain/patches/fix.patch")

    def test_all_rejections_still_execute_with_python_optimized(self):
        program = r'''
import pathlib
import sys
import tempfile
sys.path.insert(0, str(pathlib.Path.cwd() / "image/toolchain"))
import build

if __debug__:
    raise SystemExit("interpreter is not optimized")

def rejected(call):
    try:
        call()
    except RuntimeError:
        return
    raise SystemExit("invalid input was accepted")

rejected(lambda: build.require_build_profile({"schema": 0, "profile": "dev"}))
rejected(lambda: build.require_cgroup_limits({}))
rejected(lambda: build.require_source_state("bad", "good", ""))
rejected(lambda: build.require_source_state("good", "good", "dirty"))
rejected(lambda: build.require_unchanged_lock(b"a", b"b", "tests"))
rejected(lambda: build.require_digest("0" * 64, "1" * 64, "artifact"))
with tempfile.TemporaryDirectory() as directory:
    root = pathlib.Path(directory)
    (root / "image/toolchain/patches").mkdir(parents=True)
    rejected(lambda: build.require_patch_path(root, "../escape.patch"))
with tempfile.TemporaryDirectory() as directory:
    root = pathlib.Path(directory)
    toolchain = root / "image/toolchain"
    toolchain.mkdir(parents=True)
    outside = root / "outside"
    outside.mkdir()
    (outside / "fix.patch").write_bytes(b"unreviewed")
    (toolchain / "patches").symlink_to(outside, target_is_directory=True)
    rejected(lambda: build.require_patch_path(
        root, "image/toolchain/patches/fix.patch"))
with tempfile.TemporaryDirectory() as directory:
    root = pathlib.Path(directory)
    patches = root / "image/toolchain/patches"
    patches.mkdir(parents=True)
    outside = root / "outside.patch"
    outside.write_bytes(b"unreviewed")
    (patches / "fix.patch").symlink_to(outside)
    rejected(lambda: build.require_patch_path(
        root, "image/toolchain/patches/fix.patch"))
'''
        environment = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
        result = subprocess.run(
            [sys.executable, "-O", "-c", program],
            cwd=ROOT,
            env=environment,
            capture_output=True,
            text=True,
            timeout=10,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
