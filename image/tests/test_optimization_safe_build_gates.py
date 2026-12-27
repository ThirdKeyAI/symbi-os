"""Prove P0 image build gates cannot disappear under optimized Python."""
import ast
import os
from pathlib import Path
import subprocess
import sys
import unittest


ROOT = Path(__file__).resolve().parents[2]
GATED_SOURCES = {
    "image/hyprland/build_guest.py": 6,
    "image/hyprland/compile.py": 6,
    "image/hyprland/graphics/cloud_boot.py": 13,
    "image/hyprland/graphics/cloud_probe.py": 1,
    "image/hyprland/graphics/guest.py": 5,
    "image/hyprland/graphics/hosted.py": 10,
    "image/hyprland/guest_inventory.py": 3,
    "image/hyprland/hosted_build.py": 20,
    "image/hyprland/hosted_runtime.py": 14,
    "image/hyprland/inventory.py": 5,
    "image/hyprland/package_inventory.py": 10,
    "image/hyprland/resolve_packages.py": 10,
    "image/hyprland/runtime_guest.py": 9,
    "image/hyprland/tests/qualify_session_defaults.py": 3,
    "image/launcher/build_guest.py": 6,
    "image/launcher/hosted_build.py": 16,
    "image/launcher/toolchain_guest.py": 7,
}


class OptimizationSafeBuildGateTests(unittest.TestCase):
    def test_production_image_python_has_no_assert_statements(self):
        for source in sorted((ROOT / "image").rglob("*.py")):
            relative = source.relative_to(ROOT / "image")
            if (relative.parts[0] == "tests"
                    or relative.parts[:2] == ("qualification", "tests")):
                continue
            with self.subTest(source=str(relative)):
                tree = ast.parse(source.read_text())
                self.assertEqual(
                    [node for node in ast.walk(tree)
                     if isinstance(node, ast.Assert)],
                    [],
                )

    def test_security_relevant_build_sources_have_no_assert_statements(self):
        for relative, migrated_gates in GATED_SOURCES.items():
            with self.subTest(source=relative):
                tree = ast.parse((ROOT / relative).read_text())
                assertions = [
                    node for node in ast.walk(tree)
                    if isinstance(node, ast.Assert)
                ]
                self.assertEqual(assertions, [])
                explicit_gates = [
                    node for node in ast.walk(tree)
                    if (isinstance(node, ast.Call)
                        and isinstance(node.func, ast.Name)
                        and node.func.id == "require")
                ]
                self.assertGreaterEqual(len(explicit_gates), migrated_gates)

    def test_each_build_source_rejects_under_optimized_python(self):
        program = r'''
import pathlib
import runpy
import sys

if __debug__:
    raise SystemExit("interpreter is not optimized")
root = pathlib.Path(sys.argv[1])
source = root / sys.argv[2]
sys.path.insert(0, str(root))
sys.path.insert(0, str(source.parent))
namespace = runpy.run_path(str(source), run_name="__gate_test__")
gate = namespace.get("require")
if not callable(gate):
    raise SystemExit("explicit gate is missing")
try:
    gate(False, "optimized-gate-rejection")
except RuntimeError as error:
    if str(error) != "optimized-gate-rejection":
        raise
else:
    raise SystemExit("optimized Python bypassed the explicit gate")
if gate(True, "must-not-fail") is not None:
    raise SystemExit("successful gate returned an unexpected value")
'''
        environment = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
        for relative in GATED_SOURCES:
            with self.subTest(source=relative):
                result = subprocess.run(
                    [sys.executable, "-O", "-c", program, str(ROOT), relative],
                    cwd=ROOT,
                    env=environment,
                    capture_output=True,
                    text=True,
                    timeout=10,
                )
                self.assertEqual(
                    result.returncode, 0, result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
