"""A stalled application test must fail promptly and retain useful evidence."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from image.tolaria.process_probe import run_probe
from image.tolaria.environment_probe import check_processes, check_git


class TolariaProcessProbe(unittest.TestCase):
    def test_native_shell_cancellation_and_local_git_preconditions(self):
        check_processes()
        with tempfile.TemporaryDirectory() as directory:
            check_git(Path(directory))

    def test_success_and_failure_keep_real_exit_codes(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for code in (0, 7):
                result = run_probe([sys.executable, "-c", f"print('fixture'); raise SystemExit({code})"],
                                   root / str(code), timeout=5, idle_timeout=2)
                self.assertEqual(result, code)
                self.assertEqual((root / f"{code}-stdout.log").read_text(), "fixture\n")

    def test_idle_child_is_killed_and_process_state_retained(self):
        with tempfile.TemporaryDirectory() as directory:
            prefix = Path(directory) / "idle"
            with self.assertRaises(subprocess.TimeoutExpired):
                run_probe([sys.executable, "-c", "import time; time.sleep(30)"],
                          prefix, timeout=5, idle_timeout=0.2)
            receipt = json.loads(prefix.with_suffix(".json").read_text())
            self.assertEqual(receipt["reason"], "idle_timeout")
            self.assertTrue(receipt["reaped"])
            self.assertLess(receipt["elapsed_seconds"], 3)
            self.assertTrue(receipt["processes"])
            self.assertNotIn("environ", json.dumps(receipt))

    def test_excess_output_is_refused_and_child_reaped(self):
        with tempfile.TemporaryDirectory() as directory:
            prefix = Path(directory) / "loud"
            with self.assertRaises(ValueError):
                run_probe([sys.executable, "-c", "print('x'*10000)"],
                          prefix, timeout=5, idle_timeout=2, max_bytes=100)
            receipt = json.loads(prefix.with_suffix(".json").read_text())
            self.assertTrue(receipt["reaped"])
            self.assertEqual(receipt["reason"], "output_limit")
            self.assertLessEqual((Path(directory) / "loud-stdout.log").stat().st_size, 100)
