"""A terminal smoke check must render, exit and clean up within its deadline."""
import sys
import unittest

from image.default_apps.terminal_probe import probe


class TerminalProbe(unittest.TestCase):
    def test_fixture_render_and_quit_are_both_required(self):
        code = "import os,tty; tty.setraw(0); print('fixture-marker',flush=True); raise SystemExit(0 if os.read(0,1)==b'q' else 1)"
        result = probe([sys.executable, "-c", code], b"fixture-marker", timeout=2)
        self.assertTrue(result["passed"])
        self.assertEqual(result["exit_code"], 0)

    def test_missing_render_is_killed_and_reaped_at_the_deadline(self):
        result = probe([sys.executable, "-c", "import time; time.sleep(10)"], b"fixture-marker", timeout=0.2)
        self.assertFalse(result["passed"])
        self.assertTrue(result["timed_out"])

    def test_output_flood_cannot_grow_the_capture(self):
        with self.assertRaisesRegex(ValueError, "output exceeds"):
            probe([sys.executable, "-c", "import os; os.write(1,b'x'*4096)"], b"missing", maximum=512)


if __name__ == "__main__": unittest.main()
