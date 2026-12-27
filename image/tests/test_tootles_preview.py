"""The default social preview must not read existing account configuration."""
import importlib.machinery
import importlib.util
from pathlib import Path
import subprocess
import unittest
from unittest.mock import patch

PATH = Path(__file__).resolve().parents[2] / "image/overlay/usr/bin/tootles"
LOADER = importlib.machinery.SourceFileLoader("tootles_preview", str(PATH))
SPEC = importlib.util.spec_from_loader(LOADER.name, LOADER)
PREVIEW = importlib.util.module_from_spec(SPEC)
LOADER.exec_module(PREVIEW)


class TootlesPreview(unittest.TestCase):
    def test_demo_uses_private_config_then_removes_it(self):
        seen = []
        def run(argv, **kwargs):
            self.assertEqual(argv[:3], ["/usr/libexec/symbi-tootles", "--demo", "--config-dir"])
            config = Path(argv[3]); seen.append(config)
            self.assertEqual(list(config.iterdir()), [])
            self.assertEqual(config.stat().st_mode & 0o777, 0o700)
            self.assertEqual(str(config), kwargs["env"]["XDG_CONFIG_HOME"])
            return subprocess.CompletedProcess(argv, 0)
        with patch.object(PREVIEW.subprocess, "run", side_effect=run):
            self.assertEqual(PREVIEW.main([]), 0)
        self.assertFalse(seen[0].exists())

    def test_account_commands_cannot_enter_the_preview(self):
        with patch.object(PREVIEW.subprocess, "run") as run:
            for arguments in (["login"], ["--config-dir", "/home/user/.config"],
                              ["--snapshot", "--config-dir"], ["--demo", "login"]):
                self.assertEqual(PREVIEW.main(arguments), 2)
            run.assert_not_called()


if __name__ == "__main__": unittest.main()
