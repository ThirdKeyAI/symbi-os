"""Exercise interactive shell defaults without modifying the host home."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
OVERLAY = ROOT / "image/overlay"
DEFAULTS = OVERLAY / "usr/share/symbiont/defaults"
HOOK = OVERLAY / "etc/profile.d/symbi-terminal.sh"


class DesktopShell(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.home = Path(self.directory.name)
        self.env = {"PATH": "/usr/bin:/bin", "HOME": str(self.home),
                    "XDG_CONFIG_HOME": str(self.home / "config"),
                    "TERM": "xterm-kitty", "LANG": "C.UTF-8"}
        subprocess.run(["bash", str(OVERLAY / "usr/libexec/symbi-seed-config"),
                        str(DEFAULTS), self.env["XDG_CONFIG_HOME"]],
                       check=True, capture_output=True, timeout=5)

    def shell(self, script, interactive=True):
        return subprocess.run(["bash", "--noprofile", "--norc",
                               "-ic" if interactive else "-c",
                               'source "$1"; ' + script, "bash", str(HOOK)],
                              env=self.env, capture_output=True, text=True, timeout=10)

    def test_interactive_activation_prompt_history_readline_and_aliases(self):
        result = self.shell("printf '%s\\n' \"$PS1\"; shopt histappend; "
                            "bind -q history-search-backward; bind -q menu-complete; "
                            "alias ..; alias t; type n")
        self.assertEqual(result.returncode, 0, result.stderr)
        for expected in ("❯", "", "histappend", "\\e[A", "\\C-i", "cd ..", "tmux", "n is a function"):
            self.assertIn(expected, result.stdout)

    def test_noninteractive_shell_is_unchanged(self):
        result = self.shell('printf "%s\\n" "${PS1-unset}" "${INPUTRC-unset}"; alias', False)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "unset\nunset\n")

    def test_dumb_terminal_keeps_prompt_plain_but_activates_navigation(self):
        self.env["TERM"] = "dumb"
        result = self.shell('printf "%s\\n" "$PS1"; alias ..')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn("", result.stdout)
        self.assertNotIn(r"\e[", result.stdout)
        self.assertIn("cd ..", result.stdout)

    def test_user_readline_and_seeded_shell_changes_survive(self):
        own = self.home / ".inputrc"
        own.write_text('"\\C-xh": backward-char\n')
        result = self.shell('printf "%s\\n" "${INPUTRC-unset}"; bind -q backward-char')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(result.stdout.startswith("unset\n"))
        self.assertIn("\\C-xh", result.stdout)
        config = self.home / "config/bash/symbi.bash"
        config.write_text("PS1='my custom prompt> '\n")
        subprocess.run(["bash", str(OVERLAY / "usr/libexec/symbi-seed-config"),
                        str(DEFAULTS), str(self.home / "config")], check=True, timeout=5)
        self.assertEqual(self.shell('printf "%s" "$PS1"').stdout, "my custom prompt> ")

    def test_no_alias_disables_harness_permissions_or_downloads_tools(self):
        text = (DEFAULTS / "bash/symbi.bash").read_text()
        self.assertNotRegex(text, r"bypassPermissions|danger-full-access|curl|wget|mise activate")


if __name__ == "__main__":
    unittest.main()
