"""Focused static checks for terminal and menu command dispatch."""
from __future__ import annotations

import importlib.util
import hashlib
import json
from pathlib import Path
import re
import unittest
from unittest.mock import patch

from image.desktop.shortcut_coverage import validate


ROOT = Path(__file__).resolve().parents[2]
COMMANDS = ROOT / "image/overlay/usr/libexec/symbi-desktop-commands.py"
BINDINGS = ROOT / "image/overlay/usr/share/symbiont/defaults/hypr/bindings.lua"
DEFAULTS = ROOT / "image/overlay/usr/share/symbiont/defaults"
LEDGER = ROOT / "image/desktop/shortcut-coverage.json"

SPEC = importlib.util.spec_from_file_location("desktop_commands", COMMANDS)
assert SPEC and SPEC.loader
desktop_commands = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(desktop_commands)


class DesktopCommandTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.binding_lines = {}
        for line in BINDINGS.read_text().splitlines():
            match = re.match(r'^hl\.bind\("([^"]+)"', line)
            if match:
                cls.binding_lines[match.group(1)] = line

    def test_terminal_prefers_kitty_and_falls_back_to_foot(self):
        present = {"/usr/bin/kitty", "/usr/bin/foot"}
        self.assertEqual(desktop_commands.terminal_command(present.__contains__),
                         ("/usr/bin/kitty",))
        present.remove("/usr/bin/kitty")
        self.assertEqual(desktop_commands.terminal_command(present.__contains__),
                         ("/usr/bin/foot",))
        with self.assertRaisesRegex(RuntimeError, "no supported terminal"):
            desktop_commands.terminal_command(set().__contains__)

        terminals = [line for line in (DEFAULTS / "xdg-terminals.list").read_text().splitlines()
                     if line and not line.startswith("#")]
        self.assertEqual(terminals, ["kitty.desktop", "foot.desktop"])

    def test_menu_routes_only_to_fixed_installed_helpers(self):
        choose = lambda expected: (lambda _title, _options: expected)
        self.assertEqual(desktop_commands.resolve("menu", choose("Applications")),
                         ("/usr/bin/walker",))
        self.assertEqual(desktop_commands.resolve(
            "menu", choose("Terminal"), lambda path: path == "/usr/bin/foot"),
            ("/usr/bin/foot",))
        expected_system = {
            "Suspend": ("/usr/bin/systemctl", "suspend"),
            "Restart": ("/usr/bin/systemctl", "reboot"),
            "Power off": ("/usr/bin/systemctl", "poweroff"),
        }
        self.assertEqual(desktop_commands.SYSTEM_COMMANDS, expected_system)
        for choice, command in expected_system.items():
            with self.subTest(choice=choice):
                self.assertEqual(desktop_commands.resolve("system", choose(choice)), command)
        source = COMMANDS.read_text()
        self.assertNotRegex(source, r"shell\s*=\s*True|/bin/(?:ba)?sh|os\.system|Popen")

    def test_active_shortcuts_keep_reference_chords_and_help_meanings(self):
        result = validate()
        self.assertEqual(result["status_counts"], {
            "implemented": 66, "reserved": 4, "blocked": 120,
        })
        helper = "/usr/bin/python3 /usr/libexec/symbi-desktop-commands.py"
        expected = {
            "SUPER + ALT + SPACE": helper + " menu",
            "SUPER + Return": helper + " terminal",
            "SUPER + Escape": helper + " system",
            "SUPER + K": helper + " keybindings",
            "SUPER + ALT + Return": helper + " tmux",
            "SUPER + SHIFT + F": helper + " files",
            "SUPER + SHIFT + N": helper + " editor",
            "SUPER + SHIFT + O": helper + " notes",
            "SUPER + SHIFT + Return": helper + " browser",
            "SUPER + SHIFT + B": helper + " browser",
            "SUPER + CTRL + L": helper + " lock",
        }
        for chord, command in expected.items():
            with self.subTest(chord=chord):
                self.assertIn(f'hl.dsp.exec_cmd("{command}")', self.binding_lines[chord])

        ledger = json.loads(LEDGER.read_text())
        by_chord = {row["shipped"]["chord"]: row for row in ledger["entries"]
                    if row["shipped"] is not None}
        for chord, description in desktop_commands.HELP_ROWS:
            with self.subTest(help_chord=chord):
                self.assertIn(chord, self.binding_lines)
                self.assertIn(f'description = "{description}"', self.binding_lines[chord])
                self.assertEqual(by_chord[chord]["status"], "implemented")

    def test_unavailable_application_shortcuts_remain_reserved(self):
        for chord in ("Print", "ALT + Print", "SUPER + CTRL + V", "SUPER + SHIFT + K"):
            with self.subTest(chord=chord):
                self.assertIn("hl.dsp.no_op()", self.binding_lines[chord])

    def test_existing_browser_and_lock_use_stock_safe_options(self):
        self.assertEqual(desktop_commands.resolve("browser", executable=lambda _: True),
                         ("/usr/bin/trivalent", "--new-window", "about:blank"))
        self.assertEqual(desktop_commands.resolve("lock", executable=lambda _: True),
                         ("/usr/bin/swaylock", "--color", "1a1b26"))

    def test_preview_lock_explains_the_locked_account_without_starting_swaylock(self):
        from image.preview.provision import SDDM_CONFIGURATION
        self.assertEqual(desktop_commands.PREVIEW_CONFIG_SHA256,
                         hashlib.sha256(SDDM_CONFIGURATION.encode()).hexdigest())
        command = desktop_commands.resolve("lock", executable=lambda _: True,
                                           preview=lambda: True)
        self.assertEqual(command[:5], ("/usr/bin/kitty", "--hold", "-e", "/usr/bin/printf", "%s\n"))
        self.assertNotIn("/usr/bin/swaylock", command)
        self.assertIn("password-locked", command[-1])
        via_menu = desktop_commands.resolve("menu", lambda *_: "Lock screen",
                                             lambda _: True, preview=lambda: True)
        self.assertEqual(command, via_menu)

    def test_requested_apps_use_fixed_argv_and_missing_apps_are_hidden(self):
        present = {"/usr/bin/kitty", "/usr/bin/yazi", "/usr/bin/tolaria", "/usr/bin/tmux"}
        self.assertEqual(desktop_commands.resolve("files", executable=present.__contains__),
                         ("/usr/bin/kitty", "-e", "/usr/bin/yazi"))
        self.assertEqual(desktop_commands.resolve("notes", executable=present.__contains__),
                         ("/usr/bin/tolaria",))
        self.assertEqual(desktop_commands.resolve("tmux", executable=present.__contains__),
                         ("/usr/bin/kitty", "-e", "/usr/bin/tmux", "new-session", "-A", "-s", "main"))
        with self.assertRaises(RuntimeError):
            desktop_commands.resolve("social", executable=present.__contains__)
        seen = []
        self.assertIsNone(desktop_commands.resolve("menu", lambda _, choices: seen.extend(choices), present.__contains__))
        self.assertIn("Notes (Tolaria)", seen)
        self.assertNotIn("Social (Tootles preview)", seen)

    def test_markdown_filename_is_one_literal_argument(self):
        with patch.object(desktop_commands, "resolve", return_value=("/usr/bin/kitty", "-e", "/usr/bin/glum")), \
             patch.object(desktop_commands.os, "execv") as execute:
            self.assertEqual(desktop_commands.main(["markdown", "--generate-man; literal note.md"]), 0)
            execute.assert_called_once_with("/usr/bin/kitty", ["/usr/bin/kitty", "-e", "/usr/bin/glum",
                                                              "--", "--generate-man; literal note.md"])

    def test_markdown_menu_without_a_file_opens_the_installed_guide(self):
        guide = "/usr/share/doc/symbi-os/desktop.md"
        for action in ("markdown", "menu"):
            with self.subTest(action=action), \
                 patch.object(desktop_commands, "resolve", return_value=("/usr/bin/kitty", "-e", "/usr/bin/glum")), \
                 patch.object(desktop_commands.os, "execv") as execute:
                self.assertEqual(desktop_commands.main([action]), 0)
                self.assertEqual(execute.call_args.args[1][-2:], ["--", guide])

    def test_waybar_and_fallback_terminal_keep_the_static_defaults(self):
        waybar = json.loads((DEFAULTS / "waybar/config.jsonc").read_text())
        menu = waybar["custom/menu"]
        helper = "/usr/bin/python3 /usr/libexec/symbi-desktop-commands.py"
        self.assertEqual(waybar["modules-left"][0], "custom/menu")
        self.assertEqual(menu["on-click"], helper + " menu")
        self.assertEqual(menu["on-click-right"], helper + " terminal")

        foot = (DEFAULTS / "foot/foot.ini").read_text()
        kitty = (DEFAULTS / "kitty/kitty.conf").read_text()
        for color in ("a9b1d6", "1a1b26", "7aa2f7"):
            with self.subTest(color=color):
                self.assertIn(color, foot)
                self.assertIn("#" + color, kitty)
        for binding in ("Control+Insert", "Shift+Insert", r"\x1b[13;2u", r"\x1b[13;4u"):
            self.assertIn(binding, foot)


if __name__ == "__main__":
    unittest.main()
