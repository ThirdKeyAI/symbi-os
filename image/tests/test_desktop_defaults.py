"""Offline acceptance for the first Ombuntu-compatible desktop-default tranche.

The real pinned Hyprland parser remains the hosted syntax/ABI gate.  These
checks bind the reviewable defaults to the owner's recorded shortcut meanings
and to a single local Tokyo Night palette.
"""
import hashlib
import json
from pathlib import Path
import re
import struct
import tomllib
import unittest
import xml.etree.ElementTree as ET


ROOT = Path(__file__).resolve().parents[2]
DEFAULTS = ROOT / "image/overlay/usr/share/symbiont/defaults"
SESSION = ROOT / "image/desktop/session/usr/share/symbiont/defaults/hypr/hyprland.lua"
WALLPAPER = ROOT / "image/desktop/session/usr/share/backgrounds/symbi-os/symbiont-tokyo-night.png"
PLYMOUTH_MARK = ROOT / "image/overlay/usr/share/plymouth/themes/symbi/watermark.png"
PLYMOUTH_THEME = ROOT / "image/overlay/usr/share/plymouth/themes/symbi/symbi.plymouth"
PLYMOUTH_DEFAULTS = ROOT / "image/overlay/usr/share/plymouth/plymouthd.defaults"
BOOT_KARGS = ROOT / "image/overlay/usr/lib/bootc/kargs.d/20-symbi-desktop.toml"
TOKYO = {
    "background": "#1a1b26",
    "foreground": "#a9b1d6",
    "accent": "#7aa2f7",
    "inactive": "#414868",
    "urgent": "#f7768e",
}


class TokyoNightDefaults(unittest.TestCase):
    def test_branded_boot_splash_is_image_owned_and_regenerated(self):
        mark = PLYMOUTH_MARK.read_bytes()
        self.assertTrue(mark.startswith(b"\x89PNG\r\n\x1a\n"))
        self.assertEqual(struct.unpack(">II", mark[16:24]), (256, 256))
        self.assertEqual(
            hashlib.sha256(mark).hexdigest(),
            "b765aaf4ee15571068bf91b3baaa23118859f86c6594a878a414ee3162bd67ad",
        )
        theme = PLYMOUTH_THEME.read_text()
        self.assertIn("ModuleName=two-step", theme)
        self.assertIn("ImageDir=/usr/share/plymouth/themes/symbi", theme)
        self.assertIn("BackgroundStartColor=0x1a1b26", theme)
        self.assertIn("UseFirmwareBackground=false", theme)
        self.assertIn("Theme=symbi", PLYMOUTH_DEFAULTS.read_text())
        kargs = tomllib.loads(BOOT_KARGS.read_text())
        self.assertEqual(
            kargs,
            {
                "kargs": ["rhgb", "quiet", "plymouth.ignore-serial-consoles",
                          "rd.driver.pre=virtio_gpu"],
                "match-architectures": ["x86_64"],
            },
        )
        hardener = (ROOT / "image/harden-image.sh").read_text()
        self.assertIn(
            "/usr/bin/dracut --force --no-hostonly --reproducible",
            hardener,
        )
        self.assertIn(
            "--add plymouth \\\n  --add-drivers virtio_gpu \\",
            hardener,
        )
        self.assertIn(
            '--tmpdir "$dracut_tmp" "$initramfs" "$kernel_version"', hardener
        )
        self.assertIn('install -o root -g root -m 0700 -d "$dracut_tmp"', hardener)
        self.assertIn('/usr/bin/lsinitrd -m "$initramfs"', hardener)
        self.assertIn("require_initramfs_kernel_module virtio_gpu", hardener)
        self.assertIn(
            'modinfo -k "$kernel_version" -F depends "$module_name"', hardener
        )
        self.assertIn(
            "usr/share/plymouth/themes/symbi/symbi.plymouth", hardener
        )
        self.assertIn("usr/share/plymouth/plymouthd.defaults", hardener)
        self.assertIn(
            hashlib.sha256(PLYMOUTH_THEME.read_bytes()).hexdigest(), hardener
        )
        self.assertIn(
            hashlib.sha256(PLYMOUTH_DEFAULTS.read_bytes()).hexdigest(), hardener
        )

    def test_branded_wallpaper_is_local_bounded_and_selected(self):
        raw = WALLPAPER.read_bytes()
        self.assertTrue(raw.startswith(b"\x89PNG\r\n\x1a\n"))
        self.assertLessEqual(len(raw), 4 * 1024 * 1024)
        self.assertEqual(raw[12:16], b"IHDR")
        width, height = struct.unpack(">II", raw[16:24])
        self.assertGreaterEqual(width, 1600)
        self.assertGreaterEqual(height, 900)
        self.assertLess(abs(width / height - 16 / 9), 0.002)
        session = SESSION.read_text()
        command = (
            "/usr/bin/swaybg --image "
            "/usr/share/backgrounds/symbi-os/symbiont-tokyo-night.png "
            "--mode fill --color 1a1b26"
        )
        self.assertIn(f'hl.exec_cmd("{command}")', session)
        self.assertNotRegex(command, r"https?://|/home/|~")

    def test_compositor_bar_and_launcher_share_local_palette(self):
        appearance = (DEFAULTS / "hypr/appearance.lua").read_text()
        waybar = (DEFAULTS / "waybar/style.css").read_text()
        walker = (DEFAULTS / "walker/themes/symbi-tokyo-night/style.css").read_text()
        for name, color in TOKYO.items():
            with self.subTest(surface="walker", token=name):
                self.assertIn(color, walker)
        for color in (TOKYO["background"], TOKYO["foreground"], TOKYO["accent"]):
            with self.subTest(surface="waybar", color=color):
                self.assertIn(color, waybar)
        for color in (TOKYO["accent"][1:], TOKYO["inactive"][1:]):
            with self.subTest(surface="hyprland", color=color):
                self.assertIn(color, appearance)
        self.assertIn("JetBrainsMono Nerd Font", waybar)
        self.assertIn("JetBrainsMono Nerd Font", walker)
        self.assertNotIn("@import", walker)
        self.assertNotRegex(walker, r"https?://|/home/|~/.local/share")

    def test_walker_selects_only_the_shipped_local_theme_and_provider(self):
        config = tomllib.loads((DEFAULTS / "walker/config.toml").read_text())
        self.assertEqual(config["theme"], "symbi-tokyo-night")
        self.assertEqual(config["additional_theme_location"], "~/.config/walker/themes/")
        self.assertEqual(config["providers"]["default"], ["desktopapplications"])
        self.assertEqual(config["keybinds"]["quick_activate"], [])
        layout = ET.parse(DEFAULTS / "walker/themes/symbi-tokyo-night/layout.xml")
        ids = {node.attrib["id"] for node in layout.iter() if "id" in node.attrib}
        self.assertTrue({"Window", "Input", "List", "Placeholder", "Error"} <= ids)

    def test_kitty_profile_preserves_terminal_look_and_keys_without_remote_control(self):
        kitty = (DEFAULTS / "kitty/kitty.conf").read_text()
        expected = [
            "font_family JetBrainsMono Nerd Font",
            "font_size 9.0",
            "window_padding_width 14",
            "map ctrl+insert copy_to_clipboard",
            "map shift+insert paste_from_clipboard",
            r"map shift+enter send_text all \e[13;2u",
            r"map alt+shift+enter send_text all \e[13;4u",
            "cursor_shape block",
            "cursor_blink_interval 0",
            "enable_audio_bell no",
            "tab_bar_edge bottom",
            "tab_bar_style powerline",
            "foreground #a9b1d6",
            "background #1a1b26",
            "selection_background #7aa2f7",
        ]
        for line in expected:
            self.assertIn(line, kitty)
        self.assertNotRegex(kitty, r"(?m)^\s*(include|allow_remote_control|listen_on|shell)\b")

    def test_tmux_profile_preserves_keys_without_shell_hooks(self):
        tmux = (DEFAULTS / "tmux/tmux.conf").read_text()
        expected = [
            "set -g prefix C-Space",
            "set -g prefix2 C-b",
            "bind -n M-Enter split-window -v",
            "bind -n M-S-Enter split-window -h",
            "bind -n M-Escape kill-pane",
            "bind -n C-M-Left select-pane -L",
            "bind -n C-M-S-Right resize-pane -R 5",
            "bind -n M-1 select-window -t 1",
            "set -g extended-keys on",
            "set -g extended-keys-format csi-u",
            'set -ag terminal-features "xterm-kitty:extkeys"',
        ]
        for line in expected:
            self.assertIn(line, tmux)
        self.assertNotRegex(tmux, r"(?m)^\s*(run-shell|if-shell|pipe-pane)\b")


class ShortcutCompatibility(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.bindings_path = DEFAULTS / "hypr/bindings.lua"
        cls.text = cls.bindings_path.read_text()
        cls.lines = [line.strip() for line in cls.text.splitlines() if line.strip().startswith("hl.bind(")]
        cls.by_chord = {}
        for line in cls.lines:
            match = re.match(r'^hl\.bind\("([^"]+)"', line)
            if not match:
                raise AssertionError("binding must use a literal reviewable chord: " + line)
            chord = match.group(1)
            if chord in cls.by_chord:
                raise AssertionError("duplicate chord: " + chord)
            cls.by_chord[chord] = line

    def test_entrypoints_load_one_shared_binding_file(self):
        for path in (DEFAULTS / "hypr/hyprland.lua", SESSION):
            text = path.read_text()
            self.assertIn('dofile(config_dir .. "bindings.lua")', text)
            self.assertNotIn("hl.bind(", text)

    def test_review_is_bound_to_the_selected_compositor_revision(self):
        review = json.loads((ROOT / "image/desktop/hyprland-bindings-review.json").read_text())
        self.assertEqual(review["source_revision"], "11cbc6c577b84ffb1edf4df3fc5b6128c3ae6947")
        self.assertIs(review["qualified"], False)
        self.assertEqual(len(review["files"]), 5)
        for path, blob in review["files"].items():
            self.assertFalse(path.startswith("/"))
            self.assertRegex(blob, r"^[0-9a-f]{40}$")
        self.assertIn("code:<number> is parsed as a physical keycode", review["reviewed_properties"])

    def test_workspaces_match_the_recorded_physical_keycodes(self):
        reference = json.loads((ROOT / "docs/desktop-reference/ombuntu-keybindings.json").read_text())
        rows = [row for row in reference["bindings"]
                if row["keycode"] and row["description"].startswith("Switch to workspace ")]
        self.assertEqual(len(rows), 10)
        for workspace, row in enumerate(rows, start=1):
            key = row["keycode"]
            expected = {
                f"SUPER + code:{key}": f"workspace = {workspace}",
                f"SUPER + SHIFT + code:{key}": f"workspace = {workspace}",
                f"SUPER + SHIFT + ALT + code:{key}": f"workspace = {workspace}, follow = false",
            }
            for chord, handler in expected.items():
                with self.subTest(chord=chord):
                    self.assertIn(chord, self.by_chord)
                    self.assertIn(handler, self.by_chord[chord])

    def test_working_core_and_reserved_menu_chords_keep_their_meanings(self):
        expected = {
            "SUPER + SPACE": '/usr/bin/walker',
            "SUPER + ALT + SPACE": "symbi-desktop-commands.py menu",
            "SUPER + Return": "symbi-desktop-commands.py terminal",
            "SUPER + Escape": "symbi-desktop-commands.py system",
            "SUPER + K": "symbi-desktop-commands.py keybindings",
            "SUPER + W": "hl.dsp.window.close()",
            "SUPER + T": "hl.dsp.window.float",
            "SUPER + F": "hl.dsp.window.fullscreen",
            "SUPER + left": 'direction = "left"',
            "SUPER + right": 'direction = "right"',
            "SUPER + up": 'direction = "up"',
            "SUPER + down": 'direction = "down"',
            "SUPER + SHIFT + left": 'direction = "left"',
            "SUPER + SHIFT + right": 'direction = "right"',
            "SUPER + SHIFT + up": 'direction = "up"',
            "SUPER + SHIFT + down": 'direction = "down"',
            "SUPER + TAB": 'workspace = "e+1"',
            "SUPER + SHIFT + TAB": 'workspace = "e-1"',
            "SUPER + CTRL + TAB": 'workspace = "previous"',
            "SUPER + SHIFT + O": "symbi-desktop-commands.py notes",
        }
        for chord, handler in expected.items():
            with self.subTest(chord=chord):
                self.assertIn(chord, self.by_chord)
                self.assertIn(handler, self.by_chord[chord])
        for chord in ("SUPER + CTRL + V", "Print", "ALT + Print"):
            with self.subTest(reserved=chord):
                self.assertIn("hl.dsp.no_op()", self.by_chord[chord])

    def test_universal_clipboard_preserves_ombuntu_terminal_safe_keys(self):
        # Ctrl+C would interrupt a terminal process instead of copying text.
        for chord, modifiers, key in (("C", "CTRL", "Insert"),
                                      ("V", "SHIFT", "Insert"),
                                      ("X", "CTRL", "X")):
            self.assertIn(
                f'hl.dsp.send_shortcut({{ mods = "{modifiers}", key = "{key}", window = "activewindow" }})',
                self.by_chord[f"SUPER + {chord}"],
            )
        self.assertIn("symbi-desktop-commands.py keybindings",
                      self.by_chord["SUPER + SHIFT + K"])

    def test_media_actions_are_constant_packaged_commands(self):
        expected = {
            "XF86AudioRaiseVolume": "/usr/bin/wpctl set-volume",
            "XF86AudioLowerVolume": "/usr/bin/wpctl set-volume",
            "XF86AudioMute": "/usr/bin/wpctl set-mute",
            "XF86AudioMicMute": "/usr/bin/wpctl set-mute",
            "XF86MonBrightnessUp": "/usr/bin/brightnessctl",
            "XF86MonBrightnessDown": "/usr/bin/brightnessctl",
            "XF86AudioNext": "/usr/bin/playerctl next",
            "XF86AudioPlay": "/usr/bin/playerctl play-pause",
            "XF86AudioPrev": "/usr/bin/playerctl previous",
        }
        for chord, command in expected.items():
            with self.subTest(chord=chord):
                self.assertIn(command, self.by_chord[chord])
        self.assertNotRegex(self.text, r"bash\s+-c|sh\s+-c|curl\s|wget\s|hyprpm|exec_raw")

    def test_every_binding_is_named_for_future_help_and_runtime_accounting(self):
        self.assertGreaterEqual(len(self.lines), 60)
        for line in self.lines:
            self.assertIn("description = ", line)


if __name__ == "__main__":
    unittest.main()
