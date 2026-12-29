#!/usr/bin/python3
"""Resolve the small set of commands exposed by the default desktop."""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import stat
import subprocess
import sys
from typing import Callable, Sequence


WALKER_COMMAND = ("/usr/bin/walker",)
TERMINAL_CANDIDATES = ("/usr/bin/kitty", "/usr/bin/foot")
APP_ACTIONS = {
    "Browser": ("browser", "/usr/bin/trivalent"),
    "Files (Yazi)": ("files", "/usr/bin/yazi"),
    "Notes (Tolaria)": ("notes", "/usr/bin/tolaria"),
    "Markdown (Glum)": ("markdown", "/usr/bin/glum"),
    "Social (Tootles preview)": ("social", "/usr/bin/tootles"),
    "Editor": ("editor", "/usr/bin/nvim"),
    "Tmux": ("tmux", "/usr/bin/tmux"),
    "Lock screen": ("lock", "/usr/bin/swaylock"),
}
MAIN_ACTIONS = ("Applications", "Terminal", *APP_ACTIONS, "Keybindings", "System")
SYSTEM_COMMANDS = {
    "Suspend": ("/usr/bin/systemctl", "suspend"),
    "Restart": ("/usr/bin/systemctl", "reboot"),
    "Power off": ("/usr/bin/systemctl", "poweroff"),
}
HELP_ROWS = (
    ("SUPER + SPACE", "Application launcher"),
    ("SUPER + ALT + SPACE", "Main desktop menu"),
    ("SUPER + Return", "Terminal (Kitty; Foot if absent)"),
    ("SUPER + ALT + Return", "Tmux terminal"),
    ("SUPER + SHIFT + F", "File manager (Yazi)"),
    ("SUPER + SHIFT + N", "Editor (Neovim)"),
    ("SUPER + SHIFT + O", "Notes (Tolaria)"),
    ("SUPER + SHIFT + Return", "Browser (Trivalent)"),
    ("SUPER + SHIFT + B", "Browser (Trivalent)"),
    ("SUPER + CTRL + L", "Lock screen (swaylock)"),
    ("SUPER + Escape", "System menu"),
    ("SUPER + K", "Keybinding help"),
    ("SUPER + SHIFT + K", "Beginner keybinding help"),
    ("SUPER + C", "Universal copy"),
    ("SUPER + V", "Universal paste"),
    ("SUPER + X", "Universal cut"),
    ("SUPER + W", "Close window"),
    ("SUPER + T", "Toggle window floating"),
    ("SUPER + F", "Full screen"),
    ("SUPER + TAB", "Next workspace"),
    ("SUPER + SHIFT + TAB", "Previous workspace"),
    ("SUPER + CTRL + TAB", "Former workspace"),
)
HELP_OPTIONS = tuple(f"{chord}  {description}" for chord, description in HELP_ROWS)
PREVIEW_CONFIG_SHA256 = "2ba6765ccad1d4d78305578cb37407e639b33015cc2e3679d4fd265fc325cd2e"


def is_preview_session() -> bool:
    """Recognize the existing disposable autologin fixture for a UI notice."""
    try:
        fd = os.open("/etc/sddm.conf.d/90-symbi-desktop-preview.conf",
                     os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(stream.fileno())
            return (stat.S_ISREG(info.st_mode) and info.st_uid == 0
                    and not info.st_mode & 0o022 and 0 < info.st_size <= 1024
                    and hashlib.sha256(stream.read(1025)).hexdigest() == PREVIEW_CONFIG_SHA256)
    except OSError:
        return False


def is_executable(path: str) -> bool:
    candidate = Path(path)
    return candidate.is_file() and os.access(candidate, os.X_OK)


def terminal_command(executable: Callable[[str], bool] = is_executable) -> tuple[str, ...]:
    for candidate in TERMINAL_CANDIDATES:
        if executable(candidate):
            return (candidate,)
    raise RuntimeError("no supported terminal is installed")


def select(title: str, options: Sequence[str]) -> str | None:
    completed = subprocess.run(
        [*WALKER_COMMAND, "--dmenu", "--width", "420", "--minheight", "1",
         "--maxheight", "420", "-p", title],
        input="\n".join(options) + "\n",
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
        check=False,
    )
    if completed.returncode != 0:
        return None
    choice = completed.stdout.rstrip("\n")
    return choice if choice in options else None


def resolve(
    action: str,
    chooser: Callable[[str, Sequence[str]], str | None] = select,
    executable: Callable[[str], bool] = is_executable,
    preview: Callable[[], bool] = is_preview_session,
) -> tuple[str, ...] | None:
    if action == "terminal":
        return terminal_command(executable)
    for _, (app_action, binary) in APP_ACTIONS.items():
        if action == app_action:
            if not executable(binary):
                raise RuntimeError("the selected application is not installed")
            if action == "notes":
                return (binary,)
            if action == "browser":
                return (binary, "--new-window", "about:blank")
            if action == "lock":
                if preview():
                    return (*terminal_command(executable), "--hold", "-e", "/usr/bin/printf", "%s\n",
                            "Screen locking is unavailable for this disposable preview's password-locked account. "
                            "Close this window to return to the desktop.")
                return (binary, "--color", "1a1b26")
            extra = ("new-session", "-A", "-s", "main") if action == "tmux" else ()
            return (*terminal_command(executable), "-e", binary, *extra)
    if action == "menu":
        available = tuple(label for label in MAIN_ACTIONS
                          if label not in APP_ACTIONS or executable(APP_ACTIONS[label][1]))
        choice = chooser("Menu", available)
        if choice in APP_ACTIONS and choice in available:
            return resolve(APP_ACTIONS[choice][0], chooser, executable, preview)
        if choice == "Applications":
            return WALKER_COMMAND
        if choice == "Terminal":
            return terminal_command(executable)
        if choice == "Keybindings":
            action = "keybindings"
        elif choice == "System":
            action = "system"
        else:
            return None
    if action == "keybindings":
        chooser("Keybindings", HELP_OPTIONS)
        return None
    if action == "system":
        return SYSTEM_COMMANDS.get(chooser("System", tuple(SYSTEM_COMMANDS)))
    raise ValueError("unknown desktop command")


def main(arguments: Sequence[str] | None = None) -> int:
    arguments = tuple(sys.argv[1:] if arguments is None else arguments)
    document = None
    if len(arguments) == 2 and arguments[0] == "markdown":
        document = arguments[1]
        arguments = arguments[:1]
    allowed = {"terminal", "menu", "system", "keybindings"} | {row[0] for row in APP_ACTIONS.values()}
    if len(arguments) != 1 or arguments[0] not in allowed:
        print("usage: symbi-desktop-commands.py " + "|".join(sorted(allowed)), file=sys.stderr)
        return 2
    try:
        command = resolve(arguments[0])
        if command is not None:
            if command[-1] == "/usr/bin/glum" and document is None:
                document = "/usr/share/doc/symbi-os/desktop.md"
            if document is not None:
                command = (*command, "--", document)
            os.execv(command[0], list(command))
    except (OSError, RuntimeError, ValueError) as error:
        print(f"desktop command failed: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
