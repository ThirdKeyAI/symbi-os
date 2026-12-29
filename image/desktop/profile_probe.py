"""Check the installed first-login profile, rather than just payload presence."""
import json
import os
from pathlib import Path
import shutil
import subprocess


def run(argv, timeout=15):
    result = subprocess.run(argv, capture_output=True, text=True, timeout=timeout,
                            stdin=subprocess.DEVNULL, check=True)
    if len(result.stdout) + len(result.stderr) > 64 * 1024:
        raise ValueError("Desktop profile probe exceeded its output bound")
    return result.stdout


def main():
    home = Path("/output")
    if (os.geteuid() == 0 or Path.cwd() != home or os.environ.get("HOME") != str(home)
            or not Path("/run/.containerenv").exists()):
        raise SystemExit("Use the unprivileged installed-image probe container")
    # useradd copies the base skeleton before the desktop seeds its defaults.
    # Testing an empty HOME alone can miss a conflicting inherited config.
    shutil.copytree("/etc/skel", home, dirs_exist_ok=True, symlinks=True)
    os.environ["XDG_CONFIG_HOME"] = str(home / ".config")
    # The container has no PTY. Model the terminal Kitty supplies instead of
    # Bash's implicit TERM=dumb, for which the prompt deliberately stays plain.
    os.environ["TERM"] = "xterm-kitty"
    run(["/usr/libexec/symbi-seed-config"])
    config = home / ".config"
    defaults = Path("/usr/share/symbiont/defaults")
    required = ("kitty/kitty.conf", "foot/foot.ini", "tmux/tmux.conf",
                "hypr/hyprland.lua", "hypr/bindings.lua", "hypr/input.lua",
                "hypr/appearance.lua", "walker/config.toml", "xdg-terminals.list",
                "bash/symbi.bash", "readline/inputrc")
    for name in required:
        path = config / name
        if path.is_symlink() or path.read_bytes() != (defaults / name).read_bytes():
            raise ValueError("First-login default is shadowed: " + name)
    # Kitty's own config parser must recognize the activated font/theme settings.
    script = '''import json, os
from kitty.config import load_config
bad = []
opts = load_config(os.path.join(os.environ['XDG_CONFIG_HOME'], 'kitty/kitty.conf'), accumulate_bad_lines=bad)
print(json.dumps({'errors': len(bad), 'font': opts.font_family.as_setting,
                  'size': opts.font_size, 'remote_control': opts.allow_remote_control,
                  'update_interval': opts.update_check_interval}))
'''
    kitty = json.loads(run(["/usr/bin/kitty", "+runpy", script]))
    if kitty != {"errors": 0, "font": "JetBrainsMono Nerd Font", "size": 9.0,
                  "remote_control": "no", "update_interval": 0.0}:
        raise ValueError("Kitty did not load the reviewed font and terminal profile")
    family = run(["/usr/bin/fc-match", "--format=%{family}", kitty["font"]])
    if "JetBrainsMono Nerd Font" not in family.split(","):
        raise ValueError("Fontconfig substituted the requested Nerd Font")
    font_file = run(["/usr/bin/fc-match", "--format=%{file}", kitty["font"]])
    charset = run(["/usr/bin/fc-query", "--format=%{charset}", font_file])
    ranges = [tuple(int(part, 16) for part in word.split("-")) for word in charset.split()]
    if not any(bounds[0] <= 0xf07b <= bounds[-1] for bounds in ranges):
        raise ValueError("The selected font lacks the prompt's Nerd Font folder glyph")
    for mode in ("-ic", "-lic"):
        shell = run(["/usr/bin/bash", mode,
                     'printf "SYMBI_PROMPT=%s\\n" "$PS1"; alias ..; alias t; '
                     'bind -q history-search-backward; bind -q menu-complete'])
        missing = [marker for marker in ("SYMBI_PROMPT=", "", "❯", "cd ..", "tmux", r"\e[A", r"\C-i")
                   if marker not in shell]
        if missing:
            raise ValueError(f"Bash {mode} profile missing markers: {missing!r}")
    # A shell-looking filename remains literal data throughout the preview path.
    fixture = home / "$(touch should-not-exist); -notes.txt"
    fixture.write_text("Symbi literal filename preview\n")
    preview = run(["/usr/bin/bash", "/usr/libexec/symbi-fzf-preview", str(fixture)])
    if "Symbi literal filename preview" not in preview or (home / "should-not-exist").exists():
        raise ValueError("File preview did not preserve the literal filename")
    # Seed-on-login must still preserve subsequent human customization.
    target = config / "kitty/kitty.conf"
    custom = target.read_bytes() + b"\n# user setting\nfont_size 12\n"
    target.write_bytes(custom)
    run(["/usr/libexec/symbi-seed-config"])
    if target.read_bytes() != custom:
        raise ValueError("Repeated desktop setup overwrote user customization")
    print(json.dumps({"passed": True, "files_checked": len(required), "kitty": kitty,
                      "nerd_font_matched": True, "prompt_glyph_present": True,
                      "login_and_nonlogin_shells": True, "user_edits_preserved": True,
                      "desktop_interaction_tested": False, "os_qualified": False}))


if __name__ == "__main__":
    main()
