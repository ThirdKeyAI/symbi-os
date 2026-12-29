# Welcome to Symbi OS

**Highly experimental. Use disposable test data.**

This guide opens in Glum, the terminal Markdown reader. Press `q` to close it.
To read your own file, open Kitty and run:

```sh
glum -- ~/Documents/note.md
```

## Your desktop

| Shortcut | Application |
| --- | --- |
| Super + Return | Kitty terminal |
| Super + Space | Application launcher |
| Super + Alt + Space | Desktop menu |
| Super + Shift + F | Yazi file manager |
| Super + Shift + N | Neovim editor |
| Super + Shift + B | Trivalent browser |
| Super + Ctrl + L | Lock screen |
| Super + K | Keyboard shortcut help |
| Super + Shift + K | Beginner shortcut help |
| Super + C / V / X | Copy / paste / cut in the active application |

Tokyo Night is the first-login theme. Your later configuration changes are
preserved. MPlayer, mpv, terminal tools and Nerd Fonts are included in the image.

Universal copy and paste use Ctrl+Insert and Shift+Insert, matching Ombuntu.
In Kitty, select text first, then use Super+C; Super+V pastes the clipboard.
Super+X sends Ctrl+X where the application supports cutting. The clipboard
history picker and screenshot/recording shortcuts are still pending.

Kitty uses JetBrainsMono Nerd Font at 9 points, Tokyo Night colors and the
existing Shift+Enter encodings. The Bash profile adds a colored directory
prompt, Nerd Font folder glyph, icon-enabled `ls`, `..`, `t`, `n`, zoxide
navigation and `ff` file previews. Up/Down search history; Tab/Shift+Tab cycle
completion. These defaults use packaged tools; Starship and mise are not yet
included. Customize `~/.config/bash/symbi.bash` or your own `.bashrc`; an existing
`.inputrc` or `INPUTRC` takes precedence. Existing Kitty, tmux and shell configs
are preserved on subsequent logins.

Tolaria is deferred from this preview while its native Git tests are fixed.
Use Neovim and Git for disposable Markdown notes. Its existing notes shortcut
is reserved for a later image; it does not launch an application here.

Tootles opens with demo content. Real-account use is not enabled in the default
launcher while credential storage is being qualified.

## Testing in a VM

Click the QEMU window and press Ctrl + Alt + G to grab or release input. A host
compositor can intercept shortcuts; the optional host passthrough configuration
is separate from guest settings.

The hosted disposable preview is tested offline. A local test launcher can add
outbound NAT networking. Its `ujust update-system`
command explains how to replace the preview with a newer image. Signed updates,
rollback, native isolation and OS security qualification remain unfinished.

The preview account has no usable password. Its lock-screen shortcut displays a
notice instead of locking you out. Normal installed user accounts use swaylock.
