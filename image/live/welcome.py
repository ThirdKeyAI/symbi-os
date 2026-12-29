#!/usr/bin/python3
"""Small human-facing live desktop welcome; no privileged operations here."""
import subprocess
import sys
from pathlib import Path
from PyQt6.QtWidgets import QApplication, QLabel, QPushButton, QVBoxLayout, QWidget


if "rd.live.image" not in Path("/proc/cmdline").read_text().split():
    raise SystemExit(0)
app = QApplication(sys.argv)
window = QWidget()
window.setWindowTitle("Welcome to Symbi OS")
window.resize(540, 380)
window.setStyleSheet("""
QWidget { background: #1a1b26; color: #c0caf5; font-size: 15px; }
QPushButton { background: #292e42; border: 1px solid #414868; border-radius: 7px;
              padding: 12px; text-align: left; }
QPushButton:hover { border-color: #7aa2f7; background: #343b58; }
""")
layout = QVBoxLayout(window)
layout.setContentsMargins(28, 24, 28, 24)
layout.setSpacing(12)
title = QLabel("Symbi OS")
title.setStyleSheet("font-size: 30px; color: #7dcfff; font-weight: bold")
layout.addWidget(title)
text = QLabel("HIGHLY EXPERIMENTAL\n\nTry the desktop with networking. Your internal disks are not installed to automatically.\n\nChanges are temporary unless you save files to unlocked persistent storage.")
text.setWordWrap(True)
layout.addWidget(text)
for label, command in (
    ("Unlock persistent storage", ["kitty", "--hold", "/usr/libexec/symbi-persistence", "unlock"]),
    ("Install Symbi OS…", ["/usr/libexec/symbi-live-installer"]),
):
    button = QPushButton(label)
    button.clicked.connect(lambda checked=False, argv=command: subprocess.Popen(argv, start_new_session=True))
    layout.addWidget(button)
button = QPushButton("Continue trying the desktop")
button.clicked.connect(window.close)
layout.addWidget(button)
footer = QLabel("Built on Fedora and secureblue • Updates require newer Symbi OS media")
footer.setWordWrap(True)
footer.setStyleSheet("font-size: 11px; color: #9aa5ce")
layout.addWidget(footer)
window.show()
raise SystemExit(app.exec())
