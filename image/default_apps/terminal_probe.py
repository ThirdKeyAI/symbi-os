"""Exercise one installed terminal UI with fixture text and a bounded private PTY."""
import errno
import fcntl
import json
import os
from pathlib import Path
import pty
import re
import select
import signal
import struct
import subprocess
import sys
import termios
import time

CSI = re.compile(rb"\x1b\[[0-?]*[ -/]*[@-~]")


def probe(argv, marker, *, timeout=20, maximum=256 * 1024):
    child, master = pty.fork()
    if child == 0:
        os.environ["TERM"] = "xterm-256color"
        os.execv(argv[0], argv)
    buffer = bytearray()
    rendered = False
    status = None
    start = time.monotonic()
    quit_sent = False
    try:
        fcntl.ioctl(master, termios.TIOCSWINSZ, struct.pack("HHHH", 28, 100, 0, 0))
        while time.monotonic() - start < timeout:
            if select.select([master], [], [], 0.05)[0]:
                try:
                    block = os.read(master, 4096)
                except OSError as error:
                    if error.errno != errno.EIO: raise
                    block = b""
                buffer.extend(block)
                if len(buffer) > maximum:
                    raise ValueError("Terminal output exceeds its bound")
                rendered = rendered or marker in CSI.sub(b"", buffer)
            if rendered and not quit_sent:
                os.write(master, b"q")
                quit_sent = True
            done, observed = os.waitpid(child, os.WNOHANG)
            if done:
                status = observed
                break
        return {"passed": rendered and status is not None and os.waitstatus_to_exitcode(status) == 0,
                "fixture_rendered": rendered, "quit_sent": quit_sent,
                "exit_code": None if status is None else os.waitstatus_to_exitcode(status),
                "output_bytes": len(buffer), "timed_out": status is None}
    finally:
        if status is None:
            # The direct child remains unreaped, so its PID cannot be reused.
            try: os.killpg(child, signal.SIGKILL)
            except ProcessLookupError: pass
            os.waitpid(child, 0)
        os.close(master)


def main():
    if len(sys.argv) != 2 or sys.argv[1] not in ("yazi", "glum") or Path.cwd() != Path("/output"):
        raise SystemExit("Use the unprivileged installed-image terminal probe")
    name = sys.argv[1]
    subprocess.run(["/usr/libexec/symbi-seed-config"], check=True, timeout=10,
                   stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL)
    fixture = Path("/output/symbi-smoke.md")
    with fixture.open("x") as stream:
        stream.write("# Symbi desktop check\n\nLocal Markdown fixture.\n")
    if name == "yazi":
        command = ["/usr/bin/yazi", "--cwd-file", "/output/yazi.cwd", "/output"]
        marker = b"symbi-smoke.md"
    else:
        command = ["/usr/bin/glum", str(fixture)]
        marker = b"Symbi desktop check"
    result = probe(command, marker)
    if name == "yazi":
        cwd = Path("/output/yazi.cwd")
        result["cwd_preserved"] = (cwd.is_file() and not cwd.is_symlink()
                                   and cwd.stat().st_size < 4096 and cwd.read_text().strip() == "/output")
        result["passed"] = result["passed"] and result["cwd_preserved"]
    print(json.dumps({"application": name, "os_qualified": False, **result}))
    raise SystemExit(0 if result["passed"] else 1)


if __name__ == "__main__": main()
