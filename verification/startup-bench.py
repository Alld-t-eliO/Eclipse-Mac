import fcntl
import json
import os
from pathlib import Path
import pty
import select
import statistics
import struct
import subprocess
import sys
import tempfile
import termios
import time


def measure(binary, env):
    master, slave = pty.openpty()
    fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 32, 110, 0, 0))
    start = time.monotonic()
    proc = subprocess.Popen([binary], stdin=slave, stdout=slave, stderr=slave, env=env)
    try:
        data = bytearray()
        while b"ACCUEIL" not in data:
            if time.monotonic() - start > 8 or not select.select([master], [], [], 8)[0]:
                raise TimeoutError(data[-200:])
            data.extend(os.read(master, 16384))
        elapsed = (time.monotonic() - start) * 1000
        os.write(master, b"0")
        while proc.poll() is None:
            if time.monotonic() - start > 10:
                raise TimeoutError("exit")
            if select.select([master], [], [], .01)[0]:
                os.read(master, 16384)
        assert proc.returncode == 0
        return elapsed
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
        os.close(master)
        os.close(slave)


with tempfile.TemporaryDirectory() as home:
    home = os.path.realpath(home)
    app = Path(home) / "Library/Application Support/Eclipse"
    app.mkdir(parents=True)
    (app / "notifications-history.json").write_text(json.dumps([
        dict(at="2026-01-01", priority="INFO", message="Demo " * 25)
        for _ in range(200)]))
    for mode in ("default", "no-animation"):
        env = dict(HOME=home, TERM="xterm-256color", PATH="/usr/bin:/bin")
        if mode == "no-animation":
            env["ECLIPSE_NO_ANIMATION"] = "1"
        for binary in sys.argv[1:] or ["target/release/eclipse"]:
            times = [measure(binary, env) for _ in range(7)]
            print(binary, mode, round(statistics.median(times), 2), "ms")
