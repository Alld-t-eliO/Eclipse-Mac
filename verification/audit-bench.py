from concurrent.futures import ThreadPoolExecutor
import hashlib
import hmac
import json
import os
from pathlib import Path
import statistics
import subprocess
import sys
import tempfile
import time

with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp).resolve()
    directory = root / ".local/state/eclipse"
    directory.mkdir(parents=True)
    key = os.urandom(32)
    previous = "0" * 64
    (directory / "audit.key").write_bytes(key)
    (directory / "audit.key").chmod(0o600)
    (directory / "audit.anchor").write_text(previous)
    (directory / "audit.jsonl.lock").touch()
    for segment in range(4, -1, -1):
        suffix = f".{segment}" if segment else ""
        with (directory / ("audit.jsonl" + suffix)).open("w") as log:
            for index in range(2000):
                event = "oldest-marker" if segment == 4 and index == 0 else "sample"
                row = dict(timestamp="2026-01-01", event=event, success=True,
                           details=dict(profile="demo", index=index), prev=previous)
                previous = hmac.new(key, json.dumps(row, sort_keys=True).encode(), hashlib.sha256).hexdigest()
                row["mac"] = previous
                print(json.dumps(row), file=log)
    (directory / "audit.head").write_text(previous)
    for option in ("--verify-audit", "--history", "--search"):
        for binary in sys.argv[1:] or ["target/release/eclipse"]:
            times, peaks = [], []
            for _ in range(7):
                with tempfile.TemporaryFile() as output, tempfile.TemporaryFile() as inp:
                    inp.write(b"sample\n0\n")
                    inp.seek(0)
                    start = time.perf_counter()
                    pid = os.posix_spawn(binary, [binary, option], {"HOME": str(root)},
                                         file_actions=[(os.POSIX_SPAWN_DUP2, output.fileno(), 1), (os.POSIX_SPAWN_DUP2, inp.fileno(), 0)])
                    _, status, usage = os.wait4(pid, 0)
                    times.append((time.perf_counter() - start) * 1000)
                    output.seek(0)
                    data = output.read()
                    assert status == 0
                    if option == "--search":
                        assert data.count(b"sample") >= 40 and data.count(b"Journal ") == 40
                    else:
                        assert b"10000" in data
                    if option == "--history":
                        assert data.count(b"sample") == 200
                    peaks.append(usage.ru_maxrss * (1 if sys.platform == "darwin" else 1024))
            print(binary, option, round(statistics.median(times), 2), "ms",
                  round(statistics.median(peaks) / 1048576, 2), "MiB RSS")

    env = {"HOME": str(root), "ECLIPSE_LINE_INPUT": "1", "NO_COLOR": "1"}
    def read_history(index):
        result = subprocess.run([binary, "--history"], env=env, capture_output=True,
                                timeout=30, check=True)
        assert result.stdout.count(b"sample") == 200 and b"10000" in result.stdout
        return result.stdout

    with ThreadPoolExecutor(max_workers=4) as pool:
        assert len(set(pool.map(read_history, range(16)))) == 1

    if os.getenv("ECLIPSE_SOAK") == "1":
        start = time.monotonic()
        result = subprocess.run([binary, "--search"], env=env, check=True, timeout=300,
                                input=b"sample\n" + b"/\nsample\n" * 999 + b"0\n",
                                capture_output=True)
        assert result.stdout.count(b"Journal ") == 40000
        assert result.stdout.count(b"RECHERCHE GLOBALE") == 1000
        print("1000 searches, 10 million events verified in", round(time.monotonic()-start, 1), "s")

    result = subprocess.run([binary, "--journal"], env=env, check=True, timeout=30,
                            input=b"/\noldest-marker\ne\n\n0\n", capture_output=True)
    exports = root / "Library/Application Support/Eclipse/exports"
    files = list(exports.glob("journal-*.txt"))
    assert len(files) == 1
    rows = files[0].read_text().splitlines()
    assert len(rows) == 1 and "oldest-marker" in rows[0]

    print("Oldest event found and exported. 16 consistent reads with 4 workers.")
