"""Simulate stopped journal writes without touching the user's journal."""
import json
from pathlib import Path
import subprocess
import tempfile

binary = Path(__file__).resolve().parents[1] / "target/release/eclipse"

with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp).resolve()
    directory = root / ".local/state/eclipse"
    log = directory / "audit.jsonl"
    head = directory / "audit.head"
    marker = directory / "audit.pending"

    def run(flag, answer="", ok=True):
        result = subprocess.run([binary, flag], cwd=root,
                                env=dict(HOME=str(root), PATH="/usr/bin:/bin"),
                                input=answer+"\n", capture_output=True, text=True, timeout=15)
        assert (result.returncode == 0) == ok, (flag, result.stdout, result.stderr)

    run("--recover-audit")
    assert not marker.exists()
    run("--restore-test")
    run("--restore-test")
    run("--verify-audit")
    data = log.read_bytes()
    last = data.splitlines(keepends=True)[-1]
    previous = json.loads(last)["prev"].encode()
    current = head.read_bytes()
    assert previous != current and not marker.exists()
    marker.write_bytes(last)
    run("--recover-audit", "RECOVER")
    assert marker.read_bytes() == last and head.read_bytes() == current
    head.write_bytes(previous)
    run("--verify-audit", ok=False)
    for content, pending, answer in [
        (data, last, "NO"),
        (data, last[:-2], "RECOVER"),
        (data[:-2], last, "RECOVER"),
        (b"!" + data[1:], last, "RECOVER"),
    ]:
        log.write_bytes(content)
        marker.write_bytes(pending)
        run("--recover-audit", answer, ok=False)
        assert head.read_bytes() == previous and log.read_bytes() == content
        assert marker.read_bytes() == pending and not list(directory.glob("recovery-*"))
    log.write_bytes(data)
    run("--recover-audit", "RECOVER")
    run("--verify-audit")
    assert log.read_bytes() == data and head.read_bytes() == current and not marker.exists()
    backup, = directory.glob("recovery-*")
    assert (backup / "audit.head").read_bytes() == previous
    assert (backup / "audit.pending").read_bytes() == last
    assert backup.stat().st_mode & 0o077 == 0
    run("--restore-test")
    run("--verify-audit")
print("Reprise explicite, sauvegarde et refus des écritures incohérentes validés")
