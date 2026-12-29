"""Portable, private preference imports and failure recovery in a disposable HOME."""
import json
import os
from pathlib import Path
import subprocess
import tempfile

binary = Path(__file__).resolve().parents[1] / "target/release/eclipse"

with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp).resolve()
    app = root / "Library/Application Support/Eclipse"
    app.mkdir(parents=True)
    env = dict(HOME=str(root), PATH="/usr/bin:/bin", NO_COLOR="1", ECLIPSE_LINE_INPUT="1")
    legacy = dict(theme="112233 556677 8899AA", panels="413", layout="2")
    for key, value in legacy.items():
        (app / f"{key}.json").write_text(json.dumps(value))
    config = app / "preferences.json"
    exports = app / "exports"

    def run(data, *args):
        return subprocess.run([binary, *args], env=env, input=data, text=True,
                              capture_output=True, timeout=12, check=True).stdout

    run("e\n\n0\n", "--settings")
    saved, = exports.glob("preferences-*.json")
    assert not config.exists()
    assert saved.stat().st_mode & 0o077 == 0
    base = dict(version=1, **legacy, shortcuts={})
    assert json.loads(saved.read_text()) == base
    run("2\na\nj\n0\n", "--settings")
    custom = dict(base, shortcuts={"a": "j"})
    assert json.loads(config.read_text()) == custom
    initial = config.read_bytes()
    bad = root / "bad.json"
    for payload in [b"{", b"x" * 8193, b"z" * 4200000,
                    json.dumps(dict(base, shortcuts={"0": "j"})).encode(),
                    json.dumps(dict(base, panels="11")).encode(),
                    json.dumps(dict(base, version=2)).encode(),
                    json.dumps(dict(base, command="not-allowed")).encode()]:
        bad.write_bytes(payload)
        run(f"i\n{bad}\n\n0\n", "--settings")
        assert config.read_bytes() == initial
    linked = root / "link.json"
    linked.symlink_to(saved)
    run(f"i\n{linked}\n\n0\n", "--settings")
    assert config.read_bytes() == initial
    # Close stdin before confirmation. No partial import should be published.
    run(f"i\n{saved}\n", "--settings")
    assert config.read_bytes() == initial
    run(f"i\n{saved}\nIMPORT\n\n0\n", "--settings")
    assert json.loads(config.read_text()) == base
    assert any(json.loads(p.read_text()) == custom for p in exports.glob("preferences-*.json"))
    config.write_bytes(b'{"truncated":')
    run(f"i\n{saved}\nIMPORT\n\n0\n", "--settings")
    assert json.loads(config.read_text()) == base
    archived, = exports.glob("unreadable-*.json")
    assert archived.read_bytes() == b'{"truncated":'
    assert all(json.loads((app / f"{k}.json").read_text()) == v for k, v in legacy.items())
    # Corrupted independent stores must not suppress healthy search results.
    (app / "infrastructure").mkdir()
    (app / "infrastructure/profiles.json").write_text("[")
    (root / "fixture-one.txt").write_text("local preview")
    out = run("fixture-one\n1\n\n", "--search")
    assert "local preview" in out and "Machines ·" in out

print("Legacy preferences, export, interrupted and invalid imports, recovery and search passed")
