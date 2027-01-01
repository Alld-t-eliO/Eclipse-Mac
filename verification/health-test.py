import json
from pathlib import Path
import subprocess
import tempfile

binary = Path(__file__).resolve().parents[1] / "target/release/eclipse"
marker = "PRIVATE-NAME-782"
with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp).resolve()
    app = root / "Library/Application Support/Eclipse"
    env = dict(HOME=str(root), USER=marker, ECLIPSE_LINE_INPUT="1", NO_COLOR="1",
               PATH="/usr/bin:/bin", ECLIPSE_AUTOMATION_HOME=str(root / "jobs"))

    def run(option, data=""):
        return subprocess.run([binary, option], env=env, input=data, capture_output=True,
                              text=True, timeout=30, check=True).stdout

    def put(path, data):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(data))

    assert "donnée indisponible" in run("--health", "0\n")
    assert not app.exists()
    run("--settings", "p\ns\nTravail\n0\n0\n")
    run("--settings", "1\n7\n0\n")
    settings = app / "preferences.json"
    changed = json.loads(settings.read_text())
    assert changed["theme"].startswith("FFB545")
    run("--settings", "p\n1\na\nAPPLY\n\n0\n0\n")
    assert json.loads(settings.read_text())["theme"].startswith("00E5FF")
    assert any(json.loads(p.read_text()) == changed for p in (app / "exports").glob("preferences-*"))
    run("--settings", "p\n1\nd\nREMOVE\n0\n0\n")
    assert json.loads((app / "ui-profiles.json").read_text()) == {}
    journal = run("--journal", "u\na\n\n0\n")
    assert "ACTIONS UTILISATEUR" in journal and "ui-profile-apply" in journal
    put(app / "metrics/mac.json", [dict(cpu=23, ram=marker, disk=71, at=marker, alert=True)])
    put(app / "security-reports/report.json", dict(findings=[dict(level="WARNING", detail=marker)]))
    put(root / "jobs/jobs.json", [dict(name=marker, last_returncode=1)])
    (app / "recovery" / ("snapshot-" + marker)).mkdir(parents=True)
    report = Path(run("--support-report").strip())
    assert report.parent == app / "exports" and report.stat().st_mode & 0o077 == 0
    data = report.read_text()
    assert marker not in data and str(root) not in data and "Travail" not in data
    obj = json.loads(data)
    assert obj["ram_percent"] is None and obj["cpu_percent"] == 23
    assert obj["local_snapshot_count"] == obj["failed_jobs"] == obj["last_scan_alerts"] == 1
    assert obj["audit_status"] == "vérifié"
    run("--verify-audit")
    head = root / ".local/state/eclipse/audit.head"
    head.write_text("invalid")
    assert "ui-profile-apply" not in run("--search", "ui-profile-apply\n0\n").split("résultats ·")[-1]
    diagnostic = json.loads(Path(run("--support-report").strip()).read_text())
    assert diagnostic["audit_status"] == "vérification impossible"
    assert head.read_text() == "invalid"
print("Profile lifecycle, audit filtering, redaction and damaged journal passed")
