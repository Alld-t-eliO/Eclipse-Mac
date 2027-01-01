import json
import os
from pathlib import Path
import subprocess
import tempfile

exe = Path(__file__).resolve().parents[1] / "target/release/eclipse"
with tempfile.TemporaryDirectory() as temp:
    home = Path(temp).resolve()
    env = dict(HOME=str(home), PATH="/usr/bin:/bin", USER="test",
               ECLIPSE_LINE_INPUT="1", NO_COLOR="1")
    app = home / "Library/Application Support/Eclipse"

    def run(*args, keys=""):
        return subprocess.check_output([exe, *args], env=env, input=keys, text=True, timeout=20)

    def read():
        return json.loads(run("--signature"))

    initial = read()
    for name, fields in dict(system=["metrics","free"], profiles=["servers","docker"], servers=["servers","monitor"],
                             copies=["copies"], activity=["activity"], security=["security"]).items():
        part = json.loads(run("--signature-section", name))
        assert part["schema"] == 1 and part["section"] == name
        assert set(part["data"]) == set(fields)
        for field in set(fields) - {"free", "metrics"}:
            assert part["data"][field] == initial[field]
    assert len(initial["metrics"]) == 3 and not initial["history"]
    assert initial["activity"]["error"] and initial["security"]["error"]
    assert not initial["copies"]["items"] and not initial["servers"]["items"]
    assert not app.exists()
    run("--settings", keys="1\n2\n0\n")
    assert read()["settings"]["theme"] == "72FF82 58BE95 B9FFDF"
    run("--signature-theme", "00E5FF 0091B4 D246FF")
    assert "00E5FF" in run("--signature")
    assert "4 events" in run("--verify-audit")
    infra = app / "infrastructure"
    infra.mkdir()
    (infra / "profiles.json").write_text(json.dumps([dict(
        name="demo", user="privateuser", host="example.org",
        port=22, identity="/tmp/private-identity")]))
    result = read()
    assert result["servers"]["items"][0]["status"] == "Non vérifié"
    assert result["activity"]["items"][0]["context"] == ["Origine · interactive"]
    report = app / "security-reports"
    report.mkdir(mode=0o700)
    entries = [dict(id="mac.network.enabled."+str(i),title="network",level="WARNING",
                    detail="demo 42 user 3u IPv4 0x0 0t0 TCP *:8080 (LISTEN)",
                    remediation="check",private="secret-marker") for i in range(130)]
    path = report / "example.json"
    path.write_text(json.dumps(dict(created_at="2000-01-01T00:00:00Z",findings=entries)))
    path.chmod(0o600)
    findings = read()["security"]["items"]
    assert findings[0]["diagnostic"]["source"] and result["activity"]["items"][0]["diagnostic"]["source"]
    assert len(findings)==130 and "secret-marker" not in str(findings)
    assert len(set(f["revision"] for f in findings))==130 and "8080" in findings[0]["evidence"]
    path.write_text(json.dumps(dict(created_at="2001-01-01T00:00:00Z",findings=entries)))
    assert "Rapport modifié" in run("--inspect","process",findings[0]["revision"],"","")
    assert "Profil modifié" in run("--inspect","docker","demo","stale","list","","")
    assert "interdite" in run("--inspect","docker","demo",result["servers"]["items"][0]["revision"],"list","","")
    assert "privateuser" not in str(result) and "private-identity" not in str(result)
    (infra / "profiles.json").write_text("{")
    assert read()["servers"]["error"]
    (app / "metrics").mkdir()
    (app / "metrics/mac.json").write_text(json.dumps([dict(cpu=101, ram=50)]*80))
    assert read()["history"] == [[None, 50, None]]*30
    print("Signature · contrat JSON, profils, préférences et historique vérifiés")
