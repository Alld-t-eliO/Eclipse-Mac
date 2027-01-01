"""Operational checks using a disposable account tree, without an SSH client session."""
import fcntl
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile

engine = Path(__file__).resolve().parents[1] / 'target/release/eclipse'
with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp).resolve()
    env = dict(HOME=str(root), CFFIXED_USER_HOME=str(root), USER='fixture',
               TMPDIR=str(root), PATH='/usr/bin:/bin', ECLIPSE_INFRA_HOME=str(root),
               ECLIPSE_AUTOMATION_HOME=str(root))

    def run(*args):
        return subprocess.run([engine, *args], env=env, cwd=root, input='', text=True,
                              capture_output=True, timeout=8)

    profile = dict(name='fixture', host='demo.invalid', user='fixture', port=None,
                   role='backup', identity='', folder='/srv/test', tls='', kind='linux')
    tag = hashlib.sha256(json.dumps(profile, sort_keys=True).encode()).hexdigest()[:20]
    profile['role'] = 'monitor'
    (root/'profiles.json').write_text(json.dumps([profile]))
    reply = json.loads(run('--inspect','docker','fixture',tag,'list','','').stdout)
    assert 'Profil modifié' in reply['error'], reply
    current = hashlib.sha256(json.dumps(profile, sort_keys=True).encode()).hexdigest()[:20]
    reply = json.loads(run('--inspect','docker','fixture',current,'list','','').stdout)
    assert 'interdite pour ce rôle' in reply['error'], reply
    jobs = root/'jobs.json'
    jobs.write_text(json.dumps([
        dict(name=name, enabled=True, every='hour', command=['infra','backup','fixture','--revision',rev])
        for name,rev in [('revoked',tag),('insufficient',current)]
    ]))
    initial = jobs.read_bytes()
    with (root/'jobs.json.lock').open('xb') as lock:
        lockpath = Path(lock.name)
        lockpath.chmod(0o600)
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        assert run('--run-due').returncode != 0
        assert jobs.read_bytes() == initial
    assert run('--run-due').returncode != 0
    assert all(row['last_returncode'] != 0 for row in json.loads(jobs.read_text()))
    events = [json.loads(s) for s in (root/'.local/state/eclipse/audit.jsonl').read_text().splitlines()]
    assert not any(e['event'].startswith(('touch-id','infra-')) for e in events)
    assert sum(e['event']=='job' and not e['success'] for e in events) == 2
    assert run('--verify-audit').returncode == 0
    print('Contention, changement de rôle, refus Docker et tâches non interactives OK')
