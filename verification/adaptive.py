import json
from pathlib import Path
import subprocess
import tempfile

exe = Path(__file__).resolve().parents[1] / 'target/release/eclipse'
with tempfile.TemporaryDirectory() as temp:
    root = Path(temp).resolve()
    env = dict(HOME=str(root), CFFIXED_USER_HOME=str(root), PATH='/usr/bin:/bin', USER='fixture')
    def run(flag, body=b''):
        return subprocess.run([exe, flag], cwd=root, env=env, input=body,
                              capture_output=True, timeout=6)

    assert b'non initialis' in run('--security-center').stdout
    assert run('--monitor-tick').returncode == 0
    for op in ('authorize-memory', 'read', 'configure', 'approve', 'restore', 'install', 'decision', 'scan-decision', 'recalibrate', 'audit',
               'report-open', 'report-export', 'reset', 'undo', 'revoke', 'recover-memory'):
        data = json.dumps(dict(schema=1, op=op, asset='mac', note='TEST_SECRET_STRING')).encode()
        response = run('--adaptive', data)
        assert response.returncode != 0 or set(json.loads(response.stdout)) == {'error'}, op
        assert b'TEST_SECRET_STRING' not in response.stdout + response.stderr
    for bad in (b'X'*16385, b'EAP1'+bytes(32)+b'{"schema":1,"op":"channel"}'):
        assert run('--adaptive', bad).returncode != 0
    assert not list(root.rglob('*.eclipsereport'))
    assert not list(root.rglob('*.plist'))
    assert not list(root.rglob('*.sealed'))
    print('Accès externes refusés, supervision inactive, aucune création de rapport ou de service.')
