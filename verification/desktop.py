"""Desktop protocol tests. Never use a real profile or initiate a connection."""
import json
import os
from pathlib import Path
import subprocess
import tempfile

exe = Path(__file__).resolve().parents[1] / 'target/release/eclipse'
with tempfile.TemporaryDirectory() as temp:
    root = Path(temp).resolve()
    env = dict(HOME=str(root), PATH='/usr/bin:/bin', USER='test', NO_COLOR='1')
    registry = root / 'Library/Application Support/Eclipse/infrastructure/profiles.json'
    registry.parent.mkdir(parents=True, mode=0o700)
    profile = dict(name='local-test', host='example.invalid', port=2345, role='monitor')
    registry.write_text(json.dumps([profile]))

    def run(*args, text=''):
        return subprocess.run([exe, *args], env=env, input=text, capture_output=True,
                              text=True, timeout=12, check=True).stdout

    def frames(*args, text='0\n'):
        raw = run('--desktop', *args, text=text)
        return [json.loads(row) for row in raw.split('\x1e')[1:]]

    def server():
        return json.loads(run('--signature'))['servers']['items'][0]

    run('--signature-theme', '00E5FF 0091B4 D246FF')
    for action in ['settings','protection','backups','notifications','health','explorer',
                   'journal','schedule','metrics','automations','scripts','notes','files']:
        steps = frames(action)
        assert steps[0]['kind'] in ('input','menu','pause'), (action,steps[0])
        assert steps[-1]['kind']=='done', (action,steps[-1])
    assert frames('settings',text='unknown\n')[-1]['kind']=='error'
    assert frames('add',text='')[-1]['kind']=='error'
    assert frames('add',text='a'*4100+'\n')[-1]['kind']=='error'
    initial=server()
    assert initial['role']=='monitor' and initial['port']==2345
    tag=initial['revision']
    assert frames('docker',tag)[-1]['kind']=='error'
    profile['role']='admin'
    registry.write_text(json.dumps([profile]))
    assert frames('edit',tag)[-1]['kind']=='error'
    tag=server()['revision']
    assert frames('remove',tag,text='cancel\n')[-1]['kind']=='error'
    assert server()['revision']==tag
    assert frames('files',tag)[0]['kind']=='menu'
    assert frames('unknown',tag)[-1]['kind']=='error'
    print('Desktop · menus, refus, annulation, rôles et révisions OK')
