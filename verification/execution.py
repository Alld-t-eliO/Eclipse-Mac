"""Desktop receipts, separate verified history and scheduling. Temporary local jobs only."""
import json
from pathlib import Path
import subprocess
import tempfile

exe = Path(__file__).resolve().parents[1] / 'target/release/eclipse'
with tempfile.TemporaryDirectory() as temp:
    root = Path(temp).resolve()
    env = dict(HOME=str(root), PATH='/usr/bin:/bin', USER='test', NO_COLOR='1',
               ECLIPSE_AUTOMATION_HOME=str(root / 'jobs'))
    jobs = root/'jobs/jobs.json'
    jobs.parent.mkdir(mode=0o700)

    def invoke(*args, text=''):
        return subprocess.run([exe, *args], env=env, input=text, capture_output=True,
                              text=True, timeout=30, check=True).stdout

    def frames(action, text):
        output = invoke('--desktop',action,text=text)
        return [json.loads(row) for row in output.split('\x1e')[1:]]

    def history():
        return json.loads(invoke('--signature'))['activity']['items']

    assert 'aucune exécution' in frames('scripts','1\n\nv\n')[-1]['prompt']
    assert 'Aucune tâche' in frames('automations','r\nRUN DUE\n')[-1]['prompt']
    jobs.write_text(json.dumps([
        dict(name='local',enabled=True,every='day',command=['status']),
        dict(name='fail',enabled=True,every='day',command=['unknown']),
        dict(name='later',enabled=True,every='hour',command=['status'],after='fail')]))
    session=frames('automations','1\nlocal\nrun\n')
    assert session[-2]['kind']=='running' and session[-1]['kind']=='done',session
    result=session[-1]['receipt']
    assert 'Réussi' in result and 'local' in result and 'CPU' in result,result
    row=history()[0]
    assert row['title']=='job' and row['status']=='OK' and row['output'] is None
    assert 'sortie non enregistrée' in result and 'Trousseau' in str(row['context'])
    assert any('Durée' in line for line in row['context'])
    failed=frames('automations','r\nRUN DUE\n')[-1]
    assert failed['kind']=='error' and 'Tâche non approuvée' in failed['receipt'], failed
    waiting,error=history()[:2]
    assert waiting['status']=='En attente' and 'prérequis' in str(waiting['context'])
    assert error['status']=='Échec' and error['output'] is None
    state=root/'.local/state/eclipse'
    assert not (state/'results/output.key').exists()
    assert not list((state/'results').glob('*.sealed'))
    for p in (state/'audit.jsonl',jobs):
        assert 'Tâche non approuvée'.encode() not in p.read_bytes()
    assert 'error' in json.loads(invoke('--inspect','result','../out'))
    jobs.write_text(json.dumps([dict(name='regular',enabled=True,every='day',command=['status'])]))
    invoke('--run-due')
    result=history()[0]
    assert 'Planifié' in str(result['context']) and result['output'] is None and 'Trousseau' in str(result['context'])
    # Refusal must precede any biometric prompt or Keychain operation.
    old=state/'results/output.key'
    old.write_bytes(bytes(range(32)))
    old.chmod(0o600)
    cancelled=subprocess.run([exe,'--protect-results'],env=dict(env,ECLIPSE_LINE_INPUT='1'),
                             input='NON\n',text=True,capture_output=True,timeout=5)
    assert cancelled.returncode!=0 and 'TRANSFÉRER' in cancelled.stdout, cancelled
    assert old.read_bytes()==bytes(range(32))
    print('Execution · preview, live job, receipts, skips, failure, scheduled job, keychain refusal OK')
