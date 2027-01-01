import json, os, shutil, subprocess, tempfile
from pathlib import Path

with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp).resolve()
    source = Path.cwd()
    sandbox = root/"copy"
    sandbox.mkdir()
    for name in ("Cargo.lock","Cargo.toml"):
        shutil.copy(source/name, sandbox/name)
    shutil.copytree(source/"native"/"src", sandbox/"native"/"src")
    for name in ("plugins","scripts"):
        (sandbox/name).symlink_to(source/name)
    (sandbox/"verification").mkdir()
    shutil.copy(source/"verification"/"scale211.rs",sandbox/"verification")
    with (sandbox/"native/src/adaptive/store.rs").open("a") as unit:
        unit.write('\n#[cfg(test)] mod bench211 { include!(concat!(env!("CARGO_MANIFEST_DIR"),"/verification/scale211.rs")); }\n')
    rows=subprocess.check_output(['cargo','test','--offline','--locked','--no-run','--message-format=json','-j','3',
                                  '--target-dir',str(source/"target"/"scale211")],cwd=sandbox,text=True)
    exe=next(o['executable'] for o in map(json.loads,rows.splitlines()) if o.get('executable') and o['target']['name']=='eclipse')
    for machines in [1,5,10,25,50]:
        for depth in [96,960,4096]:
            for n in range(3):
                with tempfile.TemporaryFile() as output:
                    env=dict(HOME=str(root),CFFIXED_USER_HOME=str(root),FLEET=str(machines),DEPTH=str(depth),PATH='/usr/bin:/bin',TMPDIR=str(root))
                    pid=os.posix_spawn(exe,[exe,'bench211::scale211','--nocapture'],env,file_actions=[(os.POSIX_SPAWN_DUP2,output.fileno(),1)])
                    _,status,u=os.wait4(pid,0)
                    output.seek(0)
                    lines=output.read().decode()
                    if status:
                        raise RuntimeError(lines[-500:])
                    obj=json.loads(lines.split('BENCH ')[1].splitlines()[0])
                    obj.update(rss=u.ru_maxrss/1048576,cpu=1000*(u.ru_utime+u.ru_stime))
                    print(json.dumps(obj),flush=True)
