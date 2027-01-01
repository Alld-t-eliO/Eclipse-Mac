from pathlib import Path
import fcntl, os, pty, select, struct, subprocess, tempfile, termios, time

os.umask(0o077)
resources=Path(__file__).resolve().parents[1]/"target/Eclipse.app/Contents/Resources"
with tempfile.TemporaryDirectory() as d:
    home=Path(d).resolve()
    env=dict(HOME=str(home),PATH="/usr/bin:/bin",TERM="xterm-256color",USER="test")
    for n in (1,2):
        (home/f"Library/Application Support/Eclipse/recovery/snapshot-{n}").mkdir(parents=True)
    for name in ("live","queue","process-manager","compare-copies","settings","infrastructure","protection"):
        master,slave=pty.openpty()
        fcntl.ioctl(slave,termios.TIOCSWINSZ,struct.pack("HHHH",32,110,0,0))
        proc=subprocess.Popen([resources/(name+".command")],env=env,stdin=slave,stdout=slave,stderr=slave)
        try:
            end=time.monotonic()+8
            sent=time.monotonic()
            size=0
            while proc.poll() is None and time.monotonic()<end:
                if select.select([master],[],[],0.1)[0]:
                    size+=len(os.read(master,65536))
                if size and time.monotonic()-sent>0.6:
                    os.write(master,b'0\r' if name == 'compare-copies' else b'\x1b')
                    sent=time.monotonic()
            assert proc.poll()==0 and size>100,(name,proc.poll(),size)
            print(name,size)
        finally:
            if proc.poll() is None:
                proc.terminate()
                proc.wait()
            os.close(slave)
            os.close(master)
