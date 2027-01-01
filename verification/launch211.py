import os, pty, json, statistics, sys, time, tempfile, fcntl, termios, select, struct, signal
from pathlib import Path

def measure(binary, tui, env):
    master, slave = pty.openpty()
    fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 32, 110, 0, 0))
    start = time.perf_counter()
    pid = os.posix_spawn(binary, [binary] if tui else [binary, "--version"], env,
                         file_actions=[(os.POSIX_SPAWN_DUP2, slave, i) for i in range(3)])
    try:
        data = bytearray()
        if tui:
            while b"ACCUEIL" not in data:
                assert select.select([master], [], [], 5)[0]
                data.extend(os.read(master, 16384))
            elapsed = time.perf_counter() - start
            os.write(master, b"0")
        while True:
            result, status, usage = os.wait4(pid, os.WNOHANG)
            if result:
                pid = None
                break
            if time.perf_counter() - start > 10:
                raise TimeoutError("exit")
            if select.select([master], [], [], .0005)[0]:
                os.read(master, 16384)
        assert not status
        return (elapsed if tui else time.perf_counter()-start)*1000, usage.ru_maxrss/1048576, (usage.ru_utime+usage.ru_stime)*1000
    finally:
        if pid:
            os.kill(pid, signal.SIGKILL)
            os.waitpid(pid,0)
        os.close(master)
        os.close(slave)

with tempfile.TemporaryDirectory() as home:
    home = os.path.realpath(home)
    app = Path(home)/"Library/Application Support/Eclipse"
    app.mkdir(parents=True)
    (app/"notifications-history.json").write_text(json.dumps([dict(at="2026-01-01",priority="INFO",message="Demo "*25) for _ in range(200)]))
    for tui in [False, True]:
        env=dict(HOME=home,CFFIXED_USER_HOME=home,TERM="xterm-256color",PATH="/usr/bin:/bin")
        for label, series in zip(["wall_ms","peak_MiB","cpu_ms"],zip(*(measure(sys.argv[1],tui,env) for _ in range(9)))):
            print("TUI" if tui else "engine",label,*[round(f(series),3) for f in (min,statistics.median,max)])
