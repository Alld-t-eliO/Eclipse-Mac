import fcntl
import os
import json
from pathlib import Path
import pty
import select
import re
import struct
import subprocess
import tempfile
import termios
import time

height, width = (25, 58) if os.getenv("ECLIPSE_COMPACT_TEST") else (30, 100)
stream = bytearray()
binary = Path(__file__).resolve().parents[1] / "target/release/eclipse"


def drain(fd, timeout):
    if select.select([fd], [], [], timeout)[0]:
        data = os.read(fd, 16384)
        stream.extend(data)
        return data
    return b""


def expect(fd, label):
    end = time.monotonic() + 8
    output = bytearray()
    while label.encode() not in output:
        timeout = end - time.monotonic()
        if timeout <= 0 or not select.select([fd], [], [], timeout)[0]:
            raise AssertionError((label, output[-350:]))
        chunk = os.read(fd, 16384)
        if not chunk:
            raise EOFError(label)
        stream.extend(chunk)
        output.extend(chunk)
    return output


def rendered(data):
    screen = [[" "] * width for _ in range(height)]
    row = col = 0
    for m in re.finditer(r"\x1b\[([?0-9;]*)([a-zA-Z])|([^\x1b])", data.decode(errors="replace")):
        args, code, char = m.groups()
        if code == "H":
            row, col = (int(n) - 1 for n in args.split(";")) if args else (0, 0)
        elif code == "J" and args == "2":
            screen = [[" "] * width for _ in range(height)]
        elif char and char.isprintable():
            if row < height and col < width:
                screen[row][col] = char
            col += 1
    return "\n".join("".join(line) for line in screen)


def move_to(fd, keys, label):
    os.write(fd, keys)
    end = time.monotonic() + 5
    while time.monotonic() < end:
        if drain(fd, .1) and label in rendered(stream):
            return
    raise AssertionError((label, rendered(stream)))


with tempfile.TemporaryDirectory() as home:
    master, slave = pty.openpty()
    fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", height, width, 0, 0))
    env = dict(HOME=os.path.realpath(home), TERM="xterm-256color",
               PATH="/usr/bin:/bin", ECLIPSE_NO_ANIMATION="1")
    proc = subprocess.Popen([binary], stdin=slave, stdout=slave, stderr=slave,
                            env=env, cwd=home)
    try:
        assert b"ACCUEIL" in expect(master, "Espace disponible")
        for category in (
            "SUPERVISION", "PERFORMANCES", "INFRASTRUCTURE", "ALERTES",
            "NOTIFICATIONS", "JOURNAL", "FILE DE TÂCHES", "AUTOMATISATIONS",
            "SAUVEGARDES", "ANALYSER LE MAC", "CRÉER UNE COPIE", "MAINTENANCE",
            "TEST RESTAURATION", "HISTORIQUE", "TOUS LES OUTILS", "RECHERCHE",
            "FAVORIS", "DIAGNOSTIC", "CONFIGURATION", "APPARENCE", "ACTUALISER",
            "QUITTER", "SANTÉ GÉNÉRALE",
        ):
            move_to(master, b"\x1b[B", category)
        move_to(master, b"\x1b[A", "QUITTER")
        move_to(master, b"\x1b[B", "Espace disponible")
        app = Path(home) / "Library/Application Support/Eclipse"
        assert not (app / "metrics/mac.json").exists()
        assert not (app / "queue.json").exists()
        assert not (Path(home) / ".local/state/eclipse/audit.jsonl").exists()
        os.write(master, b"7")
        health = expect(master, "Choix")
        for label in ["SANTÉ GÉNÉRALE", "ACTIONS", "Espace disponible", "Performances"]:
            assert label.encode() in health, label
        os.write(master, b"p\r")
        assert b"PERFORMANCES" in expect(master, "Choix")
        os.write(master, b"\x1b")
        assert "SANTÉ GÉNÉRALE".encode() in expect(master, "Choix")
        os.write(master, b"\x1b")
        expect(master, "ACCUEIL")
        assert b"\x1b[?1049l" not in stream

        os.write(master, b"\t")
        expect(master, "2/5")
        os.write(master, b"vx")
        expect(master, "Opération annulée")
        os.write(master, b"\r")
        expect(master, "ACCUEIL")
        os.write(master, b"v")
        expect(master, "Restauration du fichier témoin réussie")
        os.write(master, b"\r")
        expect(master, "ACCUEIL")
        app = Path(home) / "Library/Application Support/Eclipse"
        queue = app / "queue.json"
        assert [t["phase"] for t in json.loads(queue.read_text())][-1] == "Done"
        os.write(master, b"vq")
        expect(master, "OPÉRATIONS")
        end = time.monotonic() + 10
        while time.monotonic() < end:
            states = {t["action"]: t["phase"] for t in json.loads(queue.read_text())}
            if states["Trial"] == "Done":
                break
            drain(master, .1)
        assert states["Trial"] == "Done", states
        os.write(master, b"0")
        expect(master, "ACCUEIL")
        queue.write_text('[{"action":"Copy","phase":"Running"}]')
        os.write(master, b"3")
        expect(master, "Opération interrompue")
        os.write(master, b"\r")
        expect(master, "ACCUEIL")
        os.write(master, b"q")
        expect(master, "Interrompue")
        os.write(master, b"dv")
        expect(master, "Essai de restauration")
        os.write(master, b"\r")
        end = time.monotonic() + 10
        while time.monotonic() < end:
            phases = [t["phase"] for t in json.loads(queue.read_text())]
            if phases == ["Done"]:
                break
            drain(master, .1)
        assert phases == ["Done"], phases
        os.write(master, b"0")
        expect(master, "ACCUEIL")
        os.write(master, b"\x10")
        expect(master, "PALETTE DE COMMANDES")
        os.write(master, b"config\r")
        assert "Raccourcis de l’accueil".encode() in expect(master, "Choix")
        os.write(master, b"\x10")
        expect(master, "Filtre")
        os.write(master, b"raccourcis\r")
        expect(master, "Touche supplémentaire")
        os.write(master, b"a\r")
        expect(master, "Touche d’origine")
        os.write(master, b"j\r")
        assert "a → j".encode() in expect(master, "Choix")
        os.write(master, b"0\r")
        expect(master, "ACCUEIL")
        os.write(master, b"a")
        assert b"Rechercher" in expect(master, "Choix")
        os.write(master, b"0\r")
        expect(master, "ACCUEIL")
        os.write(master, b"l")
        expect(master, "DIRECT")
        metrics = app / "metrics/mac.json"
        frames = bytearray()
        end = time.monotonic() + 12
        while time.monotonic() < end:
            if metrics.exists() and len(json.loads(metrics.read_text())) >= 2:
                break
            frames.extend(drain(master, .1))
        assert len(json.loads(metrics.read_text())) >= 2, frames[-500:]
        assert b"Incidents" in frames, frames[-500:]
        os.write(master, b"0")
        expect(master, "ACCUEIL")
        os.write(master, b"0")
        expect(master, "FERMETURE RÉUSSIE")
        assert proc.wait(timeout=5) == 0
        assert stream.count(b"\x1b[?1049h") == 1
        assert stream.count(b"\x1b[?1049l") == 1
        assert b"Choix ::" not in stream
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
        os.close(slave)
        os.close(master)
print(f"{width}×{height} · 23 catégories, sous-menus, saisie, tâches et session plein écran unique validés")
