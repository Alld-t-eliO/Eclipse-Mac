import hashlib
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
CANDIDATE = ROOT / "target/phase9/target/Eclipse.app"
PREVIOUS = ROOT / "target/perf211/target/Eclipse.app"
CLI = Path(".local/share/eclipse-native/bin/eclipse")
APP = Path("Applications/Eclipse.app")
ENGINE = Path("Contents/MacOS/eclipse-engine")


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def digest(path):
    meta = path.lstat()
    require(stat.S_ISREG(meta.st_mode) and meta.st_nlink == 1
            and meta.st_uid == os.getuid() and not meta.st_mode & 0o022
            and path.resolve() == path, "Exécutable non fiable")
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def verify(path):
    require(path.resolve() == path, "Lien inattendu")
    subprocess.run(["/usr/bin/codesign", "--verify", "--deep", "--strict", path], check=True)


def inspect(app, cli=None):
    verify(app)
    verify(app / ENGINE)
    ident = (digest(app / "Contents/MacOS/Eclipse"), digest(app / ENGINE))
    if cli is not None:
        verify(cli)
        require(ident[1] == digest(cli), "Décalage moteur / commande")
    return ident


def rehearsal():
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp).resolve()
        app, cli = home / APP, home / CLI
        for parent in (app.parent, cli.parent):
            parent.mkdir(mode=0o700, parents=True)
        backup = home / "previous"
        backup.mkdir(mode=0o700)
        prior = inspect(PREVIOUS)
        expected = inspect(CANDIDATE)
        require(prior != expected, "Deux builds distincts requis")
        shutil.copytree(PREVIOUS, app)
        shutil.copy2(app / ENGINE, cli)
        cli.chmod(0o700)
        require(inspect(app, cli) == prior, "Ancienne paire incohérente")
        staged = home / "staged.app"
        shutil.copytree(CANDIDATE, staged)
        command = home / "staged-cli"
        shutil.copy2(staged / ENGINE, command)
        command.chmod(0o700)
        require(inspect(staged, command) == expected, "Préparation incohérente")
        env = dict(HOME=str(home), CFFIXED_USER_HOME=str(home), TMPDIR=str(home), PATH="/usr/bin:/bin")
        for binary in (command, staged / ENGINE, cli):
            version = subprocess.check_output([binary, "--version"], env=env, timeout=10)
            require(version.strip() == b"Eclipse 2.1.0-rc.3", "Version inattendue")
        app.rename(backup / APP.name)
        staged.rename(app)
        try:
            inspect(app, cli)
        except RuntimeError as error:
            require("Décalage" in str(error), "Refus inattendu")
        else:
            raise RuntimeError("Décalage non détecté")
        cli.rename(backup / CLI.name)
        command.rename(cli)
        require(inspect(app, cli) == expected, "Publication incohérente")
        require(inspect(backup / APP.name, backup / CLI.name) == prior, "Sauvegarde invalide")
        app.rename(home / "candidate.app")
        cli.rename(home / "candidate-cli")
        (backup / APP.name).rename(app)
        (backup / CLI.name).rename(cli)
        require(inspect(app, cli) == prior, "Retour arrière incomplet")
        print("Paire signée, interruption intermédiaire détectée et retour binaire vérifié")


if __name__ == "__main__":
    if sys.argv[1:] == ["--rehearse"]:
        rehearsal()
    elif sys.argv[1:] == ["--check"]:
        home = Path.home().resolve()
        current = inspect(home / APP, home / CLI)
        candidate = inspect(CANDIDATE)
        print("Installation cohérente · interface et moteur", *current)
        print("Candidat · interface et moteur", *candidate)
        print("Candidat installé" if candidate == current else "Compilation distincte")
    else:
        raise SystemExit("Utiliser --check (lecture seule) ou --rehearse (temporaire)")
