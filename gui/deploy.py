"""Local macOS pair deployment. Trust the builder separately from the bundle."""
import fcntl
import hashlib
import json
import os
from pathlib import Path
import plistlib
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import uuid

VERSION = "2.1.0-rc.3"
FORMAT = "rc3-memory-v1"
ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "target/Eclipse.app"
ENGINE = Path("Contents/MacOS/eclipse-engine")
GUI = Path("Contents/MacOS/Eclipse")
INFO = Path("Contents/Info.plist")
COMMANDS = "today metrics process-manager infrastructure backups compare-copies protection diagnostics journal settings schedule explorer queue notifications maintenance live health".split()


def require(condition, message):
    if not condition:
        raise ValueError(message)


def present(path):
    try:
        path.lstat()
        return True
    except FileNotFoundError:
        return False


def check(path, directory=False):
    m = path.lstat()
    kind = stat.S_ISDIR(m.st_mode) if directory else stat.S_ISREG(m.st_mode) and m.st_nlink == 1
    require(kind and m.st_uid == os.getuid() and not m.st_mode & 0o6022
            and path.resolve(strict=True) == path, "Type, lien, propriétaire ou permissions non conformes")
    return m


def digest(path):
    meta = check(path)
    require(0 < meta.st_size <= 128 << 20, "Taille invalide")
    h = hashlib.sha256()
    with path.open("rb") as stream:
        require(os.path.samestat(meta, os.fstat(stream.fileno())), "Fichier remplacé")
        for chunk in iter(lambda: stream.read(65536), b""):
            h.update(chunk)
    require(check(path).st_ctime_ns == meta.st_ctime_ns, "Modification concurrente")
    return h.hexdigest()


def signature(path):
    subprocess.run(["/usr/bin/codesign", "--verify", "--deep", "--strict", path],
                   check=True, timeout=30, env={"PATH": "/usr/bin:/bin"})


def binary(path):
    require(check(path).st_mode & 0o100, "Exécutable requis")
    signature(path)
    return digest(path)


def inspect(app):
    check(app, True)
    needed = {str(INFO), str(ENGINE), str(GUI), "Contents/_CodeSignature/CodeResources"}
    needed.update("Contents/Resources/" + s for s in
                  ["EclipseLogo.png", "SwiftTerm-LICENSE", "Eclipse.icns"] + [n+".command" for n in COMMANDS])
    files = {}
    for entry in app.rglob("*"):
        rel = str(entry.relative_to(app))
        if entry.is_dir():
            check(entry, True)
            require(any(k.startswith(rel+"/") for k in needed), "Répertoire imprévu")
        else:
            require(rel in needed, "Composant inattendu")
            files[rel] = digest(entry)
    require(set(files) == needed and check(app/INFO).st_size <= 65536, "Bundle incomplet")
    info = plistlib.loads((app/INFO).read_bytes())
    for key, value in dict(CFBundleExecutable="Eclipse", CFBundleIdentifier="local.eclipse.community.signature",
                           CFBundleGetInfoString="Eclipse "+VERSION, CFBundleShortVersionString="2.1.0",
                           CFBundleVersion="5", CFBundlePackageType="APPL", LSMinimumSystemVersion="14.0").items():
        require(info.get(key) == value, "Version ou identité de bundle incorrecte")
    for n in COMMANDS:
        path = app/"Contents/Resources"/(n+".command")
        require(check(path).st_mode & 0o100 and path.read_bytes() ==
                f'#!/bin/bash\nexec "$(dirname "$0")/../MacOS/eclipse-engine" --{n}\n'.encode(),
                "Lanceur incompatible")
    signature(app)
    for exe in (ENGINE, GUI):
        require(binary(app/exe) == files[str(exe)], "Composant modifié")
    return {"schema": 1, "version": VERSION, "data": FORMAT, "files": files}


def sync(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def write(path, obj):
    if present(path):
        check(path)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as t:
        t.write(json.dumps(obj, sort_keys=True, separators=(",", ":")).encode())
        t.flush()
        os.fsync(t.fileno())
    os.replace(t.name, path)
    sync(path.parent)


def load(path):
    require(check(path).st_size <= 65536, "Manifeste trop grand")
    return json.loads(path.read_bytes())


def identity(app, cli):
    report = inspect(app) if present(app) else None
    engine = binary(cli) if present(cli) else None
    if report:
        require(engine == report["files"][str(ENGINE)], "Application et commande différentes")
    return {"app": report, "cli": engine}


def trusted(app, pin):
    manifest = app.with_suffix(".app.manifest.json")
    require(digest(manifest) == pin, "Empreinte du manifeste différente")
    data = inspect(app)
    require(data == load(manifest) and digest(manifest) == pin, "Manifeste incohérent")
    return data


class Deployment:
    def __init__(self, home):
        self.home = home
        self.base = home/".local/share/eclipse-native"
        self.app = home/"Applications/Eclipse.app"
        self.cli = self.base/"bin/eclipse"
        self.pending = self.base/"deployment.pending"
        self.marker = self.base/"paired-v1"

    def directories(self, create=False):
        for p in (self.home, self.home/".local", self.home/".local/share", self.base, self.cli.parent):
            if create and p != self.home and not present(p):
                p.mkdir(mode=0o700)
            mode = check(p, True).st_mode
            require(p not in (self.base, self.cli.parent) or not mode & 0o077, "Dossier privé requis")

    def prepare(self):
        self.directories()
        check(self.base/"installed-v1")
        if not present(self.app.parent):
            self.app.parent.mkdir(mode=0o700)
        require(check(self.app.parent, True).st_dev == self.base.stat().st_dev, "Volumes distincts")
        require(not present(self.home/"Applications/Eclipse Signature.app"), "Ancienne application à examiner")
        return self.lock()

    def offline(self):
        for agent in ("monitor", "run-due"):
            require(not present(self.home/f"Library/LaunchAgents/local.eclipse.{agent}.plist"),
                    "Désactiver les deux planifications avant le déploiement")

    def lock(self):
        self.offline()
        path = self.cli.with_suffix(".lock")
        lock = os.fdopen(os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600), "r+b")
        try:
            require(os.path.samestat(check(path), os.fstat(lock.fileno())), "Verrou incorrect")
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BaseException:
            lock.close()
            raise
        return lock

    def current(self):
        state = identity(self.app, self.cli)
        require(state["cli"], "Commande absente")
        if present(self.marker):
            require(load(self.marker)["installed"] == state, "Installation partielle ou modifiée")
        return state

    def transaction(self, name):
        require(re.fullmatch("pair-[a-f0-9]{32}", name), "Transaction inconnue")
        path = self.base/name
        check(path, True)
        return path

    def recover(self):
        record = load(self.pending)
        tx = self.transaction(record["tx"])
        old, new = record["old"], record["new"]
        # Validate all available pieces before moving anything. Never overwrite an unknown file.
        saved = tx/"previous.app"
        prior = saved if present(saved) else self.app
        require(binary(tx/"previous") == old["cli"] and
                binary(self.cli) in (old["cli"], new["cli"]), "Commande inconnue")
        if old["app"]:
            require(inspect(prior) == old["app"], "Sauvegarde incompatible")
        if present(self.app) and (present(saved) or not old["app"]):
            require(inspect(self.app) == new["app"], "Application inattendue")
            self.app.rename(tx/"interrupted.app")
        if present(saved):
            saved.rename(self.app)
        if binary(self.cli) != old["cli"]:
            restore = tx/("restore-"+uuid.uuid4().hex)
            shutil.copy2(tx/"previous", restore)
            sync(restore)
            require(binary(restore) == old["cli"], "Restauration refusée")
            restore.replace(self.cli)
        if record["marker"] is not None:
            write(self.marker, record["marker"])
        elif present(self.marker):
            check(self.marker)
            self.marker.unlink()
        require(self.current() == old, "Reprise incomplète")
        self.finish(tx)

    def finish(self, tx):
        for path in (tx, self.app.parent, self.cli.parent, self.base):
            sync(path)
        self.pending.unlink()
        sync(self.base)

    def publish(self, source, expected, checkpoint=lambda _: None):
        require(not present(self.pending), "Reprise explicite requise")
        old = self.current()
        marker = load(self.marker) if present(self.marker) else None
        if not source:
            require(marker and old["app"], "Retrait réservé à une paire vérifiée")
        if marker is None:
            require(not old["app"], "Ancienne paire non qualifiée")
            require(old["cli"] == expected["files"][str(ENGINE)],
                    "Commande non qualifiée pour ce format")
        require(shutil.disk_usage(self.base).free >= 96 << 20, "Réserve disque insuffisante")
        tx = self.base/("pair-"+uuid.uuid4().hex)
        tx.mkdir(mode=0o700)
        stage = tx/"next.app"
        if source:
            shutil.copytree(source, stage, symlinks=True)
        cmd = tx/"next"
        shutil.copy2(stage/ENGINE if source else self.cli, cmd)
        cmd.chmod(0o700)
        shutil.copy2(self.cli, tx/"previous")
        new = identity(stage, cmd)
        require(new["app"] == expected and binary(tx/"previous") == old["cli"], "Préparation incohérente")
        for path in tx.rglob("*"):
            sync(path)
        sync(tx)
        require(self.current() == old, "Installation modifiée pendant la préparation")
        self.offline()
        record = dict(tx=tx.name, old=old, new=new, marker=marker)
        write(self.pending, record)
        try:
            checkpoint("prepared")
            if old["app"]:
                self.app.rename(tx/"previous.app")
                sync(tx)
                sync(self.app.parent)
                require(inspect(tx/"previous.app") == old["app"], "Sauvegarde modifiée")
            checkpoint("moved")
            if source:
                stage.rename(self.app)
            checkpoint("app")
            cmd.replace(self.cli)
            checkpoint("cli")
            require(identity(self.app, self.cli) == new, "Vérification finale refusée")
            if source:
                write(self.marker, dict(installed=new, previous=old, tx=tx.name))
            elif marker is not None:
                self.marker.unlink()
            checkpoint("receipt")
            require(self.current() == new, "Installation finale incohérente")
            self.finish(tx)
        except Exception:
            if present(self.pending):
                self.recover()
            raise
        return tx

    def rollback(self):
        require(not present(self.pending), "Reprise explicite requise")
        self.current()
        meta = load(self.marker)
        tx = self.transaction(meta["tx"])
        old = meta["previous"]
        require(old["app"] and old["app"]["data"] == FORMAT and old["app"]["version"] == VERSION,
                "Pas de paire précédente compatible")
        require(identity(tx/"previous.app", tx/"previous") == old, "Sauvegarde modifiée")
        return self.publish(tx/"previous.app", old["app"])


PATH_LINE = b'case "$PATH" in "$HOME/.local/share/eclipse-native/bin"|"$HOME/.local/share/eclipse-native/bin:"*) ;; *) export PATH="$HOME/.local/share/eclipse-native/bin:$PATH" ;; esac # Eclipse native PATH v1'


def shell_path(rc, remove):
    # Publish in the same directory. Never truncate the active startup file.
    original = check(rc) if present(rc) else None
    if original:
        require(original.st_size <= 4 << 20, "Profil Zsh trop grand")
    data = rc.read_bytes() if original else b""
    lines = data.splitlines(keepends=True)
    found = any(item.rstrip(b"\r\n") == PATH_LINE for item in lines)
    if found != remove:
        return
    new = (b"".join(item for item in lines if item.rstrip(b"\r\n") != PATH_LINE)
           if remove else data + b"\n" + PATH_LINE + b"\n")
    if original:
        backup = rc.with_name(rc.name+".eclipse-backup-"+uuid.uuid4().hex)
        with backup.open("xb") as out:
            out.write(data)
            out.flush()
            os.fsync(out.fileno())
    with tempfile.NamedTemporaryFile(dir=rc.parent, delete=False) as out:
        path = Path(out.name)
        try:
            out.write(new)
            out.flush()
            os.fsync(out.fileno())
            if original:
                current = check(rc)
                require(os.path.samestat(original, current) and original.st_ctime_ns == current.st_ctime_ns,
                        "Profil Zsh modifié pendant la préparation")
            else:
                require(not present(rc), "Profil Zsh déjà créé")
            path.replace(rc)
            sync(rc.parent)
        finally:
            path.unlink(missing_ok=True)


def cli_install(args):
    require(args in ([], ["--uninstall"], ["--rollback"]), "Action inconnue")
    d = Deployment(Path.home().resolve(strict=True))
    d.directories(create=not args)
    verify = binary if sys.platform == "darwin" else digest
    with d.lock(), tempfile.TemporaryDirectory(dir=d.base) as tmp:
        def standalone():
            for path in (d.marker, d.pending, d.app, d.app.parent/"Eclipse Signature.app"):
                require(not present(path), "Utiliser gui/install.sh pour une paire")
            d.offline()

        standalone()
        rc = Path(os.environ.get("ZDOTDIR", d.home)).resolve(strict=True)/".zshrc"
        require(rc.parent.is_relative_to(d.home), "Profil hors du compte")
        check(rc.parent, True)
        if present(rc):
            check(rc)
        marker = d.base/"installed-v1"
        if present(marker):
            check(marker)
        current = verify(d.cli) if present(d.cli) else None
        if current:
            check(marker)
        else:
            require(not args, "Commande absente")
        if args == ["--uninstall"]:
            shell_path(rc, True)
            d.cli.rename(d.base/("removed-"+uuid.uuid4().hex))
            marker.unlink()
            sync(d.cli.parent)
            sync(d.base)
            print("Commande retirée. Données conservées.")
            return
        previous = d.base/"previous"
        receipt = d.base/"previous.json"
        if present(previous):
            check(previous)
        if present(receipt):
            check(receipt)
        staged = Path(tmp)/"eclipse-engine"
        if args == ["--rollback"]:
            expected = verify(previous)
            require(load(receipt) == dict(version=VERSION, data=FORMAT, sha=expected, current=current),
                    "Retour incompatible ou non qualifié")
            shutil.copy2(previous, staged)
            require(verify(staged) == expected, "Sauvegarde modifiée")
        else:
            subprocess.run(["/bin/bash", ROOT/"gui/cli-body.sh"], stdin=subprocess.DEVNULL,
                           check=True, cwd=ROOT)
            shutil.copyfile(ROOT/"target/release/eclipse", staged)
            staged.chmod(0o700)
            if sys.platform == "darwin":
                subprocess.run(["/usr/bin/codesign", "--force", "--sign", "-", staged], check=True)
            expected = verify(staged)
            require(subprocess.check_output([staged, "--version"], timeout=10).strip()
                    == ("Eclipse "+VERSION).encode(), "Version inattendue")
            require(current in (None, expected), "Commande précédente non qualifiée")
        sync(staged)
        standalone()
        require((verify(d.cli) if present(d.cli) else None) == current, "Commande modifiée")
        if current:
            copy = Path(tmp)/"backup"
            shutil.copy2(d.cli, copy)
            sync(copy)
            require(verify(copy) == current, "Sauvegarde incohérente")
            copy.replace(previous)
            write(receipt, dict(version=VERSION, data=FORMAT, sha=current, current=expected))
        else:
            write(marker, {"version": VERSION})
        staged.replace(d.cli)
        sync(d.cli.parent)
        require(verify(d.cli) == expected, "Installation à contrôler")
        shell_path(rc, False)
        print("Commande vérifiée. Ouvrir un nouveau terminal.")


def main(args):
    os.umask(0o077)
    if args[:1] == ["--cli"]:
        return cli_install(args[1:])
    if args == ["--manifest"]:
        data = inspect(APP)
        require(subprocess.check_output([APP/ENGINE, "--version"], timeout=10).strip()
                == ("Eclipse "+VERSION).encode(), "Version du moteur différente")
        output = APP.with_suffix(".app.manifest.json")
        write(output, data)
        print(digest(output))
        return
    if len(args) == 2 and args[0] in ("--check", "--install"):
        expected = trusted(APP, args[1])
        if args[0] == "--check":
            print("Bundle vérifié", VERSION, expected["files"][str(ENGINE)])
            return
    elif args not in (["--recover"], ["--rollback"], ["--remove-gui"], ["--status"]):
        raise ValueError("--check SHA256 | --install SHA256 | --status | --recover | --rollback | --remove-gui")
    deploy = Deployment(Path.home())
    if args == ["--status"]:
        deploy.directories()
        check(deploy.base/"installed-v1")
        require(not present(deploy.pending), "Transaction interrompue")
        current = deploy.current()
        require(current["app"] and present(deploy.marker), "Paire non enregistrée")
        print("Paire vérifiée", current["cli"])
        return
    with deploy.prepare():
        if args == ["--recover"]:
            deploy.recover()
        elif args == ["--rollback"]:
            print(deploy.rollback())
        elif args == ["--remove-gui"]:
            print(deploy.publish(None, None))
        else:
            print(deploy.publish(APP, expected))


if __name__ == "__main__":
    try:
        main(sys.argv[1:])
    except (ValueError, KeyError, TypeError, OSError, subprocess.SubprocessError, plistlib.InvalidFileException) as e:
        sys.exit(str(e) if type(e) is ValueError else "Déploiement refusé. Vérifier la paire et le marqueur de reprise.")
