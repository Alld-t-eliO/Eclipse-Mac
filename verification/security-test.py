"""Non-destructive security regressions. Use only a disposable HOME."""
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import tarfile
import tempfile

project = Path(__file__).resolve().parents[1]
binary = project / "target/release/eclipse"


def run(*args, ok=True):
    result = subprocess.run(args, cwd=home, env=env, input=b"", capture_output=True, timeout=20)
    assert (result.returncode == 0) == ok, (args, result.stderr[-300:])
    return result.stdout


def script(name, *args, **kwargs):
    return run("/bin/bash", project / "scripts" / (name + ".sh"), *args, **kwargs)


with tempfile.TemporaryDirectory() as tmp:
    home = Path(tmp).resolve()
    env = dict(HOME=str(home), PATH="/usr/bin:/bin:/usr/sbin:/sbin")
    # -G renders the effective OpenSSH policy locally and exits before connecting.
    for op in ("ssh", "sftp", "batch", "list"):
        plan = run(binary, "--remote-plan", op, "server.invalid", "demo", "2222", "", "")
        tool, *args = plan.decode().split("\0")
        assert tool == ("/usr/bin/sftp" if op in ("sftp", "batch") else "/usr/bin/ssh")
        if op == "batch":
            index = args.index("-b")
            assert args[index + 1] == "-"
            del args[index:index + 2]
        config = run("/usr/bin/ssh", "-G", *args).decode().splitlines()
        values = dict(line.split(" ", 1) for line in config if " " in line)
        assert values["stricthostkeychecking"] in ("true", "yes")
        assert values["updatehostkeys"] in ("false", "no")
        assert values["verifyhostkeydns"] in ("false", "no")
        assert values["forwardagent"] == "no" and values["clearallforwardings"] == "yes"
        assert values["batchmode"] == ("yes" if op in ("batch", "list") else "no")
        assert values["port"] == "2222" and values["user"] == "demo"
        assert values["userknownhostsfile"] == str(home / ".ssh/known_hosts")
    print("Effective OpenSSH options checked offline for SSH and SFTP plans")
    data = home / ".local/state/eclipse"
    data.mkdir(parents=True)
    (data / "audit.key").write_bytes(b"fixture")
    (data / "audit.jsonl").write_text("sample")
    out = home / "archives"
    preview = script("backup-eclipse-data", "--destination", out, "--dry-run")
    assert b".tar.gz.els" in preview and not out.exists()
    # No Keychain in CI. A missing encryption binary must not publish a plaintext backup.
    script("backup-eclipse-data", "--destination", out, ok=False)
    assert not out.exists()
    archive = home / "legacy.tar.gz"
    with tarfile.open(archive, "w:gz") as tar:
        tar.add(data / "audit.jsonl", arcname="home/.local/state/eclipse/audit.jsonl")
    restored = home / "restored"
    restore = ("restore-eclipse-data", "--backup", archive, "--destination", restored)
    script(*restore, "--dry-run")
    assert not restored.exists()
    script(*restore, "--yes")
    assert (restored / "home/.local/state/eclipse/audit.jsonl").read_text() == "sample"
    marker = restored / "personal"
    marker.write_text("unchanged")
    script(*restore, "--yes", ok=False)
    assert marker.read_text() == "unchanged"
    for kind in (tarfile.SYMTYPE, tarfile.LNKTYPE, tarfile.FIFOTYPE):
        with tarfile.open(archive, "w:gz") as tar:
            first = tarfile.TarInfo("ok")
            first.size = 2
            tar.addfile(first, io.BytesIO(b"ok"))
            item = tarfile.TarInfo("not-regular")
            item.type = kind
            item.linkname = "ok"
            tar.addfile(item)
        script("restore-eclipse-data", "--backup", archive, "--destination", home/"refused", "--yes", ok=False)
        assert not (home / "refused").exists()

    folder = home / "folder"
    folder.mkdir()
    original = folder / "notes"
    original.write_text("keep")
    older = folder / "item\n2.zip"
    older.write_bytes(b"old")
    os.utime(older, (100, 100))
    newest = folder / "new.zip"
    newest.write_bytes(b"new")
    rotate = ("rotate-local-backups", "--folder", folder, "--keep", "1")
    script(*rotate, "--dry-run")
    assert older.exists()
    script(*rotate, "--yes")
    assert newest.read_bytes() == b"new" and not older.exists()
    cache = folder / "line\nbreak" / "build"
    cache.mkdir(parents=True)
    script("project-clean-cache", "--path", folder, "--yes")
    assert not cache.exists() and original.read_text() == "keep"
    print("Private backups, isolated restores, retention and cache paths passed")

with tempfile.TemporaryDirectory() as tmp:
    home = Path(tmp).resolve()
    env = dict(HOME=str(home), PATH="/usr/bin:/bin:/usr/sbin:/sbin")
    run(binary, "--restore-test")
    data = home / ".local/state/eclipse"
    key = data / "audit.key"
    head = (data / "audit.head").read_bytes()
    key.chmod(0o644)
    run(binary, "--verify-audit", ok=False)
    run(binary, "--restore-test", ok=False)
    assert head == (data / "audit.head").read_bytes()
    key.chmod(0o600)
    os.link(key, data / "duplicate")
    run(binary, "--verify-audit", ok=False)
    (data / "duplicate").unlink()
    run(binary, "--verify-audit")
    registry = home / "Library/Application Support/Eclipse/scripts"
    (registry / "files").mkdir(parents=True)
    (registry / "files/local.sh").write_text("echo example")
    row = dict(name="local", path="files/local.sh")
    (registry / "registry.json").write_text(json.dumps([row]))
    run(binary, "scripts", "run", "local", "--dry-run", ok=False)
    body = b"# example\n" * 24 + b"echo example\n"
    (registry / "files/local.sh").write_bytes(body)
    row["sha256"] = hashlib.sha256(body).hexdigest()
    (registry / "registry.json").write_text(json.dumps([row]))
    command = [binary, "scripts", "run", "local"]
    preview = subprocess.run(command + ["--dry-run"], cwd=home, env=env, input=b"\n\n",
                             capture_output=True, timeout=10, check=True)
    assert b"HOME temporaires" in preview.stdout
    for answer in (b"0\n", b"\n0\n"):
        cancelled = subprocess.run(command, cwd=home, env=env, input=answer,
                                   capture_output=True, timeout=10)
        assert cancelled.returncode != 0 and b"HOME temporaires" in cancelled.stdout
        assert b"Saisir local" not in cancelled.stdout
    print("Journal permissions, hard links, script integrity and preview cancellation passed")
