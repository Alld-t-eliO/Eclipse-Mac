#!/usr/bin/env python3
# eclipse: description: Preview a folder backup; copy and verify contents with --apply.
# eclipse: tags: mac, backup, files
# eclipse: param: --source <folder> folder to back up (required)
# eclipse: param: --destination <folder> backup parent folder (required)
# eclipse: param: --dry-run preview only (also the default)
# eclipse: param: --apply create a new backup and verify every copied file
# eclipse: param: --verbose list all files
"""Create a separate, verified folder backup; never overwrite an existing backup."""
import argparse
import tarfile
import subprocess
import os
from pathlib import Path
import shutil
import stat
import tempfile
from datetime import datetime


def fingerprint(info):
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', type=Path, required=True)
    parser.add_argument('--destination', type=Path, required=True)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--apply', action='store_true')
    mode.add_argument('--dry-run', action='store_true')
    parser.add_argument('--verbose', action='store_true')
    args = parser.parse_args(argv)
    source = args.source.expanduser().resolve()
    destination = args.destination.expanduser().resolve()
    if not source.is_dir():
        parser.error('--source must be an existing folder')
    if destination == source or source in destination.parents:
        parser.error('The backup destination must be outside the source folder')
    files = []
    directories = []
    omitted = []
    errors = []
    for parent, dirs, names in os.walk(source, followlinks=False, onerror=lambda error: errors.append(str(error))):
        relative = Path(parent).relative_to(source)
        directories.append(relative)
        for name in list(dirs):
            if (Path(parent) / name).is_symlink():
                dirs.remove(name)
                omitted.append(str(relative / name))
        for name in names:
            path = Path(parent) / name
            try:
                info = path.lstat()
                if not stat.S_ISREG(info.st_mode):
                    omitted.append(str(path.relative_to(source)))
                    continue
                files.append((path, fingerprint(info)))
            except OSError as error:
                errors.append(str(error))
    total = sum(info[2] for _, info in files)
    print(f'FOLDER BACKUP — {"APPLY" if args.apply else "PREVIEW"}\nSource: {source}\nDestination parent: {destination}')
    print(f'{len(files)} regular files; {total / 1024**2:.1f} MiB logical data; {len(omitted)} links/special files omitted; {len(errors)} access errors.')
    print('Close apps changing this folder. This is a file-content backup, not a live snapshot or a full macOS metadata backup.')
    if args.verbose:
        for path, _ in files:
            print(f'  {path.relative_to(source)}')
        for path in omitted:
            print(f'  Omitted: {path}')
        for error in errors:
            print(f'  Access error: {error}')
    if not args.apply:
        print('No files created. Add --apply to copy into a new encrypted archive.')
        return 1 if errors else 0
    if errors:
        print('Backup not started: some source locations could not be read. Use --verbose and fix access first.')
        for error in errors:
            print(error)
        return 1
    destination.mkdir(parents=True, exist_ok=True)
    if shutil.disk_usage(destination).free < total:
        print('Backup not started: destination has less free space than the logical source size.')
        return 1
    if omitted:
        raise OSError("Links or special files found. Choose a folder with only regular files.")
    target = destination / f'backup-{datetime.now():%Y%m%d-%H%M%S}.tar.gz.els'
    binary = os.environ.get("ECLIPSE_BIN", str(Path.home() / ".local/share/eclipse-native/bin/eclipse"))
    with tempfile.TemporaryDirectory(dir=destination) as tmp:
        staged = Path(tmp) / "data"
        with subprocess.Popen([binary, "--seal-stdin", staged], stdin=subprocess.PIPE) as proc:
            with proc.stdin, tarfile.open(fileobj=proc.stdin, mode="w|gz") as archive:
                for relative in directories:
                    info = tarfile.TarInfo(str(relative))
                    info.type = tarfile.DIRTYPE
                    info.mode = 0o700
                    archive.addfile(info)
                for path, expected in files:
                    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
                    with os.fdopen(fd, 'rb') as incoming:
                        if fingerprint(os.fstat(fd)) != expected:
                            raise OSError("Source changed before backup")
                        info = tarfile.TarInfo(str(path.relative_to(source)))
                        info.size, info.mode = expected[2], 0o600
                        archive.addfile(info, incoming)
                        if fingerprint(os.fstat(fd)) != expected or fingerprint(path.lstat()) != expected:
                            raise OSError("Source changed during backup")
            if proc.wait():
                raise OSError("Encryption failed")
        os.link(staged, target)
    print(f"Encrypted backup verified: {target}")
    return 0


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except OSError as error:
        print(f'Backup failed: {error}')
        raise SystemExit(1)
