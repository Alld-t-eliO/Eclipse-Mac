#!/usr/bin/env python3
# eclipse: description: Preview sorting Downloads into folders; use --apply to move files.
# eclipse: tags: mac, files, organize
# eclipse: param: --path <folder> folder to sort, default Downloads
# eclipse: param: --dry-run preview only (also the default)
# eclipse: param: --apply move the previewed kinds of files; never overwrite
# eclipse: param: --min-age <minutes> ignore recent downloads, default 5
# eclipse: param: --verbose show skipped files
"""Sort top-level files into type folders. Preview by default; no overwriting."""
import argparse
import os
from pathlib import Path
import stat
import time


TYPES = {'Images': {'.png', '.jpg', '.jpeg', '.gif', '.webp', '.heic', '.svg'},
         'Documents': {'.pdf', '.txt', '.doc', '.docx', '.odt', '.xlsx', '.csv', '.pptx'},
         'Archives': {'.zip', '.gz', '.bz2', '.7z', '.rar', '.tar'},
         'Installers': {'.dmg', '.pkg'}, 'Video': {'.mp4', '.mov', '.mkv', '.avi'},
         'Audio': {'.mp3', '.wav', '.flac', '.m4a', '.aac'}}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--path', type=Path, default=Path.home() / 'Downloads')
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--apply', action='store_true')
    mode.add_argument('--dry-run', action='store_true')
    parser.add_argument('--min-age', type=float, default=5)
    parser.add_argument('--verbose', action='store_true')
    args = parser.parse_args(argv)
    if args.min_age < 0:
        parser.error('--min-age must be non-negative')
    root = args.path.expanduser()
    try:
        root_fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except OSError as error:
        parser.error(f'Cannot open folder: {error}')
    moved = planned = skipped = errors = 0
    print('SORT DOWNLOADS — ' + ('APPLY' if args.apply else 'PREVIEW; no files will move'))
    print('Close apps using these files before applying. Existing folders and unfinished/recent downloads are skipped.')
    try:
        for name in sorted(os.listdir(root_fd)):
            category_fd = None
            try:
                info = os.stat(name, dir_fd=root_fd, follow_symlinks=False)
                suffix = Path(name).suffix.lower()
                if not stat.S_ISREG(info.st_mode) or name.startswith('.') or suffix in {'.part', '.partial', '.download', '.crdownload', '.tmp'} or time.time() - info.st_mtime < args.min_age * 60:
                    skipped += 1
                    if args.verbose:
                        print(f'Skipped: {name}')
                    continue
                category = next((label for label, extensions in TYPES.items() if suffix in extensions), 'Other')
                try:
                    category_fd = os.open(category, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=root_fd)
                except FileNotFoundError:
                    if args.apply:
                        os.mkdir(category, mode=0o700, dir_fd=root_fd)
                        category_fd = os.open(category, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=root_fd)
                destination = name
                index = 1
                while category_fd is not None:
                    try:
                        os.stat(destination, dir_fd=category_fd, follow_symlinks=False)
                    except FileNotFoundError:
                        break
                    destination = f'{Path(name).stem} ({index}){Path(name).suffix}'
                    index += 1
                print(f'{name} -> {category}/{destination}')
                planned += 1
                if args.apply:
                    current = os.stat(name, dir_fd=root_fd, follow_symlinks=False)
                    identity = lambda value: (value.st_dev, value.st_ino, value.st_size, value.st_mtime_ns)
                    if identity(current) != identity(info):
                        raise OSError('File changed; not moved')
                    # Exclusive link creation refuses collisions, including symlinks.
                    os.link(name, destination, src_dir_fd=root_fd, dst_dir_fd=category_fd, follow_symlinks=False)
                    if identity(os.stat(name, dir_fd=root_fd, follow_symlinks=False)) != identity(info):
                        os.unlink(destination, dir_fd=category_fd)
                        raise OSError('File changed; not moved')
                    os.unlink(name, dir_fd=root_fd)
                    moved += 1
            except OSError as error:
                errors += 1
                print(f'Unable to sort {name}: {error}')
            finally:
                if category_fd is not None:
                    os.close(category_fd)
    finally:
        os.close(root_fd)
    print(f'{planned} planned; {moved} moved; {skipped} skipped; {errors} errors. No existing destination was overwritten.')
    return 1 if errors else 0


if __name__ == '__main__':
    raise SystemExit(main())
