#!/usr/bin/env python3
# eclipse: description: Find identical file contents; never delete duplicates.
# eclipse: tags: mac, storage, duplicates
# eclipse: param: --path <folder> folder to inspect, default Downloads
# eclipse: param: --min-mb <number> minimum size in MiB, default 1
# eclipse: param: --limit <count> maximum groups displayed, default 20
# eclipse: param: --verbose show unreadable or changing files
"""Read-only duplicate detection using file size and SHA-256 content hashes."""
import argparse
from collections import defaultdict
import hashlib
import os
from pathlib import Path
import stat
import sys


def fingerprint(info):
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def digest(path, expected):
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(descriptor, 'rb') as stream:
        if fingerprint(os.fstat(stream.fileno())) != expected:
            raise OSError('file changed since discovery')
        result = hashlib.sha256()
        for block in iter(lambda: stream.read(1024 * 1024), b''):
            result.update(block)
        if fingerprint(os.fstat(stream.fileno())) != expected:
            raise OSError('file changed while reading')
    return result.hexdigest()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--path', type=Path, default=Path.home() / 'Downloads')
    parser.add_argument('--min-mb', type=float, default=1)
    parser.add_argument('--limit', type=int, default=20)
    parser.add_argument('--verbose', action='store_true')
    args = parser.parse_args(argv)
    if args.min_mb < 0 or args.limit < 1:
        parser.error('Size must be non-negative and limit positive')
    root = args.path.expanduser().resolve()
    if not root.is_dir():
        parser.error('Choose an existing folder with --path')
    by_size = defaultdict(list)
    seen = set()
    errors = 0
    def skipped(error):
        nonlocal errors
        errors += 1
        if args.verbose:
            print(f'Not inspected: {error}', file=sys.stderr)
    for parent, directories, names in os.walk(root, followlinks=False, onerror=skipped):
        directories[:] = [name for name in directories if not (Path(parent) / name).is_symlink()]
        for name in names:
            path = Path(parent) / name
            try:
                info = path.lstat()
                if not stat.S_ISREG(info.st_mode) or info.st_size < args.min_mb * 1024**2 or (info.st_dev, info.st_ino) in seen:
                    continue
                seen.add((info.st_dev, info.st_ino))
                by_size[info.st_size].append((path, fingerprint(info)))
            except OSError as error:
                skipped(error)
    groups = []
    for size, candidates in by_size.items():
        if len(candidates) < 2:
            continue
        hashes = defaultdict(list)
        for path, expected in candidates:
            try:
                hashes[digest(path, expected)].append(path)
            except OSError as error:
                skipped(error)
        groups.extend((size, paths) for paths in hashes.values() if len(paths) > 1)
    groups.sort(key=lambda group: group[0] * (len(group[1]) - 1), reverse=True)
    print('DUPLICATE CONTENTS\nNo files were deleted. Identical contents may still be needed in different locations.')
    for index, (size, paths) in enumerate(groups[:args.limit], 1):
        print(f'\nGroup {index}: {len(paths)} files, {size / 1024**2:.2f} MiB each')
        for path in paths:
            print(f'  {path}')
    print(f'\n{len(groups)} groups found; {min(len(groups), args.limit)} displayed; {errors} files/locations could not be checked.')
    print('Hard-linked files are counted once. Logical duplicate size does not equal reclaimable APFS space.')
    return 1 if errors else 0


if __name__ == '__main__':
    raise SystemExit(main())
