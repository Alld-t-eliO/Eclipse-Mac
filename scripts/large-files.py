#!/usr/bin/env python3
# eclipse: description: Find large files without deleting anything.
# eclipse: tags: mac, storage, files
# eclipse: param: --path <folder> folder to inspect, default home
# eclipse: param: --min-mb <number> minimum size in MiB, default 100
# eclipse: param: --limit <count> maximum results, default 20
# eclipse: param: --verbose show unreadable paths
"""Read-only large-file inventory; symbolic links are not followed."""
import argparse
import heapq
import os
from pathlib import Path
import stat
import sys


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--path', type=Path, default=Path.home())
    parser.add_argument('--min-mb', type=float, default=100)
    parser.add_argument('--limit', type=int, default=20)
    parser.add_argument('--verbose', action='store_true')
    args = parser.parse_args(argv)
    if args.min_mb < 0 or args.limit < 1:
        parser.error('--min-mb must be non-negative and --limit positive')
    root = args.path.expanduser().resolve()
    if not root.is_dir():
        parser.error('Choose an existing folder with --path')
    largest = []
    skipped = 0
    inspected = 0
    def inaccessible(error):
        nonlocal skipped
        skipped += 1
        if args.verbose:
            print(f'Not inspected: {error}', file=sys.stderr)
    for parent, directories, names in os.walk(root, followlinks=False, onerror=inaccessible):
        directories[:] = [name for name in directories if not (Path(parent) / name).is_symlink()]
        for name in names:
            path = Path(parent) / name
            try:
                info = path.lstat()
                if not stat.S_ISREG(info.st_mode):
                    continue
                inspected += 1
                if info.st_size >= args.min_mb * 1024 ** 2:
                    heapq.heappush(largest, (info.st_size, str(path)))
                    if len(largest) > args.limit:
                        heapq.heappop(largest)
            except OSError as error:
                inaccessible(error)
    print(f'LARGE FILES — {root}\nRead-only: no files were changed.')
    for size, path in sorted(largest, reverse=True):
        print(f'{size / 1024**2:10.1f} MiB  {path}')
    if not largest:
        print('No files matched this size threshold.')
    print(f'{inspected} regular files inspected; {skipped} access errors. Sizes are logical, not guaranteed recoverable disk space.')
    return 1 if skipped else 0


if __name__ == '__main__':
    raise SystemExit(main())
