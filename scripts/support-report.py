#!/usr/bin/env python3
# eclipse: description: Preview a minimal troubleshooting report without usernames, IPs or process arguments.
# eclipse: tags: mac, support, diagnostic
# eclipse: param: --output <file> optional new Markdown report path
# eclipse: param: --dry-run preview only (also the default)
# eclipse: param: --apply write the report to --output; never overwrite
# eclipse: param: --verbose explain fields intentionally excluded
"""Minimal support report. Preview by default; review before sharing."""
import argparse
from datetime import datetime, timezone
from importlib.metadata import PackageNotFoundError, version
import os
from pathlib import Path
import platform
import shutil
import sys


def report_text():
    try:
        release = version('eclipse-mac')
    except PackageNotFoundError:
        release = 'not installed as a distribution'
    disk = shutil.disk_usage(Path.home())
    return '\n'.join([
        '# Eclipse troubleshooting report',
        f'Generated: {datetime.now(timezone.utc).isoformat()}',
        f'Operating system: {platform.system()} {platform.mac_ver()[0] or platform.release()}',
        f'Architecture: {platform.machine()}',
        f'Python: {platform.python_version()}',
        f'Eclipse: {release}',
        f'Home volume: {disk.free / 1024**3:.1f} GiB free / {disk.total / 1024**3:.1f} GiB total',
        'Optional tools: ' + ', '.join(f'{name}={"available" if shutil.which(name) else "missing"}' for name in ('ssh', 'rsync', 'bash', 'brew', 'docker')),
        '', 'Privacy: usernames, hostnames, serial numbers, IP/MAC addresses, paths, process arguments and environment variables are not collected.',
        'Review this report before sharing. It does not include security scans or diagnostic logs.', '',
        'Problem description: [add what happened and what you expected]',
        'Steps to reproduce: [add the action or command, without private information]', '',
    ])


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--apply', action='store_true')
    mode.add_argument('--dry-run', action='store_true')
    parser.add_argument('--verbose', action='store_true')
    args = parser.parse_args(argv)
    if args.apply and not args.output:
        parser.error('--apply requires --output')
    text = report_text()
    print(text)
    if args.verbose:
        print('Only the fields above are collected; no raw system command output is included.')
    if args.apply:
        path = args.output.expanduser()
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, 'w', encoding='utf-8') as stream:
            stream.write(text)
        print(f'Saved privately: {path}. Nothing was uploaded or sent.')
    else:
        print('Preview only. Use --output PATH --apply to save this report.')
    return 0


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except OSError as error:
        print(f'Could not create report: {error}', file=sys.stderr)
        raise SystemExit(1)
