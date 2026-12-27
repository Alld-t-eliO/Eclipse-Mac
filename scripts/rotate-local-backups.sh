#!/usr/bin/env bash
# eclipse: description: Keep only the newest local backup archives and remove older ones.
# eclipse: tags: backup, cleanup, rotation
# eclipse: param: --folder <folder> backup folder, default ~/Desktop/backup
# eclipse: param: --keep <count> number of newest archives to keep, default 5
# eclipse: param: --yes delete old backups
# eclipse: param: --dry-run show old backups without deleting
# eclipse: dry-run-required: true

set -euo pipefail
umask 077

FOLDER="${HOME}/Desktop/backup"
KEEP=5
YES=0
DRY_RUN=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --folder)
      [[ $# -ge 2 ]] || { printf '%s\n' "Missing value for --folder" >&2; exit 2; }
      FOLDER="${2/#\~/$HOME}"
      shift 2
      ;;
    --keep)
      [[ $# -ge 2 ]] || { printf '%s\n' "Missing value for --keep" >&2; exit 2; }
      KEEP="$2"
      shift 2
      ;;
    --yes)
      YES=1
      shift
      ;;
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    -h|--help)
      printf '%s\n' "Usage: rotate-local-backups.sh [--folder <folder>] [--keep <count>] [--dry-run] [--yes]"
      exit 0
      ;;
    *)
      printf 'Unknown argument: %s\n' "$1" >&2
      exit 2
      ;;
  esac
done

[[ "$KEEP" =~ ^[0-9]+$ && "$KEEP" -gt 0 ]] || { printf '%s\n' "--keep must be a positive number" >&2; exit 2; }
[[ -d "$FOLDER" ]] || { printf 'Backup folder not found: %s\n' "$FOLDER" >&2; exit 1; }

/usr/bin/python3 -I - "$FOLDER" "$KEEP" "$YES" "$DRY_RUN" <<'ROTATE'
import os, stat, sys
folder, keep, yes, dry = sys.argv[1:]
fd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
def identity(name):
    m = os.stat(name, dir_fd=fd, follow_symlinks=False)
    if stat.S_ISREG(m.st_mode):
        return m.st_mtime_ns, name, m.st_dev, m.st_ino, m.st_size

items = []
for name in os.listdir(fd):
    if name.endswith((".tar.gz", ".zip", ".enc")):
        row = identity(name)
        if row:
            items.append(row)
old = sorted(items, reverse=True)[int(keep):]
for row in old:
    print("  ", ascii(row[1]))
if dry == "1" or not old:
    print("No backup removed.")
    sys.exit(0)
if yes != "1":
    sys.exit("Refusing to remove backups without --yes.")
for row in old:
    if identity(row[1]) != row:
        sys.exit("Backup changed. Rotation stopped.")
    os.unlink(row[1], dir_fd=fd)
print("Removed backups:", len(old))
ROTATE
