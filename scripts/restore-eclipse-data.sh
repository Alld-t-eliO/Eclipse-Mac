#!/usr/bin/env bash
# eclipse: description: Restore an Eclipse data backup into a chosen local folder for review.
# eclipse: tags: restore, eclipse, recovery
# eclipse: param: --backup <archive.tar.gz> backup archive to restore
# eclipse: param: --destination <folder> restore folder, default ~/Desktop/backup/eclipse-restore-<date>
# eclipse: param: --yes confirm extraction
# eclipse: param: --dry-run list archive content without extracting
# eclipse: dry-run-required: true

set -euo pipefail
umask 077

BACKUP=""
DESTINATION=""
YES=0
DRY_RUN=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --backup)
      [[ $# -ge 2 ]] || { printf '%s\n' "Missing value for --backup" >&2; exit 2; }
      BACKUP="${2/#\~/$HOME}"
      shift 2
      ;;
    --destination)
      [[ $# -ge 2 ]] || { printf '%s\n' "Missing value for --destination" >&2; exit 2; }
      DESTINATION="${2/#\~/$HOME}"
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
      printf '%s\n' "Usage: restore-eclipse-data.sh --backup <archive.tar.gz> [--destination <folder>] [--dry-run] [--yes]"
      exit 0
      ;;
    *)
      printf 'Unknown argument: %s\n' "$1" >&2
      exit 2
      ;;
  esac
done

[[ -n "$BACKUP" && -f "$BACKUP" ]] || { printf '%s\n' "Backup archive not found." >&2; exit 1; }

[[ "$DRY_RUN" == 1 || "$YES" == 1 ]] || { echo "Refusing to restore without --yes." >&2; exit 2; }
if [[ -z "$DESTINATION" ]]; then
  DESTINATION="${HOME}/Desktop/backup/eclipse-restore-$(date '+%Y%m%d-%H%M%S')"
fi

if [[ "$BACKUP" == *.els ]]; then
  BIN="${ECLIPSE_BIN:-$HOME/.local/share/eclipse-native/bin/eclipse}"
  temp=$(mktemp -d)
  trap 'rm -rf -- "$temp"' EXIT
  "$BIN" --open-local "$BACKUP" "$temp/data.tar.gz"
  BACKUP="$temp/data.tar.gz"
fi
/usr/bin/python3 -I - "$BACKUP" "$DESTINATION" "$DRY_RUN" <<'RESTORE'
import ctypes, os, shutil, stat, sys, tarfile, tempfile
from pathlib import Path, PurePosixPath

source, dest, dry = sys.argv[1:]
destination = Path(dest).absolute()
if dry != "1" and os.path.lexists(destination):
    sys.exit("Destination exists.")
out = None
fd = os.open(source, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
if not stat.S_ISREG(os.fstat(fd).st_mode):
    sys.exit("Regular archive required.")
created = False
try:
    with os.fdopen(fd, "rb") as stream, tarfile.open(fileobj=stream, mode="r|gz") as archive:
        remaining = 4 * 1024**3
        seen = set()
        for index, member in enumerate(archive):
            path = PurePosixPath(member.name)
            if (index >= 50000 or path.is_absolute() or ".." in path.parts
                    or len(path.parts) > 64 or not member.name.isprintable()
                    or member.size < 0 or member.size > remaining or member.issparse()
                    or not (member.isdir() or member.isfile()) or path in seen
                    or (member.isdir() and member.size != 0)):
                sys.exit("Invalid or oversized archive entry.")
            remaining -= member.size
            seen.add(path)
            if dry == "1":
                if index < 120:
                    print(ascii(member.name))
                continue
            if not created:
                destination.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                out = Path(tempfile.mkdtemp(prefix=".restore-",dir=destination.parent))
                created = True
            target = out / path
            if member.isdir():
                target.mkdir(mode=0o700, parents=True, exist_ok=True)
            else:
                target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                with archive.extractfile(member) as src, target.open("xb") as dst:
                    shutil.copyfileobj(src, dst, 65536)
                    dst.flush()
                    os.fsync(dst.fileno())
        if not seen:
            sys.exit("Empty archive.")
    if created:
        # Atomic publication without replacing even an empty destination directory.
        libc = ctypes.CDLL(None, use_errno=True)
        a, b = os.fsencode(out), os.fsencode(destination)
        if sys.platform == "darwin":
            status = libc.renamex_np(a, b, 4)  # RENAME_EXCL
        elif sys.platform == "linux":
            status = libc.renameat2(-100, a, -100, b, 1)  # RENAME_NOREPLACE
        else:
            sys.exit("Exclusive rename unavailable.")
        if status != 0:
            raise OSError(ctypes.get_errno(), "Cannot publish restored folder")
except BaseException:
    if created:
        shutil.rmtree(out)
    raise
if created:
    print("Backup restored for review:", ascii(dest))
RESTORE
