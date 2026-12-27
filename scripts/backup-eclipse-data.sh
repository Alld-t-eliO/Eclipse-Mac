#!/usr/bin/env bash
# eclipse: description: Back up only Eclipse local data, scripts, logs, memory, and recovery state.
# eclipse: tags: backup, eclipse, recovery
# eclipse: param: --destination <folder> backup destination, default ~/Desktop/backup
# eclipse: param: --dry-run show included paths without creating an archive
# eclipse: dry-run-required: true

set -euo pipefail
umask 077

DESTINATION="${HOME}/Desktop/backup"
DRY_RUN=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --destination)
      [[ $# -ge 2 ]] || { printf '%s\n' "Missing value for --destination" >&2; exit 2; }
      DESTINATION="$2"
      shift 2
      ;;
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    -h|--help)
      printf '%s\n' "Usage: backup-eclipse-data.sh [--dry-run] [--destination <folder>]"
      exit 0
      ;;
    *)
      printf 'Unknown argument: %s\n' "$1" >&2
      exit 2
      ;;
  esac
done

DESTINATION="${DESTINATION/#\~/$HOME}"
STAMP="$(date '+%Y%m%d-%H%M%S')"
ARCHIVE="${DESTINATION}/eclipse-data-backup-${STAMP}.tar.gz.els"
PROJECT_ROOT="$(cd "$(dirname "$0")/.." && pwd -P)"

SOURCES=(
  "Library/Application Support/Eclipse"
  ".local/state/eclipse/audit.jsonl"{,.1,.2,.3,.4}
)

PROJECT_SCRIPTS="${PROJECT_ROOT}/scripts"
PACKAGED_SCRIPTS="${PROJECT_ROOT}/eclipse/modules/scripts"

EXISTING=()
for source in "${SOURCES[@]}"; do
  [[ ! -L "${HOME}/${source}" ]] || exit 2
  [[ -e "${HOME}/${source}" ]] && EXISTING+=("$source")
done
if [[ -f "$PROJECT_ROOT/Cargo.toml" && -f "$PROJECT_ROOT/native/src/main.rs" ]]; then
  [[ -d "$PROJECT_SCRIPTS" && ! -L "$PROJECT_SCRIPTS" ]] && EXISTING+=("$PROJECT_SCRIPTS")
  [[ -d "$PACKAGED_SCRIPTS" && ! -L "$PACKAGED_SCRIPTS" ]] && EXISTING+=("$PACKAGED_SCRIPTS")
fi
[[ ${#EXISTING[@]} -gt 0 ]] || { echo "No backup source." >&2; exit 1; }

printf 'Backup destination: %s\n' "$ARCHIVE"
printf '%s\n' "Sources:"
printf '  %s\n' "${EXISTING[@]}"

if [[ "$DRY_RUN" -eq 1 ]]; then
  printf '%s\n' "Dry-run only. No archive created."
  exit 0
fi

BIN="${ECLIPSE_BIN:-$HOME/.local/share/eclipse-native/bin/eclipse}"
[[ -x "$BIN" ]] || { echo "Install Eclipse to encrypt backups." >&2; exit 1; }
mkdir -p "$DESTINATION"
stage=$(mktemp -d "$(cd "$DESTINATION" && pwd -P)/.eclipse.XXXXXXXX")
trap 'rm -rf -- "$stage"' EXIT
/usr/bin/python3 -I - "$HOME" "$stage" "${EXISTING[@]}" <<'PACK' | "$BIN" --seal-stdin "$stage/data"
import sys, tarfile
from pathlib import Path
home, stage = map(Path, sys.argv[1:3])
count, left = 0, 4 * 1024**3
def checked(member):
    global count, left
    if Path(member.name).name in ("audit.key", "local-backup.id"):
        return None
    count += 1
    left -= member.size
    if (count > 50000 or left < 0 or len(Path(member.name).parts) > 64
            or not member.name.isprintable() or not (member.isfile() or member.isdir())):
        raise ValueError("Unsupported backup entry or size")
    return member
with tarfile.open(fileobj=sys.stdout.buffer, mode="w|gz") as archive:
    for source in sys.argv[3:]:
        item = home / source
        if item.resolve() in stage.parents:
            raise ValueError("Destination inside backup source")
        name = "project/" + item.name if Path(source).is_absolute() else "home/" + source
        archive.add(item, arcname=name, filter=checked)
PACK
ln "$stage/data" "$ARCHIVE"
printf 'Encrypted backup created: %s\n' "$ARCHIVE"
