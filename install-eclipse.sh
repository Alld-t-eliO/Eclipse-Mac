#!/bin/bash
set -euo pipefail
umask 077
cd "$(dirname "$0")"
base="$HOME/.local/share/eclipse-native"
bin="$base/bin"
launcher="$bin/eclipse"
rc="${ZDOTDIR:-$HOME}/.zshrc"
path_line='case "$PATH" in "$HOME/.local/share/eclipse-native/bin"|"$HOME/.local/share/eclipse-native/bin:"*) ;; *) export PATH="$HOME/.local/share/eclipse-native/bin:$PATH" ;; esac # Eclipse native PATH v1'
die(){ echo "$*" >&2; exit 1; }
for dir in "$base" "$bin"; do
 [ ! -L "$dir" ] || die "Lien inattendu"
 mkdir -p "$dir"
 [ -O "$dir" ] || die "Propriétaire inattendu"
 chmod 700 "$dir"
done
[ ! -L "$launcher" ] && [ ! -L "$rc" ] || die "Lien inattendu"
if [ -e "$launcher" ]; then
 [ -f "$launcher" ] && [ -O "$launcher" ] || die "Commande existante conservée"
 if ! head -c 100 "$launcher" | grep -Fq '# Eclipse native launcher v1'; then
   [ -f "$base/installed-v1" ] || die "Commande existante conservée"
 fi
fi
tmp="$(mktemp -d "$base/.install.XXXXXXXX")"
trap 'rm -rf "$tmp"' EXIT
case "${1:-}" in
 --uninstall|--rollback)
   [ ! -e "$HOME/Library/LaunchAgents/local.eclipse.run-due.plist" ] || die "Désactive la planification avec eclipse --schedule avant cette opération."
 ;;
esac
if [ "${1:-}" = --uninstall ]; then
 if [ -f "$rc" ] && grep -Fxq "$path_line" "$rc"; then
   cp -p "$rc" "$rc.eclipse-backup-$(date +%s)-$$"
   grep -Fvx "$path_line" "$rc" > "$tmp/rc" || [ "$?" = 1 ]
   cat "$tmp/rc" > "$rc"
 fi
 if [ -f "$launcher" ]; then mv "$launcher" "$base/removed-$(date +%s)-$$"; fi
 rm -f "$base/installed-v1"
 echo "Commande retirée. Données conservées."
 exit 0
fi
if [ "${1:-}" = --rollback ]; then
 [ -f "$base/previous" ] && [ ! -L "$base/previous" ] || die "Aucune version précédente"
 cp -p "$base/previous" "$tmp/eclipse"
else
 export CARGO_TARGET_DIR="$PWD/target"
 cargo build --locked --release
 cargo test --locked
 bash native-check.sh
 cp target/release/eclipse "$tmp/eclipse"
 chmod 700 "$tmp/eclipse"
 [ "$("$tmp/eclipse" --version)" = "Eclipse 2.0.0" ] || die "Version inattendue"
fi
if [ -f "$launcher" ]; then cp -p "$launcher" "$tmp/backup"; mv -f "$tmp/backup" "$base/previous"; fi
if ! grep -Fxq "$path_line" "$rc" 2>/dev/null; then
 if [ -f "$rc" ]; then cp -p "$rc" "$rc.eclipse-backup-$(date +%s)-$$"; fi
 printf '\n%s\n' "$path_line" >> "$rc"
fi
touch "$base/installed-v1"
mv -f "$tmp/eclipse" "$launcher"
echo "Ouvre un nouveau terminal et tape eclipse."
