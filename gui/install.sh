#!/bin/bash
# Install the tested pair. Preserve the previous app and CLI together.
set -euo pipefail
umask 077
cd "$(dirname "$0")/.."
base="$HOME/.local/share/eclipse-native"
cli="$base/bin/eclipse"
app="$HOME/Applications/Eclipse Signature.app"
built="target/Eclipse Signature.app"
test -f "$base/installed-v1" && test -O "$cli" && test ! -L "$cli" || { echo "Installe d’abord la commande avec install-eclipse.sh"; exit 1; }
for dir in "$base" "$base/bin" "$HOME/Applications"; do
 [[ -O "$dir" && -d "$dir" && ! -L "$dir" ]] || exit 1
done
codesign --verify --deep --strict "$built"
test ! -L "$app"
if [[ -e "$app" ]]; then
 [[ -O "$app" && "$(plutil -extract CFBundleIdentifier raw "$app/Contents/Info.plist")" == local.aegon.eclipse.signature ]]
fi
backup=$(mktemp -d "$base/before-signature.XXXXXXXX")
echo "$backup"
cp -p "$cli" "$backup/eclipse"
cmp "$cli" "$backup/eclipse"
stage=$(mktemp -d "$HOME/Applications/.signature.XXXXXXXX")
ditto "$built" "$stage/new.app"
codesign --verify --deep --strict "$stage/new.app"
install -m 700 "$built/Contents/MacOS/eclipse" "$backup/new-cli"
if [[ -e "$app" ]]; then mv "$app" "$backup/Eclipse Signature.app"; fi
if ! mv "$stage/new.app" "$app"; then
 if [[ -d "$backup/Eclipse Signature.app" ]]; then mv "$backup/Eclipse Signature.app" "$app"; fi
 exit 1
fi
mv -f "$backup/new-cli" "$cli"
rmdir "$stage"
cmp "$cli" "$app/Contents/MacOS/eclipse"
codesign --verify --deep --strict "$app"
