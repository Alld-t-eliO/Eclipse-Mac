#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
cargo build --release --locked --offline
app="target/Eclipse Signature.app"
base="$app/Contents"
mkdir -p "$base/MacOS" "$base/Resources"
cp gui/Info.plist "$base/"
install -m 755 target/release/eclipse "$base/MacOS/eclipse"
bash gui/terminal-lib.sh
cp target/SwiftTerm/LICENSE "$base/Resources/SwiftTerm-LICENSE"
for name in today metrics process-manager infrastructure backups compare-copies protection diagnostics journal settings schedule explorer queue notifications maintenance live health; do
 printf '#!/bin/bash\nexec "$(dirname "$0")/../MacOS/eclipse" --%s\n' "$name" > "$base/Resources/$name.command"
 chmod 755 "$base/Resources/$name.command"
done
mkdir -p target/Signature.iconset
xcrun swift gui/tools/icon.swift
iconutil -c icns target/Signature.iconset -o "$base/Resources/Signature.icns"
xcrun swiftc -I target/terminal-lib -L target/terminal-lib -lSwiftTerm -target arm64-apple-macos14.0 -parse-as-library -O gui/*.swift -o "$base/MacOS/Signature"
codesign --force --sign - "$base/MacOS/eclipse"
codesign --force --sign - "$app"
codesign --verify --deep --strict "$app"
