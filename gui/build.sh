#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
cargo build --release --locked --offline
app="target/Eclipse.app"
base="$app/Contents"
mkdir -p "$base/MacOS" "$base/Resources"
cp gui/Info.plist "$base/"
install -m 644 gui/EclipseLogo.png "$base/Resources/EclipseLogo.png"
install -m 755 target/release/eclipse "$base/MacOS/eclipse-engine"
if [[ "${1:-}" == --cached-terminal ]]; then
  key="2ac12e98beadedc67cd56e622285a38f369075b8 $(shasum -a 256 gui/tools/TerminalPolicy.swift) $(xcrun swiftc --version)"
  [[ "$(cat target/terminal-lib/version)" == "$key" ]] || { echo "Cache SwiftTerm incompatible"; exit 1; }
  shasum -a 256 -c gui/tools/terminal-cache.sha256
else
  bash gui/terminal-lib.sh
fi
cp target/SwiftTerm/LICENSE "$base/Resources/SwiftTerm-LICENSE"
for name in today metrics process-manager infrastructure backups compare-copies protection diagnostics journal settings schedule explorer queue notifications maintenance live health; do
 printf '#!/bin/bash\nexec "$(dirname "$0")/../MacOS/eclipse-engine" --%s\n' "$name" > "$base/Resources/$name.command"
 chmod 755 "$base/Resources/$name.command"
done
mkdir -p target/Eclipse.iconset
xcrun swift gui/tools/icon.swift
iconutil -c icns target/Eclipse.iconset -o "$base/Resources/Eclipse.icns"
xcrun swiftc -I target/terminal-lib -L target/terminal-lib -lSwiftTerm -target arm64-apple-macos14.0 -parse-as-library -O gui/*.swift -o "$base/MacOS/Eclipse"
codesign --force --sign - "$base/MacOS/eclipse-engine"
codesign --force --options runtime --sign - "$app"
codesign --verify --deep --strict "$app"
