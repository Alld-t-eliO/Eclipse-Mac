#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
rev=2ac12e98beadedc67cd56e622285a38f369075b8
src=target/SwiftTerm
out=target/terminal-lib
if [[ ! -d "$src" ]]; then
 git clone --depth 1 --branch v1.99.6 https://github.com/migueldeicaza/SwiftTerm.git "$src"
fi
[[ "$(git -C "$src" rev-parse HEAD)" == "$rev" && -z "$(git -C "$src" status --porcelain)" ]]
mkdir -p "$out"
cache_stamp="$rev $(shasum -a 256 gui/tools/TerminalPolicy.swift) $(xcrun swiftc --version)"
if [[ -f "$out/libSwiftTerm.a" && -f "$out/SwiftTerm.swiftmodule" && "$(cat "$out/version" 2>/dev/null)" == "$cache_stamp" ]]; then exit 0; fi
xcrun swiftc -parse-as-library "$src"/Sources/SwiftTermBuildInfoGenerator/*.swift -o "$out/info"
"$out/info" "$PWD/$src" "$out/BuildInfo.swift" "$out/Terminfo.swift"
find "$src/Sources/SwiftTerm" -name '*.swift' > "$out/sources"
xcrun swiftc -target arm64-apple-macos14.0 -parse-as-library -O -whole-module-optimization -module-name SwiftTerm -emit-module -emit-module-path "$out/SwiftTerm.swiftmodule" -emit-library -static -o "$out/libSwiftTerm.a" "$out/BuildInfo.swift" "$out/Terminfo.swift" gui/tools/TerminalPolicy.swift @"$out/sources"
echo "$cache_stamp" > "$out/version"
