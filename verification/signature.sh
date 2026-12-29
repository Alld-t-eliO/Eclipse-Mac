#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
umask 077
app="target/EclipseCheck.app"
mkdir -p "$app/Contents/MacOS"
cp -R "target/Eclipse.app/Contents/Resources" "$app/Contents/"
cp target/release/eclipse "$app/Contents/MacOS/eclipse-engine"
cp gui/Info.plist "$app/Contents/"
sed '/^@main/,$d' gui/App.swift > target/Root.swift
xcrun swiftc -I target/terminal-lib -L target/terminal-lib -lSwiftTerm -target arm64-apple-macos14.0 -parse-as-library gui/{Backend,Design,Pages,Servers,Workspace,Profile,NoteVault,Notebooks}.swift target/Root.swift verification/ProfileChecks.swift verification/NoteChecks.swift verification/signature.swift -o "$app/Contents/MacOS/Eclipse"
"$app/Contents/MacOS/Eclipse"
