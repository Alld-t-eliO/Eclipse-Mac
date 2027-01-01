#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
umask 077
app="target/EclipseCheck.app"
mkdir -p "$app/Contents/MacOS"
cp -R "target/Eclipse.app/Contents/Resources" "$app/Contents/"
cp "${CHECK_ENGINE:-target/release/eclipse}" "$app/Contents/MacOS/eclipse-engine"
cp gui/Info.plist "$app/Contents/"
sed '/^@main/,$d' gui/App.swift > target/Root.swift
for unit in NoteVault Profile Workspace; do
  sed -e 's/URL.applicationSupportDirectory/fixtureHome.appendingPathComponent("Library\/Application Support")/g' \
      -e 's/FileManager.default.homeDirectoryForCurrentUser/fixtureHome/g' \
      -e 's/NSHomeDirectory()/fixtureHome.path/g' \
      -e 's/NSUserName()/"test"/g' "gui/$unit.swift" > "target/$unit.swift"
done
xcrun swiftc -I target/terminal-lib -L target/terminal-lib -lSwiftTerm -target arm64-apple-macos14.0 -parse-as-library gui/{Backend,Design,Pages,Servers,SecurityCenter,MonitorOptions,MonitorModel,ReportVault,NoteRecovery,Notebooks,Inspection,Docker}.swift target/{Root,Workspace,Profile,NoteVault}.swift verification/ProfileChecks.swift verification/NoteChecks.swift verification/ReportChecks.swift verification/signature.swift -o "$app/Contents/MacOS/Eclipse"
codesign --force --sign - "$app/Contents/MacOS/eclipse-engine"
codesign --force --options runtime --sign - "$app"
python3 - "$app/Contents/MacOS/Eclipse" <<'PY'
import os, subprocess, sys, tempfile, shutil
with tempfile.TemporaryDirectory(prefix='eclipse-check-',dir='/private/tmp') as home:
    folder=os.path.join(home,".local/share/eclipse-native/bin")
    os.makedirs(folder,mode=0o700)
    shutil.copy("target/release/eclipse", os.path.join(folder,"eclipse"))
    subprocess.run([sys.argv[1]],env=dict(HOME=home,CFFIXED_USER_HOME=home,SYNTHETIC_DASHBOARD=os.environ.get("SYNTHETIC_DASHBOARD","0"),PATH='/usr/bin:/bin',USER='test',TMPDIR=home),check=True)
PY
