#!/bin/bash
set -eu
umask 077
cd "$(dirname "$0")"
tmp=$(mktemp -d)
tmp=$(cd "$tmp" && pwd -P)
trap 'rm -rf "$tmp"' EXIT
exe="$PWD/target/release/eclipse"
export HOME="$tmp" ECLIPSE_LINE_INPUT=1 NO_COLOR=1
export ECLIPSE_INFRA_HOME="$tmp/infra" ECLIPSE_SECURITY_STATE_PATH="$tmp/security-state.json"
export ECLIPSE_PLUGINS_HOME="$tmp/plugins" ECLIPSE_AUTOMATION_HOME="$tmp/jobs"
export ECLIPSE_MEMORY_PATH="$tmp/memory.jsonl" ECLIPSE_SCRIPTS_HOME="$tmp/scripts"
export ECLIPSE_FAVORIS_PATH="$tmp/favorites.json" ECLIPSE_RECOVERY_HOME="$tmp/copies"
export ECLIPSE_CONSOLE_PYTHON="$tmp/reject-python"
cat > "$tmp/reject-python" <<'STUB'
#!/bin/sh
echo unexpected >> "$HOME/python-called"
exit 91
STUB
chmod 700 "$tmp/reject-python"
mkdir -p "$tmp/infra/state"
echo '[{"name":"demo","host":"example.org","user":"user","port":22,"identity":"/tmp/clé"}]' > "$tmp/infra/profiles.json"
echo '{"at":"2025-01-01T10:00:00+00:00","cpu":1,"disk":2,"ram":1,"error":""}' > "$tmp/infra/state/e929877f70db71d09259.json"
echo '{"text":"fixture-note","created_at":"2025-01-01"}' > "$tmp/memory.jsonl"
printf 'i\nt\n3\n0\n10\n1\n1\n0\n0\n4\n0\n5\n0\n0\n0\n' | "$exe" --hub > "$tmp/view"
if grep -Fq fixture-note "$tmp/view"; then exit 1; fi
for label in ACCUEIL 'TOUS LES OUTILS' 'Rust CLI' 'Bloc-notes privé' 'DISTANT' 'demo · OK' 'FERMETURE RÉUSSIE'; do
  grep -Fq "$label" "$tmp/view" || { echo "Missing native view: $label"; exit 1; }
done
printf 'i\n0\n0\n' | "$exe" > "$tmp/today"
grep -Fq 'INFRASTRUCTURE // CENTRE DE CONTRÔLE' "$tmp/today"
dir="$tmp/.local/state/eclipse"
mkdir -p "$dir"
touch "$dir/audit.jsonl.lock"
printf '%s' 'c681a716904547f350238d7dffb58c01ac4ba0dd406d47ae2f59db6c55be9eca' > "$dir/audit.anchor"
printf '%s' 'e80fd6c7ab26847b9ca4cdd8253193eca0ae5b8363410237c9997c7e4831b7ee' > "$dir/audit.head"
cat > "$dir/audit.jsonl" <<'EOF'
{"timestamp": "2026-12-21", "event": "cl\u00e9 \ud83c\udf19", "details": {"profile": "demo", "percent": 92.5, "test": [null, true, 1e-07]}, "success": true, "user": "test", "index": 6, "prev": "179bbbd78dbd664f8586cccbb2b88d2ff6a50164153aabf477a479aabacad309", "mac": "e80fd6c7ab26847b9ca4cdd8253193eca0ae5b8363410237c9997c7e4831b7ee"}
EOF
cat > "$dir/audit.jsonl.1" <<'EOF'
{"timestamp": "2026-12-21", "event": "cl\u00e9 \ud83c\udf19", "details": {"profile": "demo", "percent": 92.5, "test": [null, true, 1e-07]}, "success": true, "user": "test", "index": 5, "prev": "2bb1ece7c0b5ef0d7cafd5c683306a27e1c8f274a4d501ffe0beed52464d566b", "mac": "179bbbd78dbd664f8586cccbb2b88d2ff6a50164153aabf477a479aabacad309"}
EOF
cat > "$dir/audit.jsonl.2" <<'EOF'
{"timestamp": "2026-12-21", "event": "cl\u00e9 \ud83c\udf19", "details": {"profile": "demo", "percent": 92.5, "test": [null, true, 1e-07]}, "success": true, "user": "test", "index": 4, "prev": "6cc4b0933cd488dd9c0a883107f02209ad110018669e19a8f25e11fdb1a4e4ca", "mac": "2bb1ece7c0b5ef0d7cafd5c683306a27e1c8f274a4d501ffe0beed52464d566b"}
EOF
cat > "$dir/audit.jsonl.3" <<'EOF'
{"timestamp": "2026-12-21", "event": "cl\u00e9 \ud83c\udf19", "details": {"profile": "demo", "percent": 92.5, "test": [null, true, 1e-07]}, "success": true, "user": "test", "index": 3, "prev": "6f2b1bec9717749ff70ad07de6ec5cc23c7838d3ca34fad1d123015d9c6daf9a", "mac": "6cc4b0933cd488dd9c0a883107f02209ad110018669e19a8f25e11fdb1a4e4ca"}
EOF
cat > "$dir/audit.jsonl.4" <<'EOF'
{"timestamp": "2026-12-21", "event": "cl\u00e9 \ud83c\udf19", "details": {"profile": "demo", "percent": 92.5, "test": [null, true, 1e-07]}, "success": true, "user": "test", "index": 2, "prev": "c681a716904547f350238d7dffb58c01ac4ba0dd406d47ae2f59db6c55be9eca", "mac": "6f2b1bec9717749ff70ad07de6ec5cc23c7838d3ca34fad1d123015d9c6daf9a"}
EOF
printf '\005\064\365\245\163\311\332\023\220\254\201\226\373\111\267\360\052\130\226\341\243\273\325\025\044\227\362\164\005\201\233\024' > "$dir/audit.key"
"$exe" --history > "$tmp/verified"
grep -Fq 'Audit verified · 5 events' "$tmp/verified"
grep -Fq 'clé 🌙' "$tmp/verified"
sed 's/demo/xxxx/' "$dir/audit.jsonl.2" > "$tmp/changed"
mv "$tmp/changed" "$dir/audit.jsonl.2"
if "$exe" --verify-audit 2>"$tmp/invalid-audit"; then exit 1; fi
echo '{"cpu":1}' > "$tmp/infra/limits.json"
"$exe" --offline-alerts > "$tmp/dashboard"
grep -Fq 'STALE, CPU' "$tmp/dashboard"
echo '{"cpu":101}' > "$tmp/infra/limits.json"
if "$exe" --offline 2>"$tmp/invalid-limit"; then exit 1; fi
test ! -e "$tmp/python-called"
echo "Native navigation passed with Python disabled"
"$exe" --remote-plan batch ::1 demo 2222 '' '' | tr '\000' '\n' > "$tmp/plan"
grep -Fxq '[::1]' "$tmp/plan"
grep -Fxq -- '-oStrictHostKeyChecking=yes' "$tmp/plan"
"$exe" --remote-plan list offline.invalid demo '' '' '' | tr '\000' '\n' > "$tmp/docker"
grep -Fq 'name=rootless' "$tmp/docker"
if "$exe" --remote-plan restart offline.invalid demo '' '' abc 2>"$tmp/invalid-container"; then exit 1; fi
printf 'i\n1\n1\n4\n0\n0\n0\n' | "$exe" > "$tmp/files"
grep -Fq 'FICHIERS // SFTP' "$tmp/files"
test ! -e "$tmp/python-called"
# Work from an unrelated folder with only the executable and isolated data.
cp "$exe" "$tmp/eclipse"
cd "$tmp"
exe="$PWD/eclipse"
mv "$dir" "$tmp/negative-fixture"
mkdir -p "$tmp/jobs" "$tmp/bin"
cp "$tmp/reject-python" "$tmp/bin/python3"
cp "$tmp/reject-python" "$tmp/bin/python"
export PATH="$tmp/bin:/usr/bin:/bin:/usr/sbin:/sbin"
printf '[]' > "$tmp/infra/profiles.json"
echo '{}' > "$tmp/infra/limits.json"
"$exe" --snapshot-test > snapshot
grep -Fq 'Copie chiffrée vérifiée' snapshot
"$exe" --verify-audit > verify
grep -Fq '2 events' verify
"$exe" scripts list > "$tmp/script-list"
grep -Fxq 'large-files' "$tmp/script-list"
"$exe" --run-due --dry-run
"$exe" doctor
printf '0\n' | "$exe" > alone
grep -Fq 'FERMETURE RÉUSSIE' alone
test ! -e "$tmp/python-called"
ssh-keygen -q -t ed25519 -N '' -f local-sign
echo "eclipse $(cat local-sign.pub)" > trust
echo "signed fixture" > candidate
ssh-keygen -q -Y sign -f local-sign -n eclipse-release-v1 candidate
"$exe" --verify-release candidate candidate.sig trust
echo changed >> candidate
if "$exe" --verify-release candidate candidate.sig trust >/dev/null 2>&1; then exit 1; fi
echo 'Standalone, snapshot and signature checks passed'
# Vérifier le tableau sans accès au réseau, au trousseau ou à des données actives.
metrics="$HOME/Library/Application Support/Eclipse/metrics"
mkdir -p "$metrics"
echo '[{"at":"2026-01-01","cpu":0,"ram":50},{"at":"2026-01-02","cpu":100,"ram":50}]' > "$metrics/mac.json"
printf 'p\nz\n0\n0\n' | "$exe" > graphs
grep -Fq 'PERFORMANCES // Mac' graphs
grep -Fq '▁█' graphs
grep -Fq 'FERMETURE RÉUSSIE' graphs
echo '[{"name":"essai","enabled":true,"every":"week","command":["restore-test"]}]' > "$tmp/jobs/jobs.json"
"$exe" --run-due --dry-run > due
grep -Fxq essai due
"$exe" --run-due > result
grep -Fq 'essai · OK' result
"$exe" --run-due --dry-run > due
test ! -s due || grep -q '^$' due
"$exe" --verify-audit > verify
echo 'Graphiques et essai de restauration planifié validés'
printf 'c\n4\n112233 556677 8899AA\n0\n' | "$exe" > theme
grep -Fq '112233 556677 8899AA' "$HOME/Library/Application Support/Eclipse/preferences.json"
echo '[{"name":"demo","host":"example.org","user":"user","port":22,"identity":"/tmp/clé"}]' > "$tmp/infra/profiles.json"
echo '[{"at":"2026-01-01","online":true,"rx":0},{"at":"2026-01-02","online":true,"rx":1048576,"failed_services":2,"tcp_ms":18,"alert":true}]' > "$metrics/e929877f70db71d09259.json"
printf 'p\n1\n0\n' | "$exe" --metrics > server
grep -Fq 'TCP 443 18 ms' server
grep -Fq '1.00 Mio' server
printf '2\n0\n0\n' | "$exe" > center
grep -Fq 'services en échec 2' center
echo 'Thème, suivi serveur hors ligne et centre d’alertes validés'
"$exe" --schedule-preview > preview.plist
grep -Fq -- '--scheduled-tick' preview.plist
if [ -x /usr/bin/plutil ]; then /usr/bin/plutil -lint preview.plist; fi
printf 't\n12\n0\n0\n0\n' | "$exe" > schedule
grep -Fq 'Désactivée' schedule
test ! -e "$HOME/Library/LaunchAgents/local.eclipse.run-due.plist"
echo '[{"name":"inactif","enabled":true,"every":"hour","command":["restore-test"]}]' > "$tmp/jobs/jobs.json"
"$exe" --scheduled-tick
"$exe" --run-due --dry-run > due
grep -Fxq inactif due
cid=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
"$exe" --remote-plan stats offline.invalid demo '' '' "$cid" > stats-plan
tr '\000' '\n' < stats-plan > stats-args
grep -Fq 'docker stats --no-stream' stats-args
grep -Fq 'name=rootless' stats-args
grep -Fq 'State.Health.Status' stats-args
echo 'Planification inactive et commandes Docker vérifiées'
printf '3\n\n0\n' | "$exe" --notifications > notices
grep -Fq 'Essai de restauration' notices
printf '0\n' | "$exe" --backups > calendar
grep -Fq 'Essai local' calendar
echo 'Historique et calendrier des sauvegardes validés'
printf '/\nsnapshot\ne\n\n0\n' | "$exe" --journal > journal-view
grep -Fq 'JOURNAL VÉRIFIÉ' journal-view
exports="$HOME/Library/Application Support/Eclipse/exports"
grep -Fq 'snapshot' "$exports"/journal-*.txt
if grep -v 'snapshot' "$exports"/journal-*.txt; then exit 1; fi
echo 'Recherche et export du journal vérifiés'
printf 'c\n5\n312\n0\n' | "$exe" > panels
app="$HOME/Library/Application Support/Eclipse"
grep -Fq '"312"' "$app/preferences.json"
mkdir -p "$app/security-reports"
cat > "$app/security-reports/first.json" <<'EOF_REPORT'
{"created_at":"2026-01-01","scan":{"revision":10,"deep":false,"requested":["test"],"checks":{"test":{"status":"completed"}}},"findings":[{"id":"mac.test.enabled","level":"WARNING","title":"Test","detail":"Désactivé","remediation":"Activer"}]}
EOF_REPORT
touch -t 202601010000 "$app/security-reports/first.json"
cat > "$app/security-reports/last.json" <<'EOF_REPORT'
{"created_at":"2026-02-01","scan":{"revision":10,"deep":false,"requested":["test"],"checks":{"test":{"status":"completed"}}},"findings":[{"id":"mac.test.enabled","level":"OK","title":"Test","detail":"Activé"}]}
EOF_REPORT
printf '2\n\n0\n' | "$exe" --diagnostics > diagnostic
grep -Fq 'Corrigé · Test' diagnostic
export ECLIPSE_RECOVERY_HOME="$tmp/test-comparison"
mkdir -p "$ECLIPSE_RECOVERY_HOME/snapshot-1" "$ECLIPSE_RECOVERY_HOME/snapshot-2"
echo abc > "$ECLIPSE_RECOVERY_HOME/snapshot-1/same-size"
echo xyz > "$ECLIPSE_RECOVERY_HOME/snapshot-2/same-size"
printf '2 1\n\n' | "$exe" --compare-copies > comparison
grep -Fq 'Modification · same-size' comparison
echo 'Panneaux, suivi des corrections et comparaison de copies validés'
echo 'aperçu Alpha' > batch-fixture-1
echo 'aperçu Beta' > batch-fixture-2
printf '/\nbatch-fixture-\ns\n1 2\np\n\n0\n' | "$exe" --explorer > batch-view
grep -Fq 'aperçu Alpha' batch-view
grep -Fq 'aperçu Beta' batch-view
mkdir -p "$HOME/Library/Caches/test-cache"
echo 'sample' > "$HOME/Library/Caches/test-cache/test"
printf '0\n' | "$exe" --maintenance > maintenance
grep -Fq 'Espace disponible' maintenance
test -f "$HOME/Library/Caches/test-cache/test"
printf 'c\n6\nc\n8\n3\n0\n' | "$exe" > display
grep -Fq '56CEFF' "$app/preferences.json"
grep -Fq '"3"' "$app/preferences.json"
cat > "$tmp/jobs/jobs.json" <<'JOBS'
[{"name":"second","after":"first","enabled":true,"every":"hour","command":["restore-test"]},
 {"name":"first","enabled":true,"every":"hour","command":["restore-test"]},
 {"name":"storage","enabled":true,"every":"hour","min_free_mib":1000000000000,"command":["restore-test"]}]
JOBS
"$exe" --run-due --dry-run > plan
test "$(head -1 plan)" = first
grep -Fq 'storage · en attente' plan
"$exe" --run-due > runs
grep -Fxq 'second · OK' runs
"$exe" --run-due --dry-run > pending
test "$(wc -l < pending | tr -d ' ')" = 1
cat > "$tmp/jobs/jobs.json" <<'JOBS'
[{"name":"child","after":"failed","enabled":true,"every":"hour","command":["restore-test"]},
 {"name":"failed","enabled":true,"every":"hour","command":["unknown"]},
 {"name":"independent","enabled":true,"every":"hour","command":["restore-test"]}]
JOBS
if "$exe" --run-due > failure 2>&1; then exit 1; fi
grep -Fq 'child · en attente' failure
grep -Fq 'independent · OK' failure
"$exe" --verify-audit > verify
echo 'Sélection, maintenance, thèmes, dépendances et seuil de stockage validés'
printf '2\na\nn\n0\n' | "$exe" --settings > bindings
printf 'a\n0\n0\n' | "$exe" > alias-view
grep -Fq 'événements locaux' alias-view
printf 'demo\n0\n' | "$exe" --search > machines-found
grep -Fq 'Machine · demo' machines-found
printf 'batch-fixture\n0\n' | "$exe" --search > files-found
grep -Fq 'Fichier · batch-fixture-1' files-found
printf 'snapshot\n0\n' | "$exe" --search > audit-found
grep -Fq 'Journal ·' audit-found
grep -Fq 'Commande · Copie de récupération' audit-found
"$exe" doctor > dependencies
grep -Fq '/usr/bin/sftp' dependencies
echo 'Raccourcis, dépendances et recherche globale validés'
