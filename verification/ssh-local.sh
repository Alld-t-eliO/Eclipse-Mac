set -eu
exe=$PWD/target/release/eclipse
tmp=$(mktemp -d)
trap 'if [ -n "${pid:-}" ]; then kill "$pid" || true; fi; rm -rf "$tmp"' EXIT
cd "$tmp"
export HOME=$tmp ECLIPSE_INFRA_HOME="$tmp/infra"
mkdir -p .ssh infra
ssh-keygen -q -t ed25519 -N '' -f server
ssh-keygen -q -t ed25519 -N '' -f client
echo "[127.0.0.1]:33482 $(cat server.pub)" >.ssh/known_hosts
cat >sshd.conf <<EOF
ListenAddress 127.0.0.1
Port 33482
HostKey $tmp/server
PidFile $tmp/test.pid
AuthorizedKeysFile $tmp/client.pub
PasswordAuthentication no
KbdInteractiveAuthentication no
UsePAM no
AllowUsers $(id -un)
DisableForwarding yes
Subsystem sftp internal-sftp
EOF
/usr/sbin/sshd -f "$tmp/sshd.conf" -E "$tmp/debug" -D &
pid=$!
sleep .4
echo "[{\"name\":\"demo\",\"host\":\"127.0.0.1\",\"port\":33482,\"identity\":\"$tmp/client\"}]" >infra/profiles.json
"$exe" infra dashboard | tee board
"$exe" infra volumes demo > volumes || { cat debug; exit 1; }
head -c 140 volumes; echo
"$exe" infra inventory demo > inv; head -c 200 inv; echo
"$exe" --offline
"$exe" --history
if "$exe" infra ssh demo; then exit 1; fi
if "$exe" infra containers demo; then exit 1; fi
grep -q 'demo' board
test -s inv
test -s volumes
opts=()
while IFS= read -r -d '' item; do opts+=("$item"); done < <("$exe" --remote-plan batch 127.0.0.1 '' 33482 "$tmp/client" ''; printf '\0')
echo 'sftp test' > original
printf 'mkdir %s/transfer\nput original %s/transfer/test.txt\nget %s/transfer/test.txt downloaded\n' "$tmp" "$tmp" "$tmp" | "${opts[@]}"
cmp original downloaded
echo "SFTP plan round trip passed"
