set -eu
project="$PWD"
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
export CARGO_HOME="$HOME/.cargo" RUSTUP_HOME="$HOME/.rustup"
export HOME="$T/Test Home"
export ZDOTDIR="$HOME"
mkdir "$HOME" "$T/elsewhere"
echo '# previous' > "$HOME/.zshrc"
bash install-eclipse.sh
if [ -f target/Eclipse.app/Contents/MacOS/eclipse-engine ]; then
 cmp "$HOME/.local/share/eclipse-native/bin/eclipse" target/Eclipse.app/Contents/MacOS/eclipse-engine
fi
cd "$T/elsewhere"
zsh -ic 'command -v eclipse; eclipse --version; eclipse doctor; printf "0\n" | eclipse' > "$T/console"
grep -Fq 'FERMETURE RÉUSSIE' "$T/console"
grep -Fq 'Eclipse 2.1.0-rc.3' "$T/console"
bash "$project/install-eclipse.sh"
test "$(grep -c 'Eclipse native PATH' "$HOME/.zshrc")" = 1
bash "$project/install-eclipse.sh" --rollback
zsh -ic "eclipse --version"
bash "$project/install-eclipse.sh" --uninstall
! grep -q 'Eclipse native PATH' "$HOME/.zshrc"
grep -q previous "$HOME/.zshrc"
echo 'Installation, launch, reinstall, rollback and removal passed'
