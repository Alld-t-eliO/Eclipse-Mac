export LC_ALL=C
uname -sr
if command -v systemctl >/dev/null; then
  systemctl list-units --type=service --state=running --no-legend --no-pager | awk '{print $1}'
fi
if command -v dpkg-query >/dev/null; then
  dpkg-query -W
elif command -v rpm >/dev/null; then
  rpm -qa
elif command -v apk >/dev/null; then
  apk list --installed
else
  printf 'No supported package manager\n'
fi