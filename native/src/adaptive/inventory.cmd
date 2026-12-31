export LC_ALL=C
printf 'kernel=%s\n' "$(uname -rm)"
printf 'account=%s\n' "$(id -u):$(id -G)"
if command -v systemctl >/dev/null 2>&1; then
 systemctl list-units --type=service --state=running --no-legend --no-pager 2>/dev/null | awk 'NF{print "service="$1}'
 systemctl list-unit-files --type=timer --state=enabled --no-legend --no-pager 2>/dev/null | awk 'NF{print "timer="$1}'
fi
if command -v ss >/dev/null 2>&1; then ss -H -ltn | awk 'NF>=4{print "listener="$4}'; fi
if command -v ip >/dev/null 2>&1; then ip -o link show | awk '{print "interface="$2}'; fi
if command -v dpkg-query >/dev/null 2>&1; then dpkg-query -W -f='package=${Package}:${Version}\n'; fi
ps -eo uid=,comm= | awk 'NF>=2{print "process="$1":"$2}'
if command -v sha256sum >/dev/null 2>&1; then
 for f in /etc/ssh/sshd_config /etc/hosts /etc/crontab; do
  if test -f "$f" && test -r "$f"; then sha256sum "$f" | awk '{print "integrity="$2":"$1}'; fi
 done
fi
if test -r /proc/meminfo; then
 awk '/^SwapTotal:/ {t=$2; seen=1} /^SwapFree:/ && seen && t>=$2 {printf "swap=%d\n",(t-$2)/1024}' /proc/meminfo
fi
ps -eo etimes= | awk '$1 ~ /^[0-9]+$/ {n++; if($1<60) recent++} END {if(n) printf "processes=%d\nrecent_processes=%d\n",n,recent}'
