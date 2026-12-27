sh -c '
export LC_ALL=C
printf '"'"'name=%s\n'"'"' "$(uname -s)"
disk=$(df -Pk / | awk '"'"'END {gsub(/%/,"",$5); print $5}'"'"')
printf '"'"'disk=%s\n'"'"' "$disk"
if [ -r /proc/meminfo ]; then
  awk '"'"'/^MemTotal:/ {t=$2} /^MemAvailable:/ {a=$2; seen=1}
       END {if (t>0 && seen) printf "ram=%.1f\n",100*(t-a)/t}'"'"' /proc/meminfo
fi
if [ -r /proc/stat ]; then
  (head -n 1 /proc/stat; sleep 1; head -n 1 /proc/stat) |
  awk '"'"'$1=="cpu" {busy=$2+$3+$4+$7+$8+$9; total=busy+$5+$6
       if(NR==2 && total>prev) printf "cpu=%.1f\n",100*(busy-old)/(total-prev)
       old=busy; prev=total}'"'"'
fi
if [ -r /proc/net/dev ]; then
  awk '"'"'NR>2 && $1!="lo:" && NF>=17 {rx+=$2; tx+=$10; seen=1} END {if(seen) printf "rx=%.0f\ntx=%.0f\n",rx,tx}'"'"' /proc/net/dev
fi
if command -v systemctl >/dev/null 2>&1; then
  for state in running failed; do
    if units=$(systemctl list-units --type=service --state="$state" --no-legend --no-pager 2>/dev/null); then
      printf "%s\n" "$units" | awk -v state="$state" '"'"'NF {n++} END {printf "%s_services=%d\n",state,n}'"'"'
    fi
  done
fi
printf '"'"'probe=complete\n'"'"'
'