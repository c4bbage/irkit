# A directory with more than 20 recently changed files becomes one RD line (PRB-46),
# so application churn cannot crowd out the rest. /etc and bin/sbin directories are always listed in full.
l=$(find /etc /usr/local/bin /usr/local/sbin /usr/bin /usr/sbin /root -xdev -maxdepth 2 -type f -mtime -3 2>/dev/null | head -n 3000)
g=$(printf '%s\n' "$l" | awk '
  $0 == "" { next }
  { d = $0; sub(/\/[^\/]*$/, "", d); n[d]++; c++; line[c] = $0; dir[c] = d }
  END {
    for (i = 1; i <= c; i++) {
      d = dir[i]
      if (20 < n[d] && d != "/etc" && d !~ /bin$/) { if (!(d in done)) { done[d] = 1; print "RD\t" n[d] "\t" d } }
      else print "F\t" line[i]
    }
  }')
printf '%s\n' "$g" | grep '^RD' | head -n 50
printf '%s\n' "$g" | grep '^F' | cut -f2- | head -n 150 | while IFS= read -r f; do st R "$f"; done
[ -L /bin ] || find /bin /sbin -xdev -maxdepth 1 -type f -mtime -3 2>/dev/null | head -n 50 | while read -r f; do st R "$f"; done
