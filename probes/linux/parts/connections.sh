# Connections grouped by state, peer address, peer port and process name (PRB-45).
# Aggregated here, on the target: with tens of thousands of sockets the
# alternative is a cut-off list of whatever came first.
agg() {
  awk '
    $1 !~ /^tcp/ && $1 !~ /^udp/ { next }
    {
      st = "-"; peer = ""; proc = "-"; pid = "-"
      if ($2 ~ /^[0-9]+$/) {
        peer = $5
        p = $6
        if ($6 ~ /^[A-Z_0-9]+$/ && $6 !~ /^[0-9]+$/) { st = $6; p = $7 }
        if (p ~ /^[0-9]+\//) { pid = p; sub(/\/.*$/, "", pid); proc = p; sub(/^[0-9]+\//, "", proc) }
      } else {
        st = $2; peer = $6
        if (match($0, /\(\("[^"]*"/)) { proc = substr($0, RSTART + 3, RLENGTH - 4) }
        if (match($0, /pid=[0-9]+/)) { pid = substr($0, RSTART + 4, RLENGTH - 4) }
      }
      i = 0; s = peer
      while ((j = index(s, ":")) != 0) { i += j; s = substr(s, j + 1) }
      if (i == 0 || peer == "") { bad++; if (bad <= 20) print "U\t" $0; next }
      k = st "\t" substr(peer, 1, i - 1) "\t" substr(peer, i + 1) "\t" proc
      if (!(k in n)) groups++
      n[k]++; total++
      if (!((k, pid) in seen)) { seen[k, pid] = 1; np[k]++ }
    }
    END {
      print "CONN_TOTAL\t" total + 0 "\t" groups + 0 "\t" bad + 0
      for (k in n) print n[k] "\t" k "\t" np[k]
    }'
}
if has ss; then a=$(ss -ntup 2>/dev/null | agg)
elif has netstat; then a=$(netstat -ntup 2>/dev/null | agg)
else a=""; echo "SKIP neither ss nor netstat found"; fi
printf '%s\n' "$a" | grep -E '^(CONN_TOTAL|U)'
g=$(printf '%s\n' "$a" | grep -c '^[0-9]')
if [ "$g" -le 300 ]; then
  printf '%s\n' "$a" | grep '^[0-9]' | sort -rn
else
  printf '%s\n' "$a" | grep '^[0-9]' | sort -rn | head -n 200
  printf '%s\n' "$a" | grep '^[0-9]' | sort -n | head -n 100
fi
