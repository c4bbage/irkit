d="/proc/$ARG_pid"
if [ -r "$d/maps" ]; then
  awk '{print $6}' "$d/maps" 2>/dev/null | sort | uniq -c | sort -rn | head -n 60
  awk 'index($2,"x") != 0 && $6 == "" {n++} END {print "ANON_EXEC " n+0}' "$d/maps" 2>/dev/null
  echo "DELETED_MAPPINGS $(grep -c '(deleted)' "$d/maps" 2>/dev/null)"
else echo "SKIP maps not readable"; fi
