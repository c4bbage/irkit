d="/proc/$ARG_pid"
if [ -r "$d/environ" ]; then
  tr '\0' '\n' < "$d/environ" 2>/dev/null | cut -d= -f1 | head -n 120 | awk '{print "KEY " $0}'
  tr '\0' '\n' < "$d/environ" 2>/dev/null | grep -E '^(LD_PRELOAD|LD_LIBRARY_PATH|PATH|HOME|USER|PWD|OLDPWD|SSH_CONNECTION|SSH_CLIENT)=' | cut -c1-300
else echo "SKIP environ not readable"; fi
