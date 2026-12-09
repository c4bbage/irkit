d="/proc/$ARG_pid"
if [ -d "$d/fd" ]; then ls -l "$d/fd" 2>/dev/null | head -n 200; else echo "SKIP fd directory not readable"; fi
