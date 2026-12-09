if has ss; then ss -antup 2>/dev/null | grep -F "pid=$ARG_pid," | head -n 100; else echo "SKIP ss not found"; fi
