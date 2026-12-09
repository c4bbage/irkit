d="/proc/$ARG_pid"
if [ -d "$d" ]; then
  echo "pid=$ARG_pid"
  echo "exe=$(readlink "$d/exe" 2>/dev/null)"
  echo "cwd=$(readlink "$d/cwd" 2>/dev/null)"
  echo "root=$(readlink "$d/root" 2>/dev/null)"
  echo "start_epoch=$(stat -c %Y "$d" 2>/dev/null)"
  echo "cmdline=$(tr '\0\n\t' '   ' < "$d/cmdline" 2>/dev/null | cut -c1-1000)"
  grep -E '^(Name|State|PPid|Uid|Gid|Threads|VmRSS|TracerPid|Seccomp|NoNewPrivs|CapEff):' "$d/status" 2>/dev/null
  echo "exe_sha256=$(sha256sum "$d/exe" 2>/dev/null | cut -d' ' -f1)"
else echo "SKIP process not found"; fi
