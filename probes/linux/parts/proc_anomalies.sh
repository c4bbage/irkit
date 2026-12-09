ls -l /proc/[0-9]*/exe 2>/dev/null | grep -E '\(deleted\)|-> /(tmp|var/tmp|dev/shm|run/shm)/|memfd:' | head -n 100
bt=$(awk '/^btime /{print $2}' /proc/stat 2>/dev/null)
for d in /proc/[0-9]*; do
  e=$(readlink "$d/exe" 2>/dev/null)
  o=${e% (deleted)}
  [ -n "$e" ] && [ "$o" != "$e" ] || continue
  tk=$(awk '{sub(/^.*\) /, ""); print $20}' "$d/stat" 2>/dev/null)
  [ -n "$bt" ] && [ -n "$tk" ] || continue
  ct=$(stat -c %Z "/${o#/}" 2>/dev/null)
  printf 'X\t%s\t%s\t%s\t%s\n' "${d#/proc/}" "$((bt + tk / 100))" "${ct:--}" "$o"
done | head -n 100
