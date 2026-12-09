p=$ARG_pid
i=0
while [ "$i" -lt 8 ] && [ -d "/proc/$p" ] && [ "$p" != "0" ]; do
  printf 'A\t%s\t%s\t%s\n' "$p" "$(readlink "/proc/$p/exe" 2>/dev/null)" "$(tr '\0\n\t' '   ' < "/proc/$p/cmdline" 2>/dev/null | cut -c1-200)"
  p=$(awk '/^PPid:/{print $2}' "/proc/$p/status" 2>/dev/null)
  [ -n "$p" ] || break
  i=$((i+1))
done
