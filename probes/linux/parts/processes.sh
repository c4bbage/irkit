n=0
for d in /proc/[0-9]*; do
  [ -r "$d/cmdline" ] || continue
  cmd=$(tr '\0\n\t' '   ' < "$d/cmdline" 2>/dev/null | cut -c1-2048)
  [ -n "$cmd" ] || continue
  n=$((n+1))
  [ "$n" -le 500 ] || break
  printf 'P\t%s\t%s\t%s\t%s\t%s\t%s\n' "${d#/proc/}" "$(awk '/^PPid:/{print $2}' "$d/status" 2>/dev/null)" "$(stat -c %U "$d" 2>/dev/null)" "$(stat -c %Y "$d" 2>/dev/null)" "$(readlink "$d/exe" 2>/dev/null)" "$cmd"
done
echo "COUNT $n"
