if has lsmod; then lsmod 2>/dev/null | head -n 300; else echo "NA	lsmod	not found"; fi
printf 'TAINT\t%s\n' "$(head -n 1 /proc/sys/kernel/tainted 2>/dev/null)"
# Module files can only be checked where this kernel's module directory is visible
# (inside a container /sys/module shows the host's modules and it usually is not).
md=no
[ -d "/lib/modules/$(uname -r)" ] && md=yes
printf 'MODDIR\t%s\n' "$md"
mi=no
has modinfo && mi=yes
[ "$mi" = yes ] || echo "NA	modinfo	not found: no file path or signer for modules"
n=0
for d in /sys/module/*; do
  [ -r "$d/taint" ] || continue
  t=$(head -n 1 "$d/taint" 2>/dev/null)
  [ -n "$t" ] || continue
  m=${d#/sys/module/}
  printf '%s' "$m" | grep -q -E '^[A-Za-z0-9_-]+$' || continue
  n=$((n+1))
  [ "$n" -le 40 ] || { echo "NA	modules	more than 40 tainting modules; the rest are not listed"; break; }
  printf 'M\t%s\t%s\t%s\n' "$m" "$t" "$(head -n 1 "$d/srcversion" 2>/dev/null)"
  [ "$mi" = yes ] || continue
  f=$(modinfo -F filename -- "$m" 2>/dev/null | head -n 1)
  x=unknown
  if [ "$md" = yes ]; then
    x=no
    [ -n "$f" ] && [ -e "/${f#/}" ] && x=yes
  fi
  printf 'MI\t%s\t%s\t%s\t%s\t%s\n' "$m" "$x" "${f:--}" "$(modinfo -F signer -- "$m" 2>/dev/null | head -n 1)" "$(modinfo -F version -- "$m" 2>/dev/null | head -n 1)"
done
# Hooks. Nothing is mounted here, and a path that would auto-mount tracefs is
# never touched (PRB-44): only mount points already listed in /proc/mounts are read.
dbg=$(awk '$3 == "debugfs" { print $2; exit }' /proc/mounts 2>/dev/null)
trc=$(awk '$3 == "tracefs" { print $2; exit }' /proc/mounts 2>/dev/null)
if [ -z "$trc" ] && [ -n "$dbg" ] && ! grep -q tracefs /proc/filesystems 2>/dev/null; then
  trc="$dbg/tracing"
fi
if [ -n "$dbg" ] && [ -r "/${dbg#/}/kprobes/list" ]; then
  printf 'KP\t%s\n' "$(wc -l < "/${dbg#/}/kprobes/list" 2>/dev/null)"
  head -n 50 "/${dbg#/}/kprobes/list" 2>/dev/null | while IFS= read -r l; do printf 'KPL\t%s\n' "$l"; done
else echo "NA	kprobes	debugfs is not mounted or not readable; not mounted by irkit"; fi
if [ -n "$trc" ] && [ -r "/${trc#/}/enabled_functions" ]; then
  printf 'FT\t%s\n' "$(wc -l < "/${trc#/}/enabled_functions" 2>/dev/null)"
  head -n 50 "/${trc#/}/enabled_functions" 2>/dev/null | while IFS= read -r l; do printf 'FTL\t%s\n' "$l"; done
  printf 'TRACER\t%s\n' "$(head -n 1 "/${trc#/}/current_tracer" 2>/dev/null)"
else echo "NA	ftrace	tracefs is not mounted or not readable; not mounted by irkit"; fi
