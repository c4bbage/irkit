max=$(head -n 1 /proc/sys/kernel/pid_max 2>/dev/null)
[ -n "$max" ] || max=32768
lim=$max
[ "$lim" -le 262144 ] || lim=262144
printf 'SCAN\t%s\t%s\n' "$lim" "$max"
{
  for d in /proc/[0-9]*; do echo "L ${d#/proc/}"; done
  i=1
  while [ "$i" -le "$lim" ]; do
    if [ -d "/proc/$i" ]; then
      tg=
      while read -r k v; do
        if [ "$k" = "Tgid:" ]; then tg=$v; break; fi
      done 2>/dev/null < "/proc/$i/status"
      [ "$tg" = "$i" ] && echo "S $i"
    fi
    i=$((i+1))
  done
  for d in /proc/[0-9]*; do echo "L ${d#/proc/}"; done
} | awk '$1=="L"{l[$2]=1} $1=="S"{s[$2]=1} END{for(p in s) if(!(p in l)) print p}' | while read -r p; do
  [ -d "/proc/$p" ] && printf 'HP\t%s\t%s\n' "$p" "$(readlink "/proc/$p/exe" 2>/dev/null)"
done
if [ -r /proc/modules ] && [ -d /sys/module ]; then
  {
    awk '{print "P " $1}' /proc/modules 2>/dev/null
    for d in /sys/module/*; do [ -e "$d/initstate" ] && echo "S ${d#/sys/module/}"; done
  } | awk '$1=="P"{p[$2]=1} $1=="S"{s[$2]=1} END{for(m in p) if(!(m in s)) print "MP\t" m; for(m in s) if(!(m in p)) print "MS\t" m}' | head -n 100
else printf 'SKIPPART\tmodules\t%s\n' "module lists not readable"; fi
if has ss; then ss -lnt 2>/dev/null | head -n 400 | awk '{print "SS\t" $4}'
elif has netstat; then netstat -lnt 2>/dev/null | head -n 400 | awk '{print "SS\t" $4}'
else printf 'SKIPPART\tlisteners\t%s\n' "neither ss nor netstat found"; fi
if [ -r /proc/net/tcp ]; then
  echo "PNOK"
  for f in /proc/net/tcp /proc/net/tcp6; do
    [ -r "$f" ] && awk '$4=="0A"{print "PN\t" $2}' "$f" 2>/dev/null | head -n 400
  done
else printf 'SKIPPART\tlisteners\t%s\n' "/proc/net/tcp not readable"; fi
