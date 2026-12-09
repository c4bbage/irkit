# Log files of the web servers and how big they are (PRB-40): the ones named in
# the configuration plus the regular files the server processes hold open,
# which works even when the configuration could not be followed.
wl_fds() {
  for d in /proc/[0-9]*; do
    e=$(readlink "$d/exe" 2>/dev/null)
    e=${e% (deleted)}
    b=${e##*/}
    printf '%s' "$b" | grep -q -E '^(nginx|openresty|tengine|httpd|apache2|php-fpm|java)' || continue
    if [ ! -r "$d/fd" ]; then printf 'FDNA\t%s\n' "${d#/proc/}"; continue; fi
    # one ls per process, not one readlink per descriptor: a busy server holds tens of thousands
    ls -l "$d/fd" 2>/dev/null | grep -o -e '-> /.*$' | cut -c4- | grep -v -E '^/+(proc|sys|dev|run)(/|$)' | awk -v "p=${d#/proc/}" '{ print "FD\t" p "\t" $0 }'
  done | awk -F '\t' '$1 == "FDNA" || !($3 in s) { s[$3] = 1; print }' | head -n 200
}
wl_fd=$(wl_fds)
printf '%s\n' "$wl_fd" | grep -E '^FDNA|^FD	.* \(deleted\)$'
wl_conf=$(printf '%s\n' "$WEB_D" | awk -F '\t' '$3 == "access_log" || $3 == "error_log" || $3 == "CustomLog" || $3 == "ErrorLog" { print $4 }')
wl_skip=0
wl_list=""
for p in $(printf '%s\n' "$wl_conf" | tr '*' '\001'); do
  if [ "${p#/}" = "$p" ]; then
    for b in $WEB_BASES; do wl_list="$wl_list
conf	${b%/*}/$p"; done
  else wl_list="$wl_list
conf	$p"; fi
done
wl_list="$wl_list
$(printf '%s\n' "$wl_fd" | awk -F '\t' '$1 == "FD" && $3 !~ / \(deleted\)$/ { print "fd\t" $3 }')"
printf '%s\n' "$wl_list" | awk -F '\t' '$2 != "" { if ($2 in s) { if (s[$2] != $1) s[$2] = "both" } else { s[$2] = $1; o[++c] = $2 } } END { for (i = 1; i <= c; i++) print s[o[i]] "\t" o[i] }' | head -n 80 | while IFS='	' read -r src p; do
  if ! printf '%s\n' "$p" | grep -E '^/[A-Za-z0-9._/-]+$' | grep -v -F '..' | grep -v -q -E '^/+(proc|sys|dev|run)(/|$)'; then echo "BADPATH"; continue; fi
  [ -f "/${p#/}" ] || continue
  printf 'LOG\t%s\t%s\n' "$src" "$(stat -c '%s %Y' "/${p#/}" 2>/dev/null)	$p"
  printf 'LF\t%s\n' "$(head -c 4096 "/${p#/}" 2>/dev/null | head -n 1 | cut -c1-300)"
  printf 'LL\t%s\n' "$(tail -c 4096 "/${p#/}" 2>/dev/null | tail -n 1 | cut -c1-300)"
  for s in "/${p#/}".* "/${p#/}"-*; do
    [ -f "$s" ] && printf 'SIB\t%s\t%s\n' "$(stat -c '%s %Y' "$s" 2>/dev/null)" "$s"
  done | head -n 20
done
