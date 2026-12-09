# Where the web servers' configuration really is (PRB-39). The server binary is
# never executed: on a compromised host it may not be what it claims, and a
# config test creates files. Sources, in order: -c/-f/-p on the command line,
# the prefix the executable lives in, the usual defaults; then include lines.
# A path taken from a command line or a config file is used only if it is a
# plain absolute path outside /proc, /sys, /dev and /run; anything else is
# counted and left alone.
wc_cands() {
  for d in /proc/[0-9]*; do
    e=$(readlink "$d/exe" 2>/dev/null)
    e=${e% (deleted)}
    b=${e##*/}
    printf '%s' "$b" | grep -q -E '^(nginx|openresty|tengine|httpd|apache2)' || continue
    tr '\0\n\t' '   ' < "$d/cmdline" 2>/dev/null | awk '{
      for (i = 1; i < NF; i++) {
        if ($i == "-c" || $i == "-f") print "cmdline\t" $(i + 1)
        if ($i == "-p") print "cmdline\t" $(i + 1) "/conf/nginx.conf"
      }
    }'
    x=${e%/*}
    x=${x%/*}
    printf 'prefix\t%s\n' "$x/conf/nginx.conf" "$x/conf/httpd.conf"
  done
  printf 'default\t%s\n' /etc/nginx/nginx.conf /usr/local/nginx/conf/nginx.conf /etc/httpd/conf/httpd.conf /etc/apache2/apache2.conf /usr/local/apache2/conf/httpd.conf
}
wc_ok() { grep -E '^/[A-Za-z0-9._/*-]+$' | grep -v -F '..' | grep -v '\*.*\*.*\*' | grep -v -E '^/+(proc|sys|dev|run)(/|$)'; }
WEB_D=""
WEB_BASES=""
wc_skip=0
wc_seen=""
wc_n=0
wc_all=$(wc_cands | awk -F '\t' '!($2 in s) { s[$2] = 1; print }' | head -n 40)
for src in cmdline prefix default; do
  for m in $(printf '%s\n' "$wc_all" | awk -F '\t' -v "s=$src" '$1 == s { print $2 }'); do
    if ! printf '%s\n' "$m" | wc_ok | grep -q .; then wc_skip=$((wc_skip+1)); continue; fi
    [ -f "/${m#/}" ] || continue
    base=${m%/*}
    WEB_BASES="$WEB_BASES $base"
    todo=$m
    kind=$src
    for depth in 1 2 3 4; do
      nxt=""
      for f in $todo; do
        [ -f "/${f#/}" ] || continue
        printf '%s\n' "$wc_seen" | grep -q -x -F -e "$f" && continue
        wc_n=$((wc_n+1))
        [ "$wc_n" -le 200 ] || break
        wc_seen="$wc_seen
$f"
        if [ ! -r "/${f#/}" ]; then printf 'UNREADABLE\t%s\n' "$f"; continue; fi
        printf 'CONF\t%s\t%s\n' "$kind" "$f"
        # a directive is a word at the start of a line or right after "{" or ";"
        dl=$(awk -v "f=$f" '{
          for (i = 1; i < NF; i++) {
            if (i != 1 && $(i - 1) !~ /[{;]$/) continue
            if ($i == "root" || $i == "access_log" || $i == "error_log" || $i == "server_name" || $i == "listen" || $i == "DocumentRoot" || $i == "CustomLog" || $i == "ErrorLog" || $i == "ServerName" || $i == "Listen") {
              v = $(i + 1); gsub(/[;"]/, "", v); print "D\t" f "\t" $i "\t" v
            }
          }
        }' "/${f#/}" 2>/dev/null | head -n 100)
        if [ -n "$dl" ]; then
          printf '%s\n' "$dl"
          WEB_D="$WEB_D
$dl"
        fi
        for i in $(awk '{
          for (i = 1; i < NF; i++) {
            if (i != 1 && $(i - 1) !~ /[{;]$/) continue
            if ($i == "include" || $i == "Include" || $i == "IncludeOptional") { v = $(i + 1); gsub(/[;"]/, "", v); print v }
          }
        }' "/${f#/}" 2>/dev/null | head -n 50 | tr '*' '\001'); do
          i=$(printf '%s' "$i" | tr '\001' '*')
          [ "${i#/}" != "$i" ] || i="$base/$i"
          if printf '%s\n' "$i" | wc_ok | grep -q .; then nxt="$nxt $i"; else wc_skip=$((wc_skip+1)); fi
        done
      done
      todo=$nxt
      kind=include
      [ -n "$todo" ] || break
    done
    [ -z "$todo" ] || echo "INCLUDE_CUT	include depth limit reached; deeper files were not read"
  done
done
[ "$wc_n" -le 200 ] || echo "INCLUDE_CUT	more than 200 configuration files; the rest were not read"
printf 'SKIPPATH\t%s\n' "$wc_skip"
printf 'CONFS\t%s\n' "$wc_n"
