for d in /proc/[0-9]*; do
  cmd=$(tr '\0\n\t' '   ' < "$d/cmdline" 2>/dev/null | cut -c1-300)
  [ -n "$cmd" ] || continue
  echo "$cmd" | grep -q -E 'nginx|httpd|apache2|php-fpm|tomcat|catalina|jetty|gunicorn|uwsgi|node |java ' || continue
  printf 'W\t%s\t%s\t%s\t%s\n' "${d#/proc/}" "$(stat -c %U "$d" 2>/dev/null)" "$(readlink "$d/exe" 2>/dev/null)" "$cmd"
done | head -n 80
