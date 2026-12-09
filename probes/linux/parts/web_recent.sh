{
  printf '%s\n' "$WEB_D" | awk -F '\t' '$3 == "root" || $3 == "DocumentRoot" { print $4 }'
  echo /var/www
  echo /usr/share/nginx/html
  echo /srv/www
} | grep -E '^/[A-Za-z0-9._/-]+$' | grep -v -F '..' | grep -v -E '^/+(proc|sys|dev|run)(/|$)' | sort -u | head -n 30 | while read -r r; do
  [ -d "/${r#/}" ] || continue
  echo "ROOT $r"
  find "/${r#/}" -xdev -type f -mtime "-$ARG_days" \( -name '*.php' -o -name '*.phtml' -o -name '*.jsp' -o -name '*.jspx' -o -name '*.asp' -o -name '*.aspx' -o -name '*.ashx' -o -name '*.cgi' -o -name '*.sh' -o -name '*.py' -o -name '*.pl' \) 2>/dev/null | head -n 200 | while read -r f; do st R "$f"; done
done
