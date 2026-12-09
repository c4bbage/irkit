awk -F: '{print $6}' /etc/passwd 2>/dev/null | sort -u | head -n 300 | while read -r h; do
  for f in "$h/.bashrc" "$h/.bash_profile" "$h/.profile" "$h/.bash_login" "$h/.zshrc"; do
    [ -f "$f" ] || continue
    st S "$f"
    grep -n -E 'curl |wget |/dev/tcp/|base64 -d|nc -e|python -c|perl -e|nohup ' "$f" 2>/dev/null | head -n 10 | awk -v f="$f" '{print "L\t" f "\t" $0}'
  done
done
