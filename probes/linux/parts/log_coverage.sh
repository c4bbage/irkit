for f in /var/log/secure /var/log/auth.log /var/log/messages /var/log/syslog /var/log/cron /var/log/audit/audit.log; do
  [ -r "$f" ] || continue
  printf 'G\t%s\t%s\t%s\t%s\t%s\t%s\n' "$f" "$(stat -c %s "$f")" "$(stat -c %Y "$f")" "$(wc -l < "$f")" "$(head -n 1 "$f" | cut -c1-32)" "$(tail -n 1 "$f" | cut -c1-32)"
done
for f in /root/.bash_history /root/.zsh_history; do
  [ -r "$f" ] || continue
  printf 'H\t%s\t%s\t%s\t%s\n' "$f" "$(stat -c %s "$f")" "$(stat -c %Y "$f")" "$(wc -l < "$f")"
done
echo "ROTATED $(ls /var/log/secure* /var/log/auth.log* /var/log/messages* /var/log/syslog* 2>/dev/null | wc -l)"
if has journalctl; then journalctl --no-pager -n 0 --header 2>/dev/null | grep -E 'Head timestamp|Tail timestamp' | head -n 4; fi
