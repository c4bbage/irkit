for f in /etc/crontab /etc/anacrontab /etc/cron.d/* /var/spool/cron/* /var/spool/cron/crontabs/*; do
  [ -f "$f" ] || continue
  printf 'F\t%s\t%s\n' "$f" "$(stat -c %Y "$f" 2>/dev/null)"
  grep -v -E '^[[:space:]]*(#|$)' "$f" 2>/dev/null | head -n 40 | awk -v f="$f" '{print "L\t" f "\t" $0}'
done
for f in /etc/cron.hourly/* /etc/cron.daily/* /etc/cron.weekly/* /etc/cron.monthly/*; do
  [ -f "$f" ] || continue
  printf 'F\t%s\t%s\n' "$f" "$(stat -c %Y "$f" 2>/dev/null)"
done
