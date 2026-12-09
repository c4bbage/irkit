if has systemctl; then systemctl list-unit-files --type=service --state=enabled --no-legend --no-pager 2>/dev/null | head -n 150
else echo "NOTE systemctl not found"; fi
grep -H -E '^Exec(Start|StartPre|StartPost|Stop)=' /etc/systemd/system/*.service /run/systemd/system/*.service 2>/dev/null | head -n 150
find /usr/lib/systemd/system /lib/systemd/system /etc/init.d /etc/rc.d -maxdepth 2 -type f -mtime -30 2>/dev/null | head -n 60 | while read -r f; do st T "$f"; done
