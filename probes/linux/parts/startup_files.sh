for f in /etc/rc.local /etc/rc.d/rc.local /etc/profile /etc/bashrc /etc/bash.bashrc /etc/environment /etc/ld.so.preload /etc/profile.d/*; do
  [ -e "$f" ] && st S "$f"
done
[ -s /etc/ld.so.preload ] && head -n 20 /etc/ld.so.preload | awk '{print "PRELOAD\t" $0}'
for f in /etc/rc.local /etc/rc.d/rc.local; do
  [ -f "$f" ] && grep -v -E '^[[:space:]]*(#|$)' "$f" | head -n 30 | awk -v f="$f" '{print "L\t" f "\t" $0}'
done
