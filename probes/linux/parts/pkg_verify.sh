if [ "$pm" = none ]; then echo "SKIP no rpm or dpkg on the target"
else
  {
  for f in /lib/security/pam_unix.so /lib64/security/pam_unix.so /usr/lib/security/pam_unix.so /usr/lib64/security/pam_unix.so /lib/*-linux-gnu/security/pam_unix.so /usr/lib/*-linux-gnu/security/pam_unix.so /lib64/libc.so.6 /usr/lib64/libc.so.6 /lib/*-linux-gnu/libc.so.6 /usr/lib/*-linux-gnu/libc.so.6; do
    [ -f "$f" ] || continue
    [ -L "${f%/*}" ] && continue
    r=$(readlink -f "$f" 2>/dev/null)
    o=$(owner "/${r#/}")
    [ -n "$o" ] && echo "$o /${r#/}"
  done
  for n in sshd ssh scp sftp ps top ls cat find stat awk grep netstat ss lsmod login su sudo passwd bash sh crontab curl wget; do
    for d in $dirs; do
      [ -f "$d/$n" ] || continue
      r=$(readlink -f "$d/$n" 2>/dev/null)
      o=$(owner "/${r#/}")
      [ -n "$o" ] && echo "$o /${r#/}"
    done
  done
  } | awk '!s[$1]++' | head -n 40 | while read -r o p; do
    echo "PKG	$o"
    if [ "$pm" = rpm ]; then rpm -Vf "/${p#/}" 2>/dev/null | grep -v -E '^missing +/(usr/share|run|var)/' | head -n 100 | awk -v o="$o" '{print "V\t" o "\t" $0}'
    else dpkg --verify -- "$o" 2>/dev/null | grep -v -E '^missing +/(usr/share|run|var)/' | head -n 100 | awk -v o="$o" '{print "V\t" o "\t" $0}'; fi
  done
fi
