pm=none
if has rpm; then pm=rpm; elif has dpkg; then pm=dpkg; fi
printf 'PM\t%s\n' "$pm"
owner() {
  o=
  if [ "$pm" = rpm ]; then
    o=$(rpm -qf --qf '%{NAME}\n' "/${1#/}" 2>/dev/null) || o=
  elif [ "$pm" = dpkg ]; then
    o=$(dpkg -S "/${1#/}" 2>/dev/null | grep -v '^diversion' | head -n 1 | cut -d: -f1)
    if [ -z "$o" ]; then
      a="/usr/${1#/}"
      [ "${1#/usr/}" = "$1" ] || a="/${1#/usr/}"
      o=$(dpkg -S "/${a#/}" 2>/dev/null | grep -v '^diversion' | head -n 1 | cut -d: -f1)
    fi
  fi
  echo "$o" | head -n 1
}
onebin() {
  [ -f "$2" ] || return 0
  r=$(readlink -f "/${2#/}" 2>/dev/null)
  [ -n "$r" ] || r=$2
  printf 'B\t%s\t%s\t%s\t%s\t%s\t%s\n' "$1" "$2" "$r" "$(sha256sum "/${r#/}" 2>/dev/null | cut -d' ' -f1)" "$(stat -L -c '%s	%Y	%Z' "/${r#/}" 2>/dev/null)" "$(owner "$r")"
}
dirs="/usr/local/sbin /usr/local/bin /usr/sbin /usr/bin"
[ -L /sbin ] || dirs="$dirs /sbin"
[ -L /bin ] || dirs="$dirs /bin"
for n in sshd ssh scp sftp ps top ls cat find stat awk grep netstat ss lsmod login su sudo passwd bash sh crontab curl wget; do
  for d in $dirs; do onebin "$n" "$d/$n"; done
done
for f in /lib/security/pam_unix.so /lib64/security/pam_unix.so /usr/lib/security/pam_unix.so /usr/lib64/security/pam_unix.so /lib/*-linux-gnu/security/pam_unix.so /usr/lib/*-linux-gnu/security/pam_unix.so /lib64/libc.so.6 /usr/lib64/libc.so.6 /lib/*-linux-gnu/libc.so.6 /usr/lib/*-linux-gnu/libc.so.6 /lib/ld-musl-*.so.1; do
  [ -L "${f%/*}" ] && continue
  onebin "${f##*/}" "$f"
done
