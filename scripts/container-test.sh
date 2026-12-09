#!/usr/bin/env bash
# container-test.sh — run the real built-in probes inside throwaway Linux
# containers and check that they are read-only and portable.
# covers: PRB-39 PRB-40 PRB-44 PRB-45 PRB-47 PRB-05 PRB-10 PRB-22 PRB-30 PRB-31 PRB-37 PRB-38 CLI-22 CLI-23 SAF-25 PRB-32 PRB-33 PRB-34 PRB-35 TRN-10 TRN-12 SAF-20 CLI-13 CLI-14
set -uo pipefail
cd "$(dirname "$0")/.."
arch="$(docker info --format '{{.Architecture}}' 2>/dev/null)"
case "$arch" in aarch64|arm64) bin=dist/irkit-linux-arm64 ;; *) bin=dist/irkit-linux-amd64 ;; esac
[ -x "$bin" ] || { echo "missing $bin (build first)"; exit 1; }
images="${IRKIT_TEST_IMAGES:-debian:12 nginx:alpine rockylinux:9}"
rc=0
inner='
set -u
fail() { echo "  FAIL: $1"; exit 1; }
# --- plant artefacts a probe should notice (all inside this throwaway container) ---
# a copy of the shell: works for dash, bash and busybox (where sleep may be an applet or a wrapper script)
mkdir -p /tmp/.kw && cp "$(readlink -f /bin/sh)" /tmp/.kw/sh
/tmp/.kw/sh -c "while :; do sleep 600; done" & PID=$!
sleep 0.3; rm -rf /tmp/.kw
mkdir -p /etc/cron.d /root/.ssh /var/www/html
printf "*/2 * * * * root /usr/local/share/.cache.sh >/dev/null 2>&1\n" > /etc/cron.d/sync
printf "#!/bin/sh\n" > /tmp/x.sh; chmod 755 /tmp/x.sh
printf "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKE test@example.org\n" > /root/.ssh/authorized_keys
printf "<?php echo 1; ?>\n" > /var/www/html/new.php
printf "old-history-line\n" > /root/.bash_history
if command -v nginx >/dev/null 2>&1; then
  nginx >/dev/null 2>&1 || true
  # a second server installed under a non-default prefix: config, site root and logs all outside the usual places
  P=/opt/webx/nginx
  mkdir -p $P/conf/vhost $P/sbin $P/logs /srv/webroot/site /srv/weblogs
  cp "$(command -v nginx)" $P/sbin/nginx
  printf "worker_processes 1;\npid /run/webx.pid;\nerror_log logs/error.log;\nevents { worker_connections 64; }\nhttp { include vhost/*.conf; }\n" > $P/conf/nginx.conf
  printf "server {\n  listen 8081;\n  server_name site.example;\n  root /srv/webroot/site;\n  access_log /srv/weblogs/site_access.log;\n}\n" > $P/conf/vhost/site.conf
  for i in 1 2 3; do head -c 3000 /dev/zero | tr "\0" a > /srv/weblogs/site_access.log.$i; done
  head -c 90000 /dev/zero | tr "\0" b > /srv/weblogs/site_access.log
  printf "<?php echo 2; ?>\n" > /srv/webroot/site/planted.php
  $P/sbin/nginx -p $P -c $P/conf/nginx.conf || fail "could not start the prefix nginx"
  # paths the probe must refuse to follow, added after the server has read its config
  printf "include ../../../../etc/shadow;\ninclude vhost/site.conf;\n" >> $P/conf/vhost/site.conf
  WEBX=1
fi
# a system tool changed after installation, and a look-alike outside any package
if command -v dpkg >/dev/null 2>&1 || command -v rpm >/dev/null 2>&1; then
  printf x >> "$(readlink -f "$(command -v su)")"
  cp "$(command -v cat)" /usr/local/bin/ps
fi
mkdir -p /case && cd /case && export IRKIT_ROOT=/case/cases HOME=/root
irkit case init CT-1 >/dev/null || fail "case init"

snap() { find /tmp /var/tmp /dev/shm /root /etc /var/www /var/spool /usr/local /var/lib/dpkg /run /opt /srv -xdev 2>/dev/null | sort | while read -r f; do stat -c "%n %s %Y %a" "$f" 2>/dev/null; done; }
snap > /case/before.txt
cat /proc/mounts > /case/mounts-before.txt
# rpm rewrites lock and shared-memory files in its database directory when queried (disclosed in the result);
# the package data itself must not change.
rpmdb() { cat /var/lib/rpm/rpmdb.sqlite /var/lib/rpm/Packages /usr/lib/sysimage/rpm/rpmdb.sqlite 2>/dev/null | sha256sum; }
R1="$(rpmdb)"
H1="$(sha256sum /root/.bash_history)"

run() { # run <name> <args...>; prints JSON to /case/<name>.json
  name="$1"; shift
  irkit "$@" --format json > "/case/$name.json" 2> "/case/$name.err"; code=$?
  [ $code -eq 0 ] || { cat "/case/$name.json" "/case/$name.err"; fail "$name exited $code"; }
  grep -q "\"status\":\"ok\"" "/case/$name.json" || fail "$name status is not ok"
  [ "$(wc -c < "/case/$name.json")" -le 8000 ] || fail "$name output exceeds the budget"
}
has() { grep -q "\"code\":\"$2\"" "/case/$1.json" || { cat "/case/$1.json"; fail "$1: expected finding $2"; }; }

run identity    host probe local --via local --probe identity
run triage      host triage local --via local
run process     host probe local --via local --probe process --arg pid=$PID
run persistence host probe local --via local --probe persistence
run web         host probe local --via local --probe web --arg days=2
run container   host probe local --via local --probe container
run integrity   host probe local --via local --probe integrity

grep -q "\"sections_expected\":16,\"sections_seen\":16" /case/triage.json || fail "triage did not produce all 16 sections"
has triage sys.context
if command -v ss >/dev/null 2>&1 || command -v netstat >/dev/null 2>&1; then
  grep -rq "^CONN_TOTAL	[0-9]" /case/cases/CT-1 || fail "connections were not aggregated (awk on this image?)"
else
  grep -rq "^SKIP neither ss nor netstat" /case/cases/CT-1 || fail "no socket tool, and the connections section does not say so"
fi
grep -rq "^TAINT	[0-9]" /case/cases/CT-1 || fail "kernel taint value missing"
grep -rq "^MODDIR	" /case/cases/CT-1 || fail "kernel module part did not run"
# PRB-44: no probe may mount anything (tracefs auto-mounts when its debugfs path is touched)
cat /proc/mounts > /case/mounts-after.txt
[ "$(sha256sum < /case/mounts-before.txt)" = "$(sha256sum < /case/mounts-after.txt)" ] || fail "the mount table changed while probing"
if [ -n "${WEBX:-}" ]; then
  has web web.config
  has web web.logs
  has web web.log_outsized
  grep -q "/opt/webx/nginx/conf/nginx.conf" /case/web.json || fail "web: config under the non-default prefix not found"
  grep -rq "^R .* /srv/webroot/site/planted.php" /case/cases/CT-1 || { grep -rh -A40 "SEC:web_config" /case/cases/CT-1 | cut -c1-160 | head -60; fail "web: script under the discovered site root not found"; }
  grep -q "\"code\":\"web.recent_script\"" /case/web.json || fail "web: no recent script finding"
  grep -rq "^SKIPPATH	[1-9]" /case/cases/CT-1 || fail "web: the ../ include was not counted as skipped"
fi
has triage proc.exe_deleted
has triage cron.suspicious
has triage fs.tmp_executable
has triage ssh.keys_recent
has triage host.identity
has process proc.detail
has process proc.exe_deleted
has persistence cron.suspicious
has web web.recent_script
has triage hide.check
for c in hide.pid hide.module hide.listener; do
  if grep -q "\"code\":\"$c\"" /case/triage.json; then cat /case/triage.json; fail "clean container reported $c"; fi
done
grep -q "Absence of findings is not evidence of absence" /case/triage.json || fail "trust premise missing"
has integrity integrity.binaries
if command -v dpkg >/dev/null 2>&1 || command -v rpm >/dev/null 2>&1; then
  has integrity integrity.pkg_file_modified
  has integrity integrity.unowned_binary
  # exactly the two planted changes: a stock image must not produce more
  n=$(grep -o "\"code\":\"integrity.pkg_file_modified\"" /case/integrity.json | wc -l); [ "$n" -eq 1 ] || { cat /case/integrity.json; fail "$n modified-file findings, want 1"; }
  n=$(grep -o "\"code\":\"integrity.unowned_binary\"" /case/integrity.json | wc -l); [ "$n" -eq 1 ] || { cat /case/integrity.json; fail "$n unowned findings, want 1"; }
else
  grep -q "\"name\":\"pkg_verify\"" /case/integrity.json || fail "pkg_verify should be skipped without a package tool"
fi
grep -q "\"name\":\"container_list\"" /case/container.json || fail "container probe should skip without docker"

# --- read-only: nothing on the target changed (PRB-22, TRN-12, SAF-20) ---
snap > /case/after.txt
if [ "$(sha256sum < /case/before.txt)" != "$(sha256sum < /case/after.txt)" ]; then
  sort /case/before.txt /case/after.txt | uniq -u | head -20; fail "the probes changed files on the target"
fi
[ "$H1" = "$(sha256sum /root/.bash_history)" ] || fail "shell history changed"
[ "$R1" = "$(rpmdb)" ] || fail "the rpm database content changed"
if command -v rpm >/dev/null 2>&1; then grep -q "rpm updates lock and shared-memory files" /case/integrity.json || fail "rpm query not disclosed"; fi
# the evidence can be read back
ref="$(grep -o "e:[0-9TZ-]*-[0-9a-f]*/raw.out" /case/triage.json | head -n 1)"
irkit show "$ref" --lines 1-5 >/dev/null || fail "show failed"

# --- offline mode: the binary is copied onto the target, writes one bundle, which is imported elsewhere ---
# /dev/shm is often mounted noexec (it is in these containers): the binary goes to an executable
# location, the bundle still goes to memory-backed /dev/shm by default.
cp /usr/local/bin/irkit /tmp/irkit-copy
# the /dev/shm directory entry itself changes when the bundle is created in it
snap | grep -v "^/dev/shm " > /case/c-before.txt
( cd / && /tmp/irkit-copy collect --format json > /case/collect.json 2> /case/collect.err ); code=$?
[ $code -eq 0 ] || { cat /case/collect.json /case/collect.err; fail "collect exited $code"; }
snap | grep -v "^/dev/shm " | grep -v "^/dev/shm/irkit-collect-" > /case/c-after.txt
if [ "$(sha256sum < /case/c-before.txt)" != "$(sha256sum < /case/c-after.txt)" ]; then
  sort /case/c-before.txt /case/c-after.txt | uniq -u | head -20; fail "collect changed something other than its one bundle file"
fi
[ "$(ls /dev/shm | grep -c "^irkit-collect-")" -eq 1 ] || fail "collect must write exactly one file"
B="/dev/shm/$(ls /dev/shm | grep "^irkit-collect-")"
[ "$(stat -c %a "$B")" = 600 ] || fail "bundle mode is not 600"
SUM="$(grep -o "\"sha256\":\"[0-9a-f]*\"" /case/collect.json | cut -d\" -f4)"
[ "$SUM" = "$(sha256sum "$B" | cut -d" " -f1)" ] || fail "collect reported a different hash than the file has"
mkdir -p /analyst && cp "$B" /analyst/b.tar.gz && cd /analyst && export IRKIT_ROOT=/analyst/cases
irkit case init AN-1 >/dev/null || fail "case init (analyst)"
irkit import b.tar.gz --sha256 "$SUM" --format json --budget 60000 > imp.json 2> imp.err; code=$?
[ $code -eq 0 ] || { cat imp.json imp.err; fail "import exited $code"; }
for c in proc.exe_deleted cron.suspicious ssh.keys_recent integrity.binaries; do
  grep -q "\"code\":\"$c\"" imp.json || { cat imp.json; fail "import: expected finding $c"; }
done
if grep -q "/tmp/irkit-copy" imp.json; then cat imp.json; fail "the collector itself shows up in the findings"; fi
grep -q "caused by the collector itself" imp.json || { cat imp.json; fail "exclusion of the collector not stated"; }
grep -q "collected by irkit placed on the target" imp.json || fail "bundle note missing"
irkit import b.tar.gz --sha256 0000000000000000000000000000000000000000000000000000000000000000 >/dev/null 2>&1; [ $? -eq 5 ] || fail "a wrong hash must be refused"
cd /case
kill $PID 2>/dev/null
echo "  ok: 7 probes, expected findings present, target unchanged; collect wrote one file; import matched"
'
for img in $images; do
  echo "-- $img"
  docker run --rm -v "$PWD/$bin:/usr/local/bin/irkit:ro" "$img" sh -c "$inner" || rc=1
done
exit $rc
