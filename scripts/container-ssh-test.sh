#!/usr/bin/env bash
# container-ssh-test.sh — the ssh transport against a real OpenSSH server.
# Client, server, keys and config all live inside one throwaway container;
# nothing from the developer's machine (keys, ssh config, agent) is used.
# covers: TRN-11 CLI-15
# exit 0 pass, 1 fail, 3 not run (OpenSSH could not be installed in the container)
set -uo pipefail
cd "$(dirname "$0")/.."
arch="$(docker info --format '{{.Architecture}}' 2>/dev/null)"
case "$arch" in aarch64|arm64) bin=dist/irkit-linux-arm64 ;; *) bin=dist/irkit-linux-amd64 ;; esac
[ -x "$bin" ] || { echo "missing $bin (build first)"; exit 1; }
inner='
set -u
fail() { echo "  FAIL: $1"; exit 1; }
apk add --no-cache openssh >/dev/null 2>&1 || exit 3
ssh-keygen -A >/dev/null
mkdir -p /root/.ssh && chmod 700 /root/.ssh
ssh-keygen -q -t ed25519 -N "" -f /root/.ssh/id_ed25519
cp /root/.ssh/id_ed25519.pub /root/.ssh/authorized_keys
sed -i "s/^root:!/root:*/" /etc/shadow
/usr/sbin/sshd -p 2222 -o PermitRootLogin=prohibit-password -o PasswordAuthentication=no
sleep 0.5
ssh-keyscan -p 2222 127.0.0.1 2>/dev/null > /root/.ssh/known_hosts
printf "line one\nline two\n" > /var/log/sample.log
mkdir -p /case && cd /case && export IRKIT_ROOT=/case/cases
irkit case init SSH-1 >/dev/null || fail "case init"
irkit host triage root@127.0.0.1:2222 --via ssh --format json > t.json 2> t.err; code=$?
[ $code -eq 0 ] || { cat t.json t.err; fail "triage over ssh exited $code"; }
grep -q "\"sections_expected\":16,\"sections_seen\":16" t.json || fail "triage over ssh is incomplete"
irkit pull root@127.0.0.1:2222 /var/log/sample.log --via ssh --format json > p.json 2> p.err; code=$?
[ $code -eq 0 ] || { cat p.json p.err; fail "pull over ssh exited $code"; }
grep -q "\"lines\":2" p.json || fail "pulled file has the wrong line count"
[ -z "$(ls /tmp)" ] || fail "ssh run left files in /tmp on the target: $(ls /tmp)"
# wrong key: must be do_not_retry (exit 6), and must not prompt
mv /root/.ssh/id_ed25519 /root/.ssh/id_ed25519.off
ssh-keygen -q -t ed25519 -N "" -f /root/.ssh/id_ed25519
irkit host triage root@127.0.0.1:2222 --via ssh --format json > d.json 2>/dev/null </dev/null; code=$?
[ $code -eq 6 ] || { cat d.json; fail "authentication failure exited $code, want 6"; }
# nothing listening: transport_error (exit 3)
irkit host triage root@127.0.0.1:2299 --via ssh --format json > r.json 2>/dev/null; code=$?
[ $code -eq 3 ] || { cat r.json; fail "connection refused exited $code, want 3"; }
echo "  ok: triage and pull over real sshd; auth failure -> 6; refused -> 3"
'
echo "-- alpine + openssh"
docker run --rm -v "$PWD/$bin:/usr/local/bin/irkit:ro" alpine:3 sh -c "$inner"
