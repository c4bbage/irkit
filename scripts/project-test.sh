#!/usr/bin/env bash
# project-test.sh — real acceptance logic for irkit (docs/releases/0.1.md, A1–A13).
#   project-test.sh test     unit tests only (used by the regression check)
#   project-test.sh accept   everything; prints what passed, failed and was NOT RUN
# This file lives under scripts/ so an unattended implementer cannot edit the gate.
set -uo pipefail
cd "$(dirname "$0")/.."
mode="${1:-accept}"
fail=0; notrun=()
step() { printf '\n== %s ==\n' "$1"; }
bad()  { printf 'FAIL: %s\n' "$1"; fail=1; }

# Tests must never see the developer's real environment.
# Go's own caches are resolved first, so the build does not depend on HOME.
GOCACHE="$(go env GOCACHE)"; GOMODCACHE="$(go env GOMODCACHE)"; GOPATH="$(go env GOPATH)"
export GOCACHE GOMODCACHE GOPATH GOFLAGS=-mod=mod
export HOME="$(mktemp -d)"; export IRKIT_PLUGIN_DIR="$HOME/none"; unset IRKIT_CASE IRKIT_ROOT IRKIT_LANG
trap 'rm -rf "$HOME"' EXIT

if [ "$mode" = test ]; then
  go test ./... -count=1
  exit $?
fi

step "A1 format and static checks"
unformatted="$(gofmt -l cmd internal probes)"
[ -z "$unformatted" ] || bad "gofmt: $unformatted"
go vet ./... || bad "go vet"

step "A2–A7, A10–A12 unit tests"
out="$(go test ./... -count=1 -v 2>&1)"; rc=$?
printf '%s\n' "$out" | grep -E '^(ok|FAIL|---  ?FAIL|panic)' || true
[ $rc -eq 0 ] || { printf '%s\n' "$out" | grep -B2 -A25 -E '^--- FAIL' | head -150; bad "go test"; }
while IFS= read -r l; do [ -n "$l" ] && notrun+=("skipped test: $l"); done < <(printf '%s\n' "$out" | grep -E '^\s*--- SKIP' | sed -E 's/^\s*--- SKIP: //')

step "A9 single static binary for six platforms"
mkdir -p dist
for t in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64 windows/arm64; do
  os="${t%/*}"; arch="${t#*/}"; ext=""; [ "$os" = windows ] && ext=.exe
  CGO_ENABLED=0 GOOS="$os" GOARCH="$arch" go build -trimpath -ldflags "-s -w" -o "dist/irkit-$os-$arch$ext" ./cmd/irkit || bad "build $t"
done

step "A8 repository hygiene"
bash scripts/hygiene.sh; rc=$?
[ $rc -eq 0 ] || [ $rc -eq 3 ] || bad "hygiene"
[ $rc -eq 3 ] && notrun+=("private term list (IRKIT_PRIVATE_TERMS is not set)")

step "A3/A10 real probes in Linux containers"
if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
  bash scripts/container-test.sh || bad "container tests"
  bash scripts/container-ssh-test.sh; rc=$?
  [ $rc -eq 0 ] || [ $rc -eq 3 ] || bad "ssh transport against a real sshd"
  [ $rc -eq 3 ] && notrun+=("ssh transport against a real sshd (OpenSSH could not be installed in the container): TRN-11 verified with a fake ssh binary only")
else
  notrun+=("real probes in a Linux container (docker not available): PRB-22, TRN-12 and probe portability are NOT verified by this run")
fi

step "A13 every contract id has a test or is listed as unverified"
bash scripts/contract-ids.sh || bad "contract ids"

step "golden samples (A11)"
if ls golden/good/*/expect.yaml golden/bad/*/expect.yaml >/dev/null 2>&1; then
  notrun+=("golden runner: samples exist but the comparison is not implemented yet")
else
  notrun+=("golden samples (A11): none yet; expect.yaml files are written by a human")
fi

printf '\n== summary ==\n'
if [ ${#notrun[@]} -gt 0 ]; then printf 'NOT RUN: %s\n' "${notrun[@]}"; fi
if [ $fail -eq 0 ]; then echo "ACCEPT: pass (see NOT RUN above; not run is not passed)"; else echo "ACCEPT: FAIL"; fi
exit $fail
