#!/usr/bin/env bash
# contract-ids.sh — every numbered promise in docs/contracts has a test that
# names it, or is listed in the "未验证" section of the release file (A13).
set -uo pipefail
cd "$(dirname "$0")/.."
release="${1:-docs/releases/0.1.md}"
ids="$(grep -h -o -E '^\| *(CLI|ENV|PRB|TRN|EVD|ANL|SAF)-[0-9]{2} ' docs/contracts/*.md | grep -o -E '[A-Z]{3}-[0-9]{2}' | sort -u)"
tested="$(grep -r -h -o -E '\b(CLI|ENV|PRB|TRN|EVD|ANL|SAF)-?[0-9]{2}\b' --include='*_test.go' internal cmd 2>/dev/null; grep -h -o -E '\b(CLI|ENV|PRB|TRN|EVD|ANL|SAF)-[0-9]{2}\b' scripts/container-test.sh scripts/container-ssh-test.sh scripts/hygiene.sh 2>/dev/null)"
tested="$(printf '%s\n' "$tested" | sed -E 's/^([A-Z]{3})([0-9]{2})$/\1-\2/' | sort -u)"
unverified="$(awk '/^## 未验证/{f=1} f' "$release" | grep -o -E '\b(CLI|ENV|PRB|TRN|EVD|ANL|SAF)-[0-9]{2}\b' | sort -u)"
missing=0; total=0; nt=0
for id in $ids; do
  total=$((total+1))
  if printf '%s\n' "$tested" | grep -q -x "$id"; then nt=$((nt+1)); continue; fi
  if printf '%s\n' "$unverified" | grep -q -x "$id"; then continue; fi
  echo "no test and not listed as unverified: $id"; missing=$((missing+1))
done
echo "contract ids: $total total, $nt with a test, $(printf '%s\n' "$unverified" | grep -c .) listed as unverified, $missing unaccounted"
[ $missing -eq 0 ]
