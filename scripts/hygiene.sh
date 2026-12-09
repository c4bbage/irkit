#!/usr/bin/env bash
# hygiene.sh — nothing private in the repository.
# covers: SAF-22 SAF-23
# exit 0 clean, 1 violations, 3 clean but the private term list was not available.
set -uo pipefail
cd "$(dirname "$0")/.."
files="$(git ls-files -co --exclude-standard | grep -v -E '^(go\.sum|dist/)' )"
rc=0

# Every IPv4 literal must be a documentation, loopback or unspecified address.
hits="$(printf '%s\n' "$files" | tr '\n' '\0' | xargs -0 grep -n -o -E '\b[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\b' 2>/dev/null \
  | grep -v -E ':(192\.0\.2\.|198\.51\.100\.|203\.0\.113\.|127\.|0\.0\.0\.0$|255\.)' || true)"
if [ -n "$hits" ]; then echo "non-documentation IPv4 literals:"; printf '%s\n' "$hits" | head -40; rc=1; fi

# Credential-shaped content. Test fixtures use deliberately fake values and are excluded.
cred="$(printf '%s\n' "$files" | grep -v -E '(_test\.go$|/testdata/|^scripts/hygiene\.sh$)' | tr '\n' '\0' | xargs -0 grep -n -E \
  'AKIA[0-9A-Z]{16}|-----BEGIN [A-Z ]*PRIVATE KEY-----|glpat-[A-Za-z0-9_-]{20}|ghp_[A-Za-z0-9]{36}|xox[abprs]-[A-Za-z0-9-]{10,}' 2>/dev/null || true)"
if [ -n "$cred" ]; then echo "credential-shaped content:"; printf '%s\n' "$cred" | cut -c1-120 | head -20; rc=1; fi

# Private terms (internal domains, product and system names) live outside the repository.
if [ -n "${IRKIT_PRIVATE_TERMS:-}" ] && [ -r "$IRKIT_PRIVATE_TERMS" ]; then
  terms="$(printf '%s\n' "$files" | tr '\n' '\0' | xargs -0 grep -n -i -F -f "$IRKIT_PRIVATE_TERMS" 2>/dev/null || true)"
  if [ -n "$terms" ]; then echo "private terms found (file:line only):"; printf '%s\n' "$terms" | cut -d: -f1,2 | sort -u | head -40; rc=1; fi
  exit $rc
fi
echo "private term list: NOT RUN (set IRKIT_PRIVATE_TERMS to a file outside the repository)"
[ $rc -eq 0 ] && exit 3
exit $rc
