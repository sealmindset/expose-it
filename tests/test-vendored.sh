#!/usr/bin/env bash
# Files copied from threats-it stay exactly as copied: each one's SHA-256 equals the one in support/VENDORED.md.
set -uo pipefail
cd "$(dirname "$0")/.."
sha() { if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | cut -d' ' -f1; else shasum -a 256 "$1" | cut -d' ' -f1; fi; }
fail=0; n=0
while IFS='|' read -r _ file _ hash _; do
  file="$(echo "$file" | xargs)"; hash="$(echo "$hash" | xargs)"
  case "$file" in support/*) ;; *) continue ;; esac
  n=$((n + 1))
  if [ "$(sha "$file")" = "$hash" ]; then echo "ok   $file unchanged"; else echo "FAIL $file differs from VENDORED.md"; fail=1; fi
done < support/VENDORED.md
[ "$n" -ge 6 ] || { echo "FAIL VENDORED.md lists $n files, expected 6"; fail=1; }
exit $fail
