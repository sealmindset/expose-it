#!/usr/bin/env bash
# Run every tests/test-*.sh on its own and list each one that fails. No tenant, no network, no sudo.
set -uo pipefail
cd "$(dirname "$0")/.."
failed=""; n=0
for t in tests/test-*.sh; do
  n=$((n + 1))
  if out="$(bash "$t" 2>&1)"; then echo "ok    $t"; else echo "FAIL  $t"; echo "$out" | sed 's/^/      /'; failed="$failed $t"; fi
done
if [ -n "$failed" ]; then echo "FAILED:$failed"; exit 1; fi
echo "all $n test files pass"
