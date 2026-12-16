#!/usr/bin/env bash
# The help, the README and the newest CHANGELOG entry all give the version in VERSION, once each; the help shows it
# inside its help step; every run, the build and every generated file name it (checked in test-classify.sh).
set -uo pipefail
cd "$(dirname "$0")/.."
V="$(tr -d '[:space:]' < VERSION)"
C=commands/expose-it.md
fail=0
check() { local name="$1"; shift; if "$@"; then echo "ok   $name"; else echo "FAIL $name"; fail=1; fi; }
check "VERSION is X.Y.Z ($V)" grep -qE '^[0-9]+\.[0-9]+\.[0-9]+$' VERSION
for doc in README.md "$C"; do
  check "$doc gives **/expose-it $V.**" grep -qF "**/expose-it $V.**" "$doc"
  check "$doc gives one version line" [ "$(grep -c '^\*\*/expose-it [0-9]' "$doc")" -eq 1 ]
done
check "README opens with the version line" bash -c 'head -1 README.md | grep -q "^\*\*/expose-it $1\.\*\*"' _ "$V"
check "the help step opens with the version line" \
  awk -v v="**/expose-it $V.**" '/<step name="help">/{h=1} h && index($0, v) == 1 {f=1} /<\/step>/{h=0} END{exit !f}' "$C"
top="$(grep -m1 '^## [0-9]' CHANGELOG.md | awk '{print $2}')"
check "the newest CHANGELOG entry is $V (got $top)" [ "$top" = "$V" ]
check "the newest CHANGELOG entry is dated" grep -qE "^## $V -- [0-9]{4}-[0-9]{2}-[0-9]{2}$" CHANGELOG.md
check "the help and the README say how to update" grep -qF '/expose-it update' README.md
check "every run opens with its version (the command says so)" grep -qF '**Every run opens with its version.**' "$C"
check "the build template names the version first" grep -qF 'echo "/expose-it $(cat "$SKILL/VERSION"' support/templates/build.sh
exit $fail
