#!/usr/bin/env bash
# check_pair.py: a headline value is found whether the document writes it bare (1098) or with thousands separators
# (1,098), as the generated counts table does; a value that is absent still fails; a briefing number that the companion
# lacks still fails; and the briefing must name the companion. No network.
set -uo pipefail
cd "$(dirname "$0")/.."
t="$(mktemp -d)"; trap 'rm -rf "$t"' EXIT
fail=0
ok()  { echo "ok   $1"; }
bad() { echo "FAIL $1"; fail=1; }
cp_() { python3 -I support/scripts/check_pair.py "$t/briefing.md" "$t/technical.md" "$t/headline.json" > "$t/out" 2>&1; }

cat > "$t/headline.json" <<'J'
[{"label": "Names checked", "value": 1098, "in_brief": true},
 {"label": "PARKED", "value": 0, "in_brief": true},
 {"label": "Managed devices", "value": 772, "in_brief": true}]
J
printf '| Names checked | 1,098 |\n| PARKED | 0 |\n772 devices; 12,345 rows\n' > "$t/technical.md"
printf 'We checked 1,098 names; 0 are parked; 772 devices. See technical.md.\n' > "$t/briefing.md"
if cp_; then ok "1,098 in both documents matches the headline value 1098"; else bad "1,098 matches 1098: $(cat "$t/out")"; fi

printf 'We checked 1098 names; 0 are parked; 772 devices. See technical.md.\n' > "$t/briefing.md"
if cp_; then ok "a bare 1098 still matches"; else bad "bare 1098: $(cat "$t/out")"; fi

printf 'We checked 11,098 names; 0 are parked; 772 devices. See technical.md.\n' > "$t/briefing.md"
if cp_; then bad "11,098 must not count as 1,098"; else grep -q "Names checked '1098' missing from briefing.md" "$t/out" && ok "11,098 does not count as 1,098" || bad "11,098 reason: $(cat "$t/out")"; fi

printf 'We checked 1,098.5 names; 0 are parked; 772 devices. See technical.md.\n' > "$t/briefing.md"
if cp_; then bad "1,098.5 must not count as 1,098"; else ok "1,098.5 does not count as 1,098"; fi

printf 'We checked 1,098 names; 0 are parked; 772 devices; 999 more. See technical.md.\n' > "$t/briefing.md"
if cp_; then bad "a briefing number missing from the companion must fail"; else grep -q "briefing number '999' not found" "$t/out" && ok "a briefing number the companion lacks still fails" || bad "999 reason: $(cat "$t/out")"; fi

printf 'We checked 1,098 names; 0 are parked; 772 devices.\n' > "$t/briefing.md"
if cp_; then bad "a briefing that does not name the companion must fail"; else grep -q "does not name the companion" "$t/out" && ok "the briefing must name the companion" || bad "companion reason: $(cat "$t/out")"; fi

exit $fail
