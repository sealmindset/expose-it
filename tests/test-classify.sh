#!/usr/bin/env bash
# classify.py decides each fixture name by its rule (references/states.md); the build writes the inventory, appendix,
# technical tables and CSIRT drafts from the data; the gate passes a filled pair and refuses one that drifts.
set -uo pipefail
cd "$(dirname "$0")/.."
R="$(pwd)"
t="$(mktemp -d)"; trap 'rm -rf "$t"' EXIT
export EXPOSE_IT_CONFIG="$t/cfg.json" EXPOSE_IT="$R/support" EXPOSE_IT_PDF=skip
P="$t/p"
python3 -I tests/fixtures/make_project.py "$P" "$t/cfg.json" >/dev/null
fail=0
check() { local name="$1"; shift; if "$@"; then echo "ok   $name"; else echo "FAIL $name"; fail=1; fi; }
python3 -I support/scripts/classify.py "$P" >/dev/null || { echo "FAIL classify.py"; exit 1; }
v() { python3 -I -c "
import json,sys
r={x['name']:x for x in json.load(open(sys.argv[1]+'/data/derived/inventory.json'))['names']}[sys.argv[2]]
cur=r
for k in sys.argv[3].split('.'): cur=cur[int(k)] if k.isdigit() else cur[k]
print(cur if not isinstance(cur,list) else len(cur))" "$P" "$1" "$2"; }
eq() { [ "$(v "$1" "$2")" = "$3" ] || { echo "     $1 $2 = $(v "$1" "$2"), want $3"; return 1; }; }

check "web: ALIVE"                      eq web.example.com state.value ALIVE
check "web: EXTERNAL (EASM saw 443 open yesterday)" eq web.example.com exposure.value EXTERNAL
check "web: IIS YES"                    eq web.example.com iis.value YES
check "web: OS from Defender"           eq web.example.com os.source "Defender for Endpoint"
check "web: hostname from Defender"     eq web.example.com hostname.value web01.corp.example
check "web: 1 device connected"         eq web.example.com accessed.devices 1
check "web: 1 user signed in"           eq web.example.com accessed.users 1
check "parked: PARKED (AS47846)"        eq parked.example.com state.value PARKED
check "oldalias: DANGLING (dead alias)" eq oldalias.example.com state.value DANGLING
check "gone: DANGLING (public control answered, nothing open; EASM's 400-day-old sighting ignored)" eq gone.example.com state.value DANGLING
check "intranet: ALIVE"                 eq intranet.example.com state.value ALIVE
check "intranet: INTERNAL"              eq intranet.example.com exposure.value INTERNAL
check "saas: NOT PROVEN (third party, never scanned)" eq saas.example.com state.value "NOT PROVEN"
check "saas: reason names the third party" bash -c "python3 -I -c \"import json,sys; r={x['name']:x for x in json.load(open('$P/data/derived/inventory.json'))['names']}['saas.example.com']; sys.exit(0 if 'third-party' in r['state']['reason'] and 'EXAMPLE-CLOUD' in r['state']['reason'] else 1)\""
check "nothing: NO RECORD"              eq nothing.example.com state.value "NO RECORD"
check "quiet: NOT PROVEN (internal control failed: result discarded, never DANGLING)" eq quiet.example.com state.value "NOT PROVEN"
check "the discarded port check is a gap" grep -q 'results for 1 address(es) discarded' "$P/data/derived/inventory.json"
check "the App Proxy 403 is a gap"      grep -q 'Application.Read.All' "$P/data/derived/inventory.json"

# ---- the generated files -------------------------------------------------------------------------------------
cp support/templates/build.sh support/templates/pdf.css "$P/" 2>/dev/null; mkdir -p "$P/scripts"; mv "$P/build.sh" "$P/pdf.css" "$P/scripts/"
cp support/templates/technical.md "$P/technical.md"
python3 -I support/scripts/inventory_build.py "$P" >/dev/null
python3 -I support/scripts/dm_build.py "$P" >/dev/null
V="$(tr -d '[:space:]' < VERSION)"
check "inventory.csv has a row per name" [ "$(($(wc -l < "$P/inventory.csv") - 1))" = 8 ]
check "every CSV row names the version" bash -c "tail -n +2 '$P/inventory.csv' | grep -c '/expose-it $V\$' | grep -qx 8"
check "appendix names the users (names go in the appendix)" grep -q 'alice@example.com' "$P/appendix.md"
check "appendix lists the NO RECORD name" grep -q '^- nothing.example.com$' "$P/appendix.md"
check "dm.md has the DANGLING and PARKED precautions and the IIS flag" bash -c "grep -q 'still in public DNS' '$P/dm.md' && grep -q 'domain-parking' '$P/dm.md' && grep -q 'internet-facing IIS host' '$P/dm.md'"
check "dm.md flags the live host with no Defender sensor, by address" grep -q 'Live hosts on 1 address under example.com, all ours, have no Defender sensor - intranet.example.com (10.1.2.3)' "$P/dm.md"
check "the no-sensor draft allows for appliances" grep -q 'or is an appliance watched another way' "$P/dm.md"
check "dm.md lead-in counts the messages from the records (3 open, 1 to confirm)" grep -q 'Found 4 areas .* - 3 that still leave us open and 1 to confirm' "$P/dm.md"
check "a DANGLING draft says nothing answered when checked" grep -q 'where nothing answered when checked' "$P/dm.md"
check "device evidence says it counts connections to the address" grep -q 'managed device(s) connected successfully to its address' "$P/appendix.md"

# ---- a filled pair passes the build; drift fails it ------------------------------------------------------------
python3 -I - "$P" <<'EOF'
import json, sys
p = sys.argv[1]
h = json.load(open(f"{p}/data/derived/headline.json"))
facts = "; ".join(f"{x['label']}: {x['value']}" for x in h if x["in_brief"])
open(f"{p}/briefing.md", "w").write(f"""# Example names: which are still in use

The detail is in the technical companion, technical.md; every name is in the appendix, appendix.md.

## What are we talking about?

Names under example.com, and whether anything still answers at each one.

## What is the problem?

{facts}.

## What happens if we don't fix it?

A name pointing at nothing can be taken over.

## Are there benefits beyond this?

A known list of what we own.

## What is involved in resolving it?

Remove dead records, onboard live hosts.

## What we are not claiming

Finding no evidence of a connection is not the same claim as no connection happening.
""")
t = open(f"{p}/technical.md").read()
import re
t = re.sub(r"<!--(?! /?expose-it:)(.*?)-->\n?", "", t, flags=re.S)
t = t.replace("<Zone>", "Example").replace("<version>", "test").replace("**/expose-it test.** Run of <date>: <what was asked>, a <N>-day window.", "Run of the fixture.")
open(f"{p}/technical.md", "w").write(t)
EOF
out="$(sh "$P/scripts/build.sh" 2>&1)"; rc=$?
check "the build passes a filled pair (exit $rc)" [ "$rc" = 0 ]
[ "$rc" = 0 ] || echo "$out" | sed 's/^/     /'
check "the build's first line names the version" bash -c "printf '%s\n' \"\$1\" | head -1 | grep -qF '/expose-it $V: building'" _ "$out"
check "dist/inventory.csv is written" [ -f "$P/dist/inventory.csv" ]
check "technical.md now holds the generated tables" grep -q '| ALIVE, IIS YES | 1 |' "$P/technical.md"

cp "$P/briefing.md" "$t/brief.ok"
sed -i.bak 's/is not the same claim as/differs from/' "$P/briefing.md"
check "the gate refuses a briefing without 'not the same'" bash -c "! sh '$P/scripts/build.sh' >/dev/null 2>&1"
cp "$t/brief.ok" "$P/briefing.md"
sed -i.bak 's/Names checked: 8/Names checked: 9/' "$P/briefing.md"
check "the pair check refuses a figure the companion does not have" bash -c "! sh '$P/scripts/build.sh' >/dev/null 2>&1"
cp "$t/brief.ok" "$P/briefing.md"
sed -i.bak 's/technical companion, technical.md;/technical companion;/' "$P/briefing.md"
check "the gate refuses a briefing that does not name technical.md" bash -c "! sh '$P/scripts/build.sh' >/dev/null 2>&1"
cp "$t/brief.ok" "$P/briefing.md"
python3 -I -c "import sys; p=sys.argv[1]+'/technical.md'; s=open(p).read(); open(p,'w').write(s.replace('<!-- expose-it:gaps -->','').replace('<!-- /expose-it:gaps -->',''))" "$P"
check "the build refuses a technical.md missing a table's markers" bash -c "! sh '$P/scripts/build.sh' >/dev/null 2>&1"
cp support/templates/briefing.md "$P/briefing.md"
check "the gate refuses an unfilled template" bash -c "! python3 -I support/scripts/check_expose.py '$P' >/dev/null 2>&1"

# IIS NO from Defender EASM: every port EASM saw open in the window names a server, none is IIS (and no Defender
# sensor holds the address). A second open port with no named server leaves it NOT PROVEN, naming what was seen.
easm_web() {  # <project> <extra open port or ''>
  python3 -I - "$1" "$2" <<'PY'
import glob, json, sys
p, extra = sys.argv[1], sys.argv[2]
def patch(name, fn):
    f = sorted(glob.glob(f"{p}/data/raw/*/{name}.json"))[-1]
    d = json.load(open(f)); fn(d); json.dump(d, open(f, "w"))
def hosts(d):
    a = d["result"]["web.example.com"]["asset"]
    a["webComponents"] = [{"name": "Cisco ASA VPN Login", "type": "Remote Access", "version": None,
                           "lastSeen": a["services"][0]["lastSeen"], "ports": [443]}]
    if extra:
        a["services"].append(dict(a["services"][0], port=int(extra)))
patch("easm_hosts", hosts)
for q in ("def_devices_by_ip", "def_iis_installed", "def_iis_running"):
    patch(q, lambda d: d.__setitem__("result", []))
PY
}
for case in no np; do
  rm -rf "$t/$case"; python3 -I tests/fixtures/make_project.py "$t/$case" "$t/cfg.json" >/dev/null
done
easm_web "$t/no" ""; easm_web "$t/np" 8443
python3 -I support/scripts/classify.py "$t/no" >/dev/null && python3 -I support/scripts/classify.py "$t/np" >/dev/null \
  || { echo "FAIL classify.py on the EASM web-component cases"; fail=1; }
P="$t/no"
check "web: IIS NO when EASM names every open port's server and none is IIS" eq web.example.com iis.value NO
check "web: that NO cites Defender EASM" eq web.example.com iis.evidence.0.source "Defender EASM"
P="$t/np"
check "web: an open port with no named server leaves IIS NOT PROVEN" eq web.example.com iis.value "NOT PROVEN"
names_seen() { [[ "$(v web.example.com iis.reason)" == *'Cisco ASA VPN Login'* ]]; }
check "web: the NOT PROVEN reason names what EASM did see" names_seen
exit $fail
