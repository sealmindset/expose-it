#!/usr/bin/env bash
# The port check: the plan scans only our NOT PROVEN addresses, adds its controls, never a third party's address; the
# reader parses nmap's XML, judges each control, and refuses what is not a finished nmap result. No scan is run.
set -uo pipefail
cd "$(dirname "$0")/.."
t="$(mktemp -d)"; trap 'rm -rf "$t"' EXIT
export EXPOSE_IT_CONFIG="$t/cfg.json" EXPOSE_IT_SCRATCH="$t/scratch"
mkdir -p "$t/scratch"
P="$t/p"; S=support/scripts
python3 -I tests/fixtures/make_project.py "$P" "$t/cfg.json" >/dev/null
python3 -I $S/classify.py "$P" >/dev/null
fail=0
check() { local name="$1"; shift; if "$@"; then echo "ok   $name"; else echo "FAIL $name"; fail=1; fi; }

out="$(python3 -I $S/scan_plan.py "$P" tier1 2>&1)"
plan="$(ls -d "$P"/data/curated/scan-tier1-*/plan.json | tail -1)"
tg="$(dirname "$plan")/targets.txt"
check "the plan prints nmap through the macOS administrator prompt" bash -c "printf '%s' \"\$1\" | grep -q \"^osascript -e 'do shell script \\\"[^ ]*nmap -sS -Pn -n -T2\"" _ "$out"
check "the plan never prints sudo" bash -c "! printf '%s' \"\$1\" | grep -q 'sudo'" _ "$out"
check "the time estimate counts -T2's 0.4 s between probes" bash -c "printf '%s' \"\$1\" | grep -q 'waits 0.4 s between probes'" _ "$out"
check "the plan prints a heads-up draft" bash -c "printf '%s' \"\$1\" | grep -q 'never sent by the skill'" _ "$out"
check "targets: our NOT PROVEN private addresses" bash -c "grep -qx 10.1.2.3 '$tg' && grep -qx 10.1.2.4 '$tg'"
check "targets: the internal control (the internal resolver)" grep -qx 10.0.0.53 "$tg"
check "targets: never the third party's address" bash -c "! grep -q 198.51.100.7 '$tg'"
check "targets: nothing already decided (web, gone)" bash -c "! grep -qE '203.0.113.(10|20)' '$tg'"
check "the plan names the excluded third-party address and why" grep -q '"why": "foreign address: not ours to scan"' "$plan"
check "tier 1 is marked stealthy" grep -q '"stealthy": true' "$plan"

python3 -I -c "import json,sys; c=json.load(open(sys.argv[1])); c['public_control']='198.51.100.7:443'; json.dump(c, open(sys.argv[1],'w'))" "$t/cfg.json"
python3 -I -c "
import json,sys
p=sys.argv[1]+'/data/derived/inventory.json'; inv=json.load(open(p))
for r in inv['names']:
    if r['name']=='gone.example.com': r['state']['value']='NOT PROVEN'; r['iis']['value']='NOT PROVEN'
json.dump(inv, open(p,'w'))" "$P"
check "a public_control outside our blocks is refused" bash -c "! python3 -I $S/scan_plan.py '$P' tier1 >/dev/null 2>&1"
python3 -I -c "import json,sys; c=json.load(open(sys.argv[1])); c.pop('public_control'); json.dump(c, open(sys.argv[1],'w'))" "$t/cfg.json"
# the public control may come from EASM's host record (web.example.com: 443 open yesterday) when the address record
# has no open service -- the same sightings classify.py counts for EXTERNAL
# (its own copy of the project: two plans in one second would share a folder)
H="$t/h"; python3 -I tests/fixtures/make_project.py "$H" "$t/cfg.json" >/dev/null; python3 -I $S/classify.py "$H" >/dev/null
python3 -I -c "
import json,sys
p=sys.argv[1]+'/data/derived/inventory.json'; inv=json.load(open(p))
for r in inv['names']:
    if r['name']=='gone.example.com': r['state']['value']='NOT PROVEN'
json.dump(inv, open(p,'w'))" "$H"
pc_ip() { python3 -I -c "import json,sys; print(((json.load(open(sys.argv[1])).get('controls') or {}).get('public') or {}).get('ip',''))" \
  "$(ls -d "$H"/data/curated/scan-tier1-*/plan.json | tail -1)"; }
python3 -I $S/scan_plan.py "$H" tier1 >/dev/null 2>&1
check "a public control from EASM's host record (203.0.113.10:443)" [ "$(pc_ip)" = 203.0.113.10 ]
# a newer sighting on a UDP-typical port (161, SNMP) never becomes the control: a TCP check there fails even when the
# path is fine, and a failed control discards every result. The checked ports come first.
python3 -I - "$H" "$PWD/$S" <<'PY' || fail=1
import glob, json, sys
p, sd = sys.argv[1], sys.argv[2]
sys.path.insert(0, sd)
f = sorted(glob.glob(f"{p}/data/raw/*/easm_hosts.json"))[-1]
d = json.load(open(f)); svc = d["result"]["web.example.com"]["asset"]["services"]
newer = svc[0]["portStateSeen"][:10] + "T23:59:59Z"
svc += [dict(svc[0], port=161, portStateSeen=newer, lastSeen=newer), dict(svc[0], port=8443, portStateSeen=newer, lastSeen=newer)]
json.dump(d, open(f, "w"))
import scan_plan as SP
inv = json.load(open(f"{p}/data/derived/inventory.json"))
tg = {"203.0.113.20": ["gone.example.com"]}
c1 = SP.pick_controls(p, inv, tg, [443, 80])["public"]["port"]
c2 = SP.pick_controls(p, inv, tg, [22])["public"]["port"]
ok = c1 == 443 and c2 == 8443
print(("ok   " if ok else "FAIL ") + "the control prefers a checked port (443) and never a UDP-typical one (161)" + ("" if ok else f" (got {c1}, {c2})"))
sys.exit(0 if ok else 1)
PY

# ---- the reader: tier 1 (SYN only), then tier 2 (service, scripts) on what tier 1 found open -------------------------
xml="$(python3 -I -c "import json,sys; print(json.load(open(sys.argv[1]))['xml'])" "$plan")"
hostx() { printf '<host><status state="up" reason="user-set"/><address addr="%s" addrtype="ipv4"/><ports><extraports state="filtered" count="%s"/>%s</ports></host>' "$@"; }
openp() { printf '<port protocol="tcp" portid="%s"><state state="open" reason="syn-ack"/>%s</port>' "$1" "${2:-}"; }
finish='<runstats><finished time="2" timestr="Wed Dec 16 13:05:00 2026" summary="test" exit="success"/></runstats></nmaprun>'
head='<?xml version="1.0"?><nmaprun scanner="nmap" args="nmap (test)" start="1" startstr="Wed Dec 16 13:00:00 2026" version="7.95">'
{ echo "$head"; hostx 10.0.0.53 34 "$(openp 53)"; hostx 10.1.2.3 34 "$(openp 80)"; hostx 10.1.2.4 35 ""; echo "$finish"; } > "$xml"
out="$(python3 -I $S/scan_read.py "$P" "$xml" 2>&1)"
check "tier 1: the reader judges the internal control as answered" bash -c "printf '%s' \"\$1\" | grep -q 'internal_reachable answered'" _ "$out"
python3 -I $S/classify.py "$P" >/dev/null
v() { python3 -I -c "import json,sys; r={x['name']:x for x in json.load(open(sys.argv[1]+'/data/derived/inventory.json'))['names']}[sys.argv[2]]; print(r[sys.argv[3]]['value'])" "$P" "$1" "$2"; }
check "with the control answering, the silent private address is DANGLING" [ "$(v quiet.example.com state)" = DANGLING ]

out="$(python3 -I $S/scan_plan.py "$P" tier2 2>&1)"
plan2="$(ls -d "$P"/data/curated/scan-tier2-*/plan.json | tail -1)"
check "tier 2 targets only what tier 1 found open, plus its control" bash -c "[ \"\$(sort '$(dirname "$plan2")/targets.txt' | tr '\n' ' ')\" = '10.0.0.53 10.1.2.3 ' ]"
check "tier 2 carries the internal control too" grep -q '"internal"' "$plan2"
check "tier 2 is marked NOT stealthy" grep -q '"stealthy": false' "$plan2"
check "tier 2 runs service detection and the naming scripts" bash -c "printf '%s' \"\$1\" | grep -q -- '-sV --version-light -O --osscan-limit --script http-server-header'" _ "$out"
xml2="$(python3 -I -c "import json,sys; print(json.load(open(sys.argv[1]))['xml'])" "$plan2")"
ntlm='<script id="http-ntlm-info" output="..."><elem key="NetBIOS_Computer_Name">INTRA01</elem><elem key="DNS_Computer_Name">intra01.corp.example</elem><elem key="Product_Version">10.0.17763</elem></script>'
svc='<service name="http" product="Microsoft IIS httpd" version="10.0" ostype="Windows"/><script id="http-server-header" output="Microsoft-IIS/10.0"/>'
{ echo "$head"; hostx 10.0.0.53 0 "$(openp 53 '<service name="domain"/>')"; hostx 10.1.2.3 0 "$(openp 80 "$svc$ntlm")"; echo "$finish"; } > "$xml2"
out="$(python3 -I $S/scan_read.py "$P" "$xml2" 2>&1)"
check "tier 2: the reader judges its own internal control" bash -c "printf '%s' \"\$1\" | grep -q 'internal_reachable answered'" _ "$out"
python3 -I $S/classify.py "$P" >/dev/null
check "tier 2's IIS answer makes intranet IIS YES" [ "$(v intranet.example.com iis)" = YES ]
check "the server's own NTLM name is a hostname" grep -q 'intra01.corp.example' "$P/data/derived/inventory.json"
check "the NTLM build gives the OS" bash -c "[ \"\$(python3 -I -c \"import json; r={x['name']:x for x in json.load(open('$P/data/derived/inventory.json'))['names']}['intranet.example.com']; print(r['os']['value'])\")\" = 'Windows (build 10.0.17763)' ]"

echo '<html>not nmap</html>' > "$t/bad.xml"
check "a file that is not nmap's XML is refused" bash -c "! python3 -I $S/scan_read.py '$P' '$t/bad.xml' >/dev/null 2>&1"
sed 's#<runstats>.*</runstats>##' "$xml" > "$(dirname "$xml")/tier9.xml"
check "an unfinished scan (no runstats) is refused" bash -c "! python3 -I $S/scan_read.py '$P' '$(dirname "$xml")/tier9.xml' >/dev/null 2>&1"
cp "$xml" "$t/outside.xml"
check "an XML outside the project's data/raw is refused" bash -c "! python3 -I $S/scan_read.py '$P' '$t/outside.xml' >/dev/null 2>&1"

# a control that is also a target keeps its own result: only control-only addresses are set aside
Q="$t/q"; python3 -I tests/fixtures/make_project.py "$Q" "$t/cfg.json" >/dev/null; python3 -I $S/classify.py "$Q" >/dev/null
python3 -I $S/scan_plan.py "$Q" tier1 >/dev/null 2>&1
qplan="$(ls -d "$Q"/data/curated/scan-tier1-*/plan.json | tail -1)"
python3 -I -c "import json,sys; p=json.load(open(sys.argv[1])); p['targets']['10.0.0.53']=['resolver.example.com']; json.dump(p, open(sys.argv[1],'w'))" "$qplan"
qxml="$(python3 -I -c "import json,sys; print(json.load(open(sys.argv[1]))['xml'])" "$qplan")"
{ echo "$head"; hostx 10.0.0.53 34 "$(openp 53)"; hostx 10.1.2.3 34 "$(openp 80)"; echo "$finish"; } > "$qxml"
python3 -I $S/scan_read.py "$Q" "$qxml" >/dev/null 2>&1
ctl() { python3 -I -c "import json,sys; print(json.load(open(sys.argv[1]))['result']['control_ips'])" "$(dirname "$1")/tier1.json"; }
check "a control that is also a target is not set aside" [ "$(ctl "$qxml")" = "[]" ]
check "a control-only address is set aside" [ "$(ctl "$xml")" = "['10.0.0.53']" ]

# nmap ran as root from the scratch folder: scan_read copies the plan's scratch XML and log into data/raw, then reads it
Z="$t/z"; python3 -I tests/fixtures/make_project.py "$Z" "$t/cfg.json" >/dev/null; python3 -I $S/classify.py "$Z" >/dev/null
python3 -I $S/scan_plan.py "$Z" tier1 >/dev/null 2>&1
zplan="$(ls -d "$Z"/data/curated/scan-tier1-*/plan.json | tail -1)"
sx="$(python3 -I -c "import json,sys; print(json.load(open(sys.argv[1]))['scratch_xml'])" "$zplan")"
zx="$(python3 -I -c "import json,sys; print(json.load(open(sys.argv[1]))['xml'])" "$zplan")"
check "the scratch folder holds the targets, outside the project" bash -c "[ -s '$(dirname "$sx")/targets.txt' ] && [[ '$sx' != '$Z'* ]]"
{ echo "$head"; hostx 10.0.0.53 34 "$(openp 53)"; hostx 10.1.2.3 34 "$(openp 80)"; echo "$finish"; } > "$sx"
echo "Starting Nmap (test)" > "$(dirname "$sx")/nmap.log"
python3 -I $S/scan_read.py "$Z" "$sx" >/dev/null 2>&1
check "scan_read copies the scratch XML into data/raw and reads it" bash -c "[ -f '$zx' ] && [ -f '$(dirname "$zx")/tier1.json' ]"
check "nmap's log is kept beside it" [ -f "${zx%.xml}.log" ]

# --recheck: by default a DANGLING name's address is never a target (its verdict is settled); --recheck DANGLING adds our
# addresses behind it, never a third party's; NO RECORD and PARKED cannot be named (no address, or not ours)
python3 -I - "$PWD/$S" <<'PY' || fail=1
import sys
sys.path.insert(0, sys.argv[1])
import scan_plan as SP
def rec(name, state, ips, np=()):
    r = {"name": name, "ips": [{"ip": i, "scope": s} for i, s in ips]}
    for k in ("state", "iis", "os", "hostname"):
        r[k] = {"value": "NOT PROVEN" if k in np else "NA"}
    r["state"]["value"] = state if "state" not in np else "NOT PROVEN"
    return r
inv = {"names": [rec("dead.example.com", "DANGLING", [("203.0.113.30", "ours"), ("198.51.100.9", "foreign")]),
                 rec("open.example.com", "NOT PROVEN", [("10.1.2.3", "private")], np=("state",)),
                 rec("live.example.com", "ALIVE", [("203.0.113.40", "ours")])]}
t0, x0, _ = SP.pick_targets(inv)
t1, x1, w1 = SP.pick_targets(inv, ("DANGLING",))
t2, _, _ = SP.pick_targets(inv, SP.recheck_of(["p", "--recheck", "dangling,alive"]))
res = {
    "default: a DANGLING name's address is not a target": "203.0.113.30" not in t0 and set(t0) == {"10.1.2.3"},
    "--recheck DANGLING adds our address behind it": set(t1) == {"10.1.2.3", "203.0.113.30"},
    "--recheck says why: a re-check of DANGLING": w1.get("203.0.113.30") == {"re-check of DANGLING"},
    "--recheck never adds a third party's address": "198.51.100.9" not in t1 and any(e["ip"] == "198.51.100.9" for e in x1),
    "--recheck dangling,alive (any case) takes both": set(t2) == {"10.1.2.3", "203.0.113.30", "203.0.113.40"},
    "no --recheck flag: none": SP.recheck_of(["p", "--dry-run"]) == (),
}
for k, v in res.items():
    print(("ok   " if v else "FAIL ") + k)
for bad in (("PARKED",), ("NO RECORD",)):
    try:
        SP.pick_targets(inv, bad); print(f"FAIL --recheck {bad[0]} is refused")
    except SystemExit:
        print(f"ok   --recheck {bad[0]} is refused")
        continue
    res["refuse"] = False
sys.exit(0 if all(res.values()) else 1)
PY
exit $fail
