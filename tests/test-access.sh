#!/usr/bin/env bash
# Who reached a host, counted honestly: an Entra application reached by a name on the host's certificate counts for the
# host; a sign-in search that never ran is "not searched", never 0; a connection matched both by name and by address
# is one event, not two; a third party's address is described as what it is; each evidence fact is shown once.
# Synthetic projects only: no tenant, no network.
set -uo pipefail
cd "$(dirname "$0")/.."
R="$(pwd)"
t="$(mktemp -d)"; trap 'rm -rf "$t"' EXIT
export EXPOSE_IT_CONFIG="$t/cfg.json" EXPOSE_IT="$R/support" EXPOSE_IT_PDF=skip
fail=0
check() { local name="$1"; shift; if "$@"; then echo "ok   $name"; else echo "FAIL $name"; fail=1; fi; }

# ---- certificate names (entra_read.cert_names) ------------------------------------------------------------------
python3 -I - "$R/support/scripts" "$t/cert" <<'PY' || fail=1
import datetime, json, os, sys
sys.path.insert(0, sys.argv[1])
import entra_read as E
p = sys.argv[2]; d = f"{p}/data/raw/easm-20261216T000000Z"; os.makedirs(d)
now = datetime.datetime(2026, 12, 16, tzinfo=datetime.timezone.utc)
recent, old = "2026-12-10T00:00:00Z", "2025-01-01T00:00:00Z"
json.dump({"http_status": 200, "result": {
    "web.example.com": {"asset": {"sslCerts": [
        {"subject": ["web01.corp.example"], "sans": ["web.example.com", "*.example.com", "portal.example.net"], "lastSeen": recent},
        {"subject": ["retired.example.org"], "sans": [], "lastSeen": old}]}},
    "other.example.com": {"asset": {"sslCerts": [{"subject": ["portal.example.net"], "sans": [], "lastSeen": recent}]}},
    "unasked.example.com": {"asset": {"sslCerts": [{"subject": ["x.example.com"], "sans": [], "lastSeen": recent}]}}}},
    open(f"{d}/easm_hosts.json", "w"))
got = E.cert_names(p, {"web.example.com", "other.example.com"}, 30, now)
want = {"web01.corp.example": {"web.example.com"}, "portal.example.net": {"web.example.com", "other.example.com"}}
ok = got == want
print(("ok   " if ok else "FAIL ") + "certificate names: in-window, exact, not the host's own name, only asked hosts" + ("" if ok else f" (got {got})"))
sys.exit(0 if ok else 1)
PY

# ---- how an application links a host: by its own URL, or only through a certificate name --------------------------
python3 -I - "$R/support/scripts" <<'PY' || fail=1
import sys
sys.path.insert(0, sys.argv[1])
import entra_read as E
names = {"gw.example.com", "gw.example.net"}
certs = {"gw.example.net": {"gw.example.com"}}          # gw.example.com serves a certificate for gw.example.net
m = {}
E.add_match(m, "a1", "VPN", ["gw.example.net"], "app registration URLs", names, certs)
r = m["a1"]
ok1 = r["hosts"] == ["gw.example.com", "gw.example.net"] and r["cert_hosts"] == {"gw.example.com": ["gw.example.net"]}
print(("ok   " if ok1 else "FAIL ") + "a host only the certificate links says so; the named host does not" + ("" if ok1 else f" ({r})"))
E.add_match(m, "a1", "VPN", ["gw.example.com"], "service principal URLs", names, certs)
ok2 = m["a1"]["cert_hosts"] == {}
print(("ok   " if ok2 else "FAIL ") + "once another URL names that host directly, the certificate is no longer what links it" + ("" if ok2 else f" ({m['a1']})"))
sys.exit(0 if ok1 and ok2 else 1)
PY

# ---- the fixture project, patched per case ----------------------------------------------------------------------
mk() {  # <dir> <python patch body using patch(name, fn)>
  python3 -I tests/fixtures/make_project.py "$1" "$t/cfg.json" >/dev/null
  python3 -I - "$1" "$2" <<'PY'
import glob, json, sys
p, body = sys.argv[1], sys.argv[2]
def patch(name, fn):
    f = sorted(glob.glob(f"{p}/data/raw/*/{name}.json"))[-1]
    d = json.load(open(f)); fn(d); json.dump(d, open(f, "w"))
exec(body)
PY
  cp support/templates/technical.md "$1/technical.md"
  python3 -I support/scripts/classify.py "$1" >/dev/null && python3 -I support/scripts/inventory_build.py "$1" >/dev/null
}
head_of() { python3 -I -c "import json,sys; print({h['label']: h['value'] for h in json.load(open(sys.argv[1]+'/data/derived/headline.json'))}[sys.argv[2]])" "$1" "$2"; }
inv() { python3 -I -c "
import json,sys
r={x['name']:x for x in json.load(open(sys.argv[1]+'/data/derived/inventory.json'))['names']}[sys.argv[2]]
print(eval(sys.argv[3], {'r': r}))" "$1" "$2" "$3"; }

# base: one application names web, one user signed in
mk "$t/base" "pass" || { echo "FAIL build of the base case"; fail=1; }
check "an application names a host: the headline counts it" [ "$(head_of "$t/base" 'Names linked to an Entra application (directly or by certificate)')" = 1 ]
check "and the users who signed in are counted" [ "$(head_of "$t/base" 'Users who signed in')" = 1 ]
third() { [[ "$(inv "$t/base" saas.example.com "r['exposure']['reason']")" == *"outside our confirmed blocks"*"never checks them"* ]]; }
check "the third party's address is described as outside our blocks, never checked" third
n=$(grep -o 'port 443 open on web.example.com (internet-side scan)' "$t/base/technical.md" | wc -l | tr -d ' ')
check "each evidence fact appears once in the findings table (got $n)" [ "$n" = 1 ]

# an application linked to the host only through a name on its certificate: the evidence says so
mk "$t/certlink" 'patch("entra_matched", lambda d: d["result"]["app-1"].update({"cert_hosts": {"web.example.com": ["portal.example.net"]}, "direct_hosts": []}))' \
  || { echo "FAIL build of the certificate-link case"; fail=1; }
check "sign-ins reached only through a certificate name say so in the evidence" grep -q 'user(s) signed in successfully to Web portal (linked through portal.example.net, a name on the host.s certificate)' "$t/certlink/appendix.md"
check "a direct link adds no certificate note" bash -c "! grep -q 'linked through' '$t/base/appendix.md'"

# no application names any host: sign-ins were never searched
mk "$t/noapp" 'patch("entra_matched", lambda d: d.__setitem__("result", {}))
patch("entra_signins_WS", lambda d: (d.__setitem__("result", []), d["request"].__setitem__("why", "no application names a host")))' \
  || { echo "FAIL build of the no-application case"; fail=1; }
check "no application names a host: 0 names counted" [ "$(head_of "$t/noapp" 'Names linked to an Entra application (directly or by certificate)')" = 0 ]
check "and users who signed in reads 'not searched', not 0" [ "$(head_of "$t/noapp" 'Users who signed in')" = "not searched" ]
check "the counts table says not searched" grep -q '| Users who signed in (distinct, 30 days) | not searched' "$t/noapp/technical.md"
csv_users() { python3 -I -c "import csv,sys; print({r['name']: r['users_signed_in'] for r in csv.DictReader(open(sys.argv[1]+'/inventory.csv'))}[sys.argv[2]])" "$1" "$2"; }
check "inventory.csv says not searched for a host no application names" [ "$(csv_users "$t/noapp" web.example.com)" = "not searched" ]
check "and n/a for a name with no record" [ "$(csv_users "$t/noapp" nothing.example.com)" = "n/a" ]
check "inventory.csv counts the users where an application names the host" [ "$(csv_users "$t/base" web.example.com)" = 1 ]
routed() { [[ "$(inv "$t/base" saas.example.com "r['state']['reason']")" == *"routed by EXAMPLE-CLOUD"* ]]; }
check "a third party's address names who routes it, not an owner" routed
check "the outside-sources gap names who collects the logs" grep -q 'by the team that runs it' "$t/base/appendix.md"

# a connection matched by name to an address already counted is the same event
mk "$t/dup" 'patch("def_reached_by_name", lambda d: d.__setitem__("result", [
    {"Host": "web.example.com", "RemoteIP": "203.0.113.10", "DeviceId": "c1", "DeviceName": "laptop-a", "Events": 2,
     "First": d["run_at"], "Last": d["run_at"], "Ports": [443], "Accounts": ["alice@example.com"]},
    {"Host": "web.example.com", "RemoteIP": "198.51.100.99", "DeviceId": "c3", "DeviceName": "laptop-c", "Events": 4,
     "First": d["run_at"], "Last": d["run_at"], "Ports": [443], "Accounts": []}]))' \
  || { echo "FAIL build of the duplicate case"; fail=1; }
check "a device matched by name and address counts its events once (5, not 7)" \
  [ "$(inv "$t/dup" web.example.com "{d['device']: d['events'] for d in r['accessed']['devices']}['laptop-a']")" = 5 ]
check "a name-matched connection to another address still counts (4)" \
  [ "$(inv "$t/dup" web.example.com "{d['device']: d['events'] for d in r['accessed']['devices']}['laptop-c']")" = 4 ]
# per zone: a second domain gets its own row, and the zone's CAA record is shown
mk "$t/zones" 'import copy
def ctl(d):
    pub = d["result"]["public"]
    pub["example.com"]["caa"] = {"status": "NOERROR", "answer": [{"name": "example.com", "type": "CAA", "data": "0 issue digicert.com"}]}
    pub["example.org"] = dict(copy.deepcopy(pub["example.com"]), caa={"status": "NOERROR", "answer": []})
patch("controls", ctl)
def pub(d):
    d["result"]["names"]["www.example.org"] = {"answered": True, "status": "NXDOMAIN", "a": [], "aaaa": [], "cname": []}
patch("public", pub)
def internal(d):
    d["result"]["names"]["www.example.org"] = {"answered": True, "status": "NXDOMAIN", "a": [], "aaaa": [], "cname": []}
patch("internal", internal)
import json
f = p + "/data/curated/names.json"; n = json.load(open(f)); n["names"].append({"name": "www.example.org", "sources": ["list"]}); json.dump(n, open(f, "w"))' \
  || { echo "FAIL build of the two-zone case"; fail=1; }
check "the counts block has a row per zone" bash -c "grep -q '^| example.com | 8 |' '$t/zones/technical.md' && grep -q '^| example.org | 1 | 1 |' '$t/zones/technical.md'"
check "a zone's CAA record is shown" grep -q 'digicert.com' "$t/zones/technical.md"
check "a zone with no CAA says any authority may issue" grep -q '^| example.org .*none (any authority may issue)' "$t/zones/technical.md"

# a port check that ran but never reached one of our NOT PROVEN addresses leaves a gap that says how many
mk "$t/partial" 'def add(d):
    d["result"]["names"]["new.example.com"] = {"answered": True, "status": "NOERROR", "a": ["203.0.113.77"], "aaaa": [], "cname": []}
patch("public", add)
def addi(d):
    d["result"]["names"]["new.example.com"] = {"answered": True, "status": "NXDOMAIN", "a": [], "aaaa": [], "cname": []}
patch("internal", addi)
import json
f = p + "/data/curated/names.json"; n = json.load(open(f)); n["names"].append({"name": "new.example.com", "sources": ["list"]}); json.dump(n, open(f, "w"))' \
  || { echo "FAIL build of the partial-check case"; fail=1; }
check "an address no port check reached is a Port check gap" grep -q 'which ports answer on 1 of our address(es) left NOT PROVEN, which no port check reached' "$t/partial/appendix.md"
check "a gap's closing access never names a file of the skill" bash -c "! grep -q 'check\.py' '$t/partial/appendix.md' '$t/partial/technical.md'"
# a management port EASM saw open from the internet is kept with the verdict and is the first CSIRT draft
mk "$t/mgmt" 'import datetime
def add(d):
    now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    d["result"]["web.example.com"]["asset"]["services"].append({"port": 161, "portState": "open", "portStateSeen": now, "lastSeen": now})
patch("easm_hosts", add)
patch("def_devices_by_ip", lambda d: d.__setitem__("result", []))
patch("def_devices", lambda d: d.__setitem__("result", []))' || { echo "FAIL build of the management-port case"; fail=1; }
python3 -I support/scripts/dm_build.py "$t/mgmt" >/dev/null || { echo "FAIL dm_build on the management-port case"; fail=1; }
check "EXTERNAL keeps the ports EASM saw open" bash -c "python3 -I -c \"import json,sys; r={x['name']:x for x in json.load(open('$t/mgmt/data/derived/inventory.json'))['names']}['web.example.com']; sys.exit(0 if r['exposure']['ports']==[161,443] else 1)\""
check "the management port is the first draft, named" bash -c "grep -A3 '^## Message 1' '$t/mgmt/dm.md' | grep -q 'answers on a management port .*web.example.com (.*) port 161 (SNMP)'"
python3 -I support/scripts/dm_build.py "$t/partial" >/dev/null
check "a host raised for a management port is not repeated in the no-sensor draft" bash -c "! grep -q 'no Defender sensor - .*web.example.com' '$t/mgmt/dm.md'"
check "a public port alone raises no management lead" bash -c "[ -s '$t/partial/dm.md' ] && ! grep -q 'management port' '$t/partial/dm.md'"
exit $fail
