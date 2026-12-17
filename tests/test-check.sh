#!/usr/bin/env bash
# check.py: availability checks, not a scan. Against a local web server (127.0.0.1) whose Server header names IIS: the
# HEAD says what it is (user agent), an open port is ALIVE with what answered, a refused port is never DANGLING, the
# blackhole control answering discards everything, --dry-run touches nothing, a third party's address is refused.
set -uo pipefail
cd "$(dirname "$0")/.."
t="$(mktemp -d)"
srv=""
trap '[ -n "$srv" ] && kill "$srv" 2>/dev/null; wait "$srv" 2>/dev/null; rm -rf "$t"' EXIT
export EXPOSE_IT_CONFIG="$t/cfg.json" EXPOSE_IT_SCRATCH="$t"
S=support/scripts
fail=0
check() { local name="$1"; shift; if "$@"; then echo "ok   $name"; else echo "FAIL $name"; fail=1; fi; }
free() { python3 -I -c "import socket; s=socket.socket(); s.bind(('127.0.0.1', 0)); print(s.getsockname()[1]); s.close()"; }
OPEN="$(free)"; CLOSED="$(free)"; CLOSED2="$(free)"
python3 -I - "$OPEN" "$t/ua.txt" <<'PY' &
import http.server, sys
class H(http.server.BaseHTTPRequestHandler):
    server_version, sys_version = "Microsoft-IIS/10.0", ""
    def do_HEAD(self):
        with open(sys.argv[2], "a") as f:
            f.write(self.headers.get("User-Agent", "") + "\n")
        self.send_response(200); self.end_headers()
    def log_message(self, *a):
        pass
http.server.HTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
PY
srv=$!
for _ in $(seq 1 50); do python3 -I -c "import socket,sys; socket.create_connection(('127.0.0.1', int(sys.argv[1])), 0.2)" "$OPEN" 2>/dev/null && break; sleep 0.1; done

# a project where quiet.example.com resolves (internally) to 127.0.0.1
mk() {
  python3 -I tests/fixtures/make_project.py "$1" "$t/cfg.json" >/dev/null
  python3 -I - "$1" <<'PY'
import glob, json, sys
f = sorted(glob.glob(sys.argv[1] + "/data/raw/dns-*/internal.json"))[-1]
d = json.load(open(f))
for n in ("quiet.example.com", "intranet.example.com"):   # every target on loopback: the test never leaves this Mac
    d["result"]["names"][n]["a"] = ["127.0.0.1"]
json.dump(d, open(f, "w"))
f = sorted(glob.glob(sys.argv[1] + "/data/raw/dns-*/controls.json"))[-1]
d = json.load(open(f)); d["result"]["internal_server"] = "127.0.0.1"; json.dump(d, open(f, "w"))
PY
  python3 -I $S/classify.py "$1" >/dev/null
}
fast=(--gap 0-0 --pause 0-0 --every 1000-1000 --timeout 1 --workers 2 --blackhole "127.0.0.1:$CLOSED2")
v() { python3 -I -c "
import json,sys
r={x['name']:x for x in json.load(open(sys.argv[1]+'/data/derived/inventory.json'))['names']}[sys.argv[2]]
cur=r
for k in sys.argv[3].split('.'): cur=cur[int(k)] if k.isdigit() else cur[k]
print(cur)" "$@"; }
res() { python3 -I -c "
import glob,json,sys
r=json.load(open(sorted(glob.glob(sys.argv[1]+'/data/raw/check-*/check.json'))[-1]))['result']
print(eval(sys.argv[2], {'r': r, 'h': {x['address']: x for x in r['hosts']}}))" "$@"; }

P="$t/p"; mk "$P"
out="$(python3 -I $S/check.py "$P" --dry-run --ports "$OPEN" 2>&1)"
check "--dry-run prints the heads-up and checks nothing" bash -c "printf '%s' \"\$1\" | grep -q 'availability checks from my Mac' && [ -z \"\$(ls -d '$P'/data/raw/check-* 2>/dev/null)\" ] && [ ! -s '$t/ua.txt' ]" _ "$out"
check "the plan says random order and gaps" bash -c "printf '%s' \"\$1\" | grep -q 'random order'" _ "$out"
check "a third party's address as a control is refused" bash -c "! python3 -I $S/check.py '$P' --control-public 198.51.100.7:443 ${fast[*]} >/dev/null 2>&1"

python3 -I $S/check.py "$P" --ports "$OPEN,$CLOSED" --http-ports "$OPEN" --control-internal "127.0.0.1:$OPEN" "${fast[@]}" >/dev/null 2>&1
check "the check is saved" [ -n "$(ls -d "$P"/data/raw/check-*/check.json 2>/dev/null)" ]
check "the HEAD says what it is (user agent)" grep -q "^expose-it/$(cat VERSION) availability check$" "$t/ua.txt"
check "the open port: open, with the HTTP answer" [ "$(res "$P" "[p['reason'] for p in h['127.0.0.1']['ports'] if p['port']==$OPEN][0]")" = "http-response" ]
check "the Server header is kept" [ "$(res "$P" "[p['service'].get('product') for p in h['127.0.0.1']['ports'] if p['port']==$OPEN][0]")" = "Microsoft-IIS/10.0" ]
check "the refused port: closed" [ "$(res "$P" "[p['state'] for p in h['127.0.0.1']['ports'] if p['port']==$CLOSED][0]")" = "closed" ]
check "the internal control answered every time" [ "$(res "$P" "r['vantage_checks']['internal_reachable']")" = "True" ]
check "the blackhole stayed silent" [ "$(res "$P" "r['vantage_checks']['proxy_answers']")" = "False" ]
check "a third party's address was never checked" [ "$(res "$P" "'198.51.100.7' in h")" = "False" ]
python3 -I $S/classify.py "$P" >/dev/null
check "quiet: ALIVE from the check" [ "$(v "$P" quiet.example.com state.value)" = ALIVE ]
has() { [[ "$(v "$1" "$2" "$3")" == *"$4"* ]]; }
check "quiet: the evidence says what answered" has "$P" quiet.example.com state.evidence http-response
check "quiet: IIS YES from the Server header" [ "$(v "$P" quiet.example.com iis.value)" = YES ]
cp support/templates/technical.md "$P/technical.md"
EXPOSE_IT="$PWD/support" python3 -I $S/inventory_build.py "$P" >/dev/null 2>&1
check "the coverage table names the availability check, not a SYN scan" grep -q '^| Availability check (a connection, a TLS handshake naming the host and one HEAD; ports [0-9, ]*) | 1 addresses |' "$P/technical.md"
check "the coverage table says nmap tier 2 did not run" grep -q '^| nmap tier 2 (service, OS, scripts) | not run |' "$P/technical.md"

# ---- paths: a split VPN sends some targets through the tunnel; each path needs its own controls --------------------
python3 -I - "$P" "$PWD/$S" <<'PY' || fail=1
import sys
sys.path.insert(0, sys.argv[2])
import check as K, scan_plan as SP, _expose as X
p = sys.argv[1]
inv = X.load_json(p, "data/derived/inventory.json")
routes = {"203.0.113.10": "en0", "203.0.113.20": "en0", "203.0.113.30": "utun5", "192.0.2.1": "en0"}
real_route_of = K.route_of
K.route_of = lambda ip, cache: cache.setdefault(ip, {"interface": routes.get(ip, "en0"), "source_address": "192.0.2.99"})["interface"]
SP.ours_blocks = lambda project: ["203.0.113.0/24"]
opt = K.Opt([p])
g = {x["interface"]: x for x in K.plan_groups(p, inv, opt, {"203.0.113.20": ["gone.example.com"], "203.0.113.30": ["far.example.com"]})}
en, ut = g.get("en0"), g.get("utun5")
ok1 = en and en["controls"].get("public", {}).get("ip") == "203.0.113.10" and en["blackhole"]["ip"] == "192.0.2.1"
ok2 = ut and "public" not in ut["controls"] and ut["blackhole"] is None
print(("ok   " if ok1 else "FAIL ") + "the local path gets a control and the blackhole on that path")
print(("ok   " if ok2 else "FAIL ") + "the tunnel path, with no control of its own, is not checked (the local control vouches for nothing there)")
routes["203.0.113.10"] = "utun5"
g = {x["interface"]: x for x in K.plan_groups(p, inv, opt, {"203.0.113.20": ["gone.example.com"], "203.0.113.30": ["far.example.com"]})}
ut = g["utun5"]
ok3 = ut["controls"].get("public", {}).get("ip") == "203.0.113.10" and (ut["blackhole"]["ip"], ut["blackhole"]["port"]) == ("203.0.113.10", 9)
print(("ok   " if ok3 else "FAIL ") + "a control on the tunnel path vouches for it; its blackhole is port 9 on that control (192.0.2.1 leaves another way)")
# no route can be read (a Linux runner without "route -n get", or a failed lookup): one path, still checked
K.route_of = real_route_of
SP.vantage = lambda ip: {"host": "runner", "error": "route lookup failed"}
g = K.plan_groups(p, inv, opt, {"203.0.113.20": ["gone.example.com"], "203.0.113.30": ["far.example.com"]})
ok4 = len(g) == 1 and g[0]["controls"].get("public", {}).get("ip") == "203.0.113.10" and g[0]["blackhole"] is not None
print(("ok   " if ok4 else "FAIL ") + "with no route readable, all addresses are one path: it gets its control and blackhole")
sys.exit(0 if ok1 and ok2 and ok3 and ok4 else 1)
PY

Q="$t/q"; mk "$Q"
python3 -I $S/check.py "$Q" --ports "$CLOSED" --control-internal "127.0.0.1:$OPEN" "${fast[@]}" >/dev/null 2>&1
python3 -I $S/classify.py "$Q" >/dev/null
check "a refused connection is never DANGLING" [ "$(v "$Q" quiet.example.com state.value)" = "NOT PROVEN" ]
check "the reason says it refused" has "$Q" quiet.example.com state.reason "refused the connection"

B="$t/b"; mk "$B"
bout="$(python3 -I $S/check.py "$B" --ports "$OPEN" --http-ports "$OPEN" --control-internal "127.0.0.1:$OPEN" \
  --gap 0-0 --pause 0-0 --every 1000-1000 --timeout 1 --workers 2 --blackhole "127.0.0.1:$OPEN" 2>&1)"
check "the blackhole answering marks a proxy" [ "$(res "$B" "r['vantage_checks']['proxy_answers']")" = "True" ]
check "with a proxy, the run never says a control failed, or that an open port still counts" \
  bash -c "! printf '%s' \"\$1\" | grep -qE 'CONTROL FAILED|an open port still counts' && printf '%s' \"\$1\" | grep -q 'open ports included'" _ "$bout"
check "with a proxy, what the controls did is kept apart (the internal control answered)" \
  [ "$(res "$B" "r['vantage_checks']['controls_answered']")" = "{'internal': True}" ]
python3 -I $S/classify.py "$B" >/dev/null
check "with a proxy, the results are discarded (quiet stays NOT PROVEN)" [ "$(v "$B" quiet.example.com state.value)" = "NOT PROVEN" ]
gaps() { python3 -I -c "import json,sys; print(json.dumps(json.load(open(sys.argv[1]+'/data/derived/inventory.json'))['gaps']))" "$1"; }
cov() { python3 -I -c "import json,sys; print(json.load(open(sys.argv[1]+'/data/derived/inventory.json'))['coverage']['port_check'].get(sys.argv[2]))" "$@"; }
check "a proxy's discard says the never-used address answered, not that the control failed" \
  bash -c "printf '%s' \"\$1\" | grep -q 'the never-used one included' && ! printf '%s' \"\$1\" | grep -q 'public control did not answer'" _ "$(gaps "$B")"
check "its remedy is a vantage where the never-used address stays silent" bash -c "printf '%s' \"\$1\" | grep -q 'never-used address stays silent'" _ "$(gaps "$B")"
check "its remedy names who grants the access" bash -c "printf '%s' \"\$1\" | grep -q 'granted by the team that runs it' && printf '%s' \"\$1\" | grep -q \"from the tunnel's administrator\"" _ "$(gaps "$B")"
check "addresses with no result left are not counted as checked" [ "$(cov "$B" check)" = "0" ]

# a re-check through a proxy never erases an earlier check whose controls answered: the verdict stands, the re-check is
# said apart (not as a gap in the verdict), and the address still counts once
C="$t/c"; mk "$C"
python3 -I $S/check.py "$C" --ports "$OPEN" --http-ports "$OPEN" --control-internal "127.0.0.1:$OPEN" "${fast[@]}" >/dev/null 2>&1
python3 -I $S/classify.py "$C" >/dev/null
before="$(v "$C" quiet.example.com state.value)"; n_before="$(cov "$C" check)"
sleep 1   # its own stamp: two checks in one second would share a folder
python3 -I $S/check.py "$C" --ports "$OPEN" --http-ports "$OPEN" --control-internal "127.0.0.1:$OPEN" \
  --gap 0-0 --pause 0-0 --every 1000-1000 --timeout 1 --workers 2 --blackhole "127.0.0.1:$OPEN" >/dev/null 2>&1
python3 -I $S/classify.py "$C" >/dev/null
check "a discarded re-check leaves the earlier verdict (ALIVE) standing" bash -c "[ '$before' = ALIVE ] && [ \"\$(python3 -I -c \"import json; print({x['name']:x for x in json.load(open('$C/data/derived/inventory.json'))['names']}['quiet.example.com']['state']['value'])\")\" = ALIVE ]"
check "the discarded re-check is said apart, with the earlier check standing" python3 -I -c "
import json,sys
g=[x for x in json.loads(sys.argv[1]) if x['source']=='Port check (re-check)']
sys.exit(0 if len(g)==1 and 'the earlier check of those addresses, whose controls answered, stands' in g[0]['not_read'] and 'never-used one included' in g[0]['not_read'] else 1)" "$(gaps "$C")"
check "the address counts once, and as a superseded re-check" bash -c "[ '$(cov "$C" check)' = '$n_before' ] && [ '$(cov "$C" check_superseded)' -ge 1 ]"
exit $fail
