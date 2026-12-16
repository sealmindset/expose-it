#!/usr/bin/env python3
"""What Defender External Attack Surface Management (EASM) already knows. GETs only; triggers no scan.

  python3 -I easm_read.py <project> zone      # confirmed IP blocks, and the host assets each pattern's prefix starts
  python3 -I easm_read.py <project> assets    # the host asset of every name that resolves, and of every public address

EASM is Microsoft's internet-side view of the organisation: it crawls and scans from outside, so a service it records
as open is the evidence that a name is externally exposed (references/states.md, "Exposure").

zone   data/raw/easm-<stamp>/easm_ipblocks.json   every confirmed ipBlock (our public address space)
       data/raw/easm-<stamp>/easm_zone_<prefix>.json   host assets whose name starts with the prefix (names.py add-zone)
assets data/raw/easm-<stamp>/easm_hosts.json   name -> {status, asset}; not in the inventory = a 404, or a 200 whose
                                               asset has no state (asset.in_inventory false: EASM's empty stub)
       data/raw/easm-<stamp>/easm_ips.json     address -> {status, asset}, for every non-private address DNS returned
       Both go into the newest easm-* folder when one exists from the zone step of the same run, else a new one.

The workspace is found with Resource Graph (microsoft.easm/workspaces). None readable: everything here is NOT ASSESSED.
"""
import concurrent.futures as cf
import os
import re
import sys
import urllib.parse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _expose as X  # noqa: E402

C = X.C
RES = "https://easm.defender.microsoft.com"
API = "api-version=2024-10-01-preview"


def workspace(od):
    st, ws = C.arg("resources | where type =~ 'microsoft.easm/workspaces' | project name, location, subscriptionId, resourceGroup")
    C.save(od, "easm_workspace", "resource_graph", {"query": "microsoft.easm/workspaces"}, st, ws)
    if st != 200:
        C.failed("EASM workspace", "Resource Graph", st)
        C.finish()
    if not ws:
        C.failed("EASM workspace", "Resource Graph", "none readable")
        C.finish()
    w = ws[0]
    return (f"https://{w['location']}.easm.defender.microsoft.com/subscriptions/{w['subscriptionId']}"
            f"/resourceGroups/{w['resourceGroup']}/workspaces/{w['name']}"), w["name"]


def list_assets(base, flt):
    url = f"{base}/assets?{API}&maxpagesize=100&filter={urllib.parse.quote(flt)}"
    out = []
    while url:
        st, r = C.http("GET", url, RES)
        if st != 200:
            return st, r
        out += r.get("value", [])
        url = r.get("nextLink")
    return 200, out


def last(states):
    s = sorted(states or [], key=lambda p: p.get("lastSeen") or "")[-1:]
    return s[0] if s else {}


def vals(xs):
    return [x.get("value") for x in xs][:10] if isinstance(xs, list) else None


def trim(a):
    s = a.get("asset", {})
    return {
        # EASM answers 200 with an empty stub for a name it does not track (seen 2026-12-16 for a name that does not
        # exist): only an asset with a state is in the inventory.
        "in_inventory": bool(a.get("state")),
        "kind": a.get("kind"), "name": a.get("name"), "state": a.get("state"),
        "firstSeen": s.get("firstSeen"), "lastSeen": s.get("lastSeen"),
        "ips": [{"ip": x.get("value"), "lastSeen": x.get("lastSeen"), "recent": x.get("recent")} for x in s.get("ipAddresses", [])],
        "hosts": [{"host": x.get("value"), "lastSeen": x.get("lastSeen")} for x in s.get("hosts", [])][:50],
        "asns": vals(s.get("asns")), "netRanges": vals(s.get("netRanges")),
        "registrantOrgs": vals(s.get("registrantOrgs")), "netNames": vals(s.get("netNames")),
        "webComponents": [{"name": c.get("name"), "type": c.get("type"), "version": c.get("version"), "lastSeen": c.get("lastSeen"),
                           "ports": sorted({p.get("port") for p in c.get("ports", []) if p.get("port")})}
                          for c in s.get("webComponents", [])],
        "services": [{"port": x.get("port"), "lastSeen": x.get("lastSeen"),
                      "portState": last(x.get("portStates")).get("value"), "portStateSeen": last(x.get("portStates")).get("lastSeen")}
                     for x in s.get("services", [])],
        "sslCerts": [{"subject": c.get("subjectCommonNames"), "sans": (c.get("subjectAlternativeNames") or [])[:20],
                      "issuer": c.get("issuerCommonNames"), "invalidAfter": c.get("invalidAfter"), "lastSeen": c.get("lastSeen")}
                     for c in s.get("sslCerts", [])],
    }


def get_asset(base, aid):
    st, r = C.http("GET", f"{base}/assets/{urllib.parse.quote(aid, safe='')}?{API}", RES)
    if st == 200:
        return {"status": 200, "asset": trim(r)}
    return {"status": st}


def zone(project):
    od = X.outdir(project, "easm")
    base, wname = workspace(od)
    st, blocks = list_assets(base, "kind = ipBlock AND state = confirmed")
    C.save(od, "easm_ipblocks", "easm", {"workspace": wname, "filter": "kind = ipBlock AND state = confirmed"}, st,
           sorted(a.get("name") for a in blocks) if st == 200 else blocks)
    if st != 200:
        C.failed("EASM confirmed IP blocks", "Defender EASM", st)
    doc = X.load_json(project, "data/curated/names.json") or {}
    for p in {x["prefix"] for x in doc.get("patterns", [])}:
        flt = f'kind = host AND name ^= "{p}"'
        st, hosts = list_assets(base, flt)
        safe = re.sub(r"[^0-9a-z]", "_", p) or "all"
        C.save(od, f"easm_zone_{safe}", "easm", {"workspace": wname, "filter": flt}, st,
               sorted(a.get("name") for a in hosts) if st == 200 else hosts)
        if st != 200:
            C.failed(f"EASM host listing '{p}'", "Defender EASM", st)
    C.finish()


def assets(project):
    dns = X.latest(project, "dns")
    pub, intr = X.read(dns, "public"), X.read(dns, "internal")
    if not pub:
        sys.exit("expose-it: no DNS read in this project (run dns_read.py first)")
    names = X.names(project)
    views = [v["result"]["names"] for v in (pub, intr) if v and v.get("http_status") == 200]
    has_record = {n for v in views for n, r in v.items() if r.get("answered") and (r["a"] or r["aaaa"] or r["cname"])}
    look = [n["name"] for n in names if n["name"] in has_record or "zone (Defender EASM)" in n["sources"]]
    ips = sorted({ip for v in views for r in v.values() if r.get("answered") for ip in r["a"] + r["aaaa"]
                  if X.ip_scope(ip, []) != "private"})
    od = X.latest(project, "easm") or X.outdir(project, "easm")
    base, wname = workspace(od)
    print(f"/expose-it {X.version()}: EASM assets for {len(look):,} names and {len(ips):,} public addresses (GETs only)")
    for kind, keys, prefix, fname in (("host", look, "host$$", "easm_hosts"), ("ipAddress", ips, "ipAddress$$", "easm_ips")):
        with cf.ThreadPoolExecutor(4) as ex:
            got = dict(zip(keys, ex.map(lambda k: get_asset(base, prefix + k), keys)))
        bad = [k for k, v in got.items() if v["status"] not in (200, 404)]
        C.save(od, fname, "easm", {"workspace": wname, "asset_kind": kind, "count": len(keys)}, 200, got)
        if bad:
            C.failed(f"EASM {kind} assets ({len(bad)} of {len(keys)})", "Defender EASM", got[bad[0]]["status"], "partial")
    C.finish()


def main():
    if len(sys.argv) != 3 or sys.argv[2] not in ("zone", "assets"):
        sys.exit(__doc__)
    (zone if sys.argv[2] == "zone" else assets)(sys.argv[1])


if __name__ == "__main__":
    main()
