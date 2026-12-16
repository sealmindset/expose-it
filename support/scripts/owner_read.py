#!/usr/bin/env python3
"""Who announces each public address that is not ours. Public routing data (RIPEstat), read-only.

  python3 -I owner_read.py <project>

For every non-private address DNS returned that is outside every EASM-confirmed block, RIPEstat's prefix overview
gives the announced prefix and the ASN that announces it, with the ASN's holder. One lookup per announced prefix:
an address inside a prefix already read is not looked up again. This is what decides PARKED (references/parking.json)
and names the owner of a third-party address (a cloud provider, a CDN, a former provider).

Writes data/raw/owner-<stamp>/owners.json: {address: {prefix, asns: [{asn, holder}]} or {error}}.
"""
import ipaddress
import json
import os
import sys
import time
import urllib.parse
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _expose as X  # noqa: E402

C = X.C
URL = "https://stat.ripe.net/data/prefix-overview/data.json?"
_ctx = C.tls()


def lookup(ip):
    for attempt in range(3):
        try:
            with urllib.request.urlopen(URL + urllib.parse.urlencode({"resource": ip}), timeout=20, context=_ctx) as r:
                d = json.load(r).get("data") or {}
            return {"prefix": d.get("resource"), "asns": [{"asn": a.get("asn"), "holder": a.get("holder")} for a in d.get("asns") or []]}
        except Exception as e:  # noqa: BLE001  (rate limit, timeout: wait and try again)
            last = type(e).__name__
            time.sleep(2 * (attempt + 1))
    return {"error": last}


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    project = sys.argv[1]
    dns = X.latest(project, "dns")
    views = [v["result"]["names"] for v in (X.read(dns, "public"), X.read(dns, "internal")) if v and v.get("http_status") == 200]
    if not views:
        sys.exit("expose-it: no DNS read in this project (run dns_read.py first)")
    blocks_rec = X.read(X.latest(project, "easm"), "easm_ipblocks")
    blocks = blocks_rec["result"] if blocks_rec and blocks_rec.get("http_status") == 200 else []
    ips = sorted({ip for v in views for r in v.values() if r.get("answered") for ip in r["a"] + r["aaaa"]
                  if X.ip_scope(ip, blocks) == "foreign"})
    od = X.outdir(project, "owner")
    print(f"/expose-it {X.version()}: owners of {len(ips)} third-party addresses (RIPEstat, public routing data)"
          + ("" if blocks else "; EASM blocks not read, so every public address counts as third-party"))
    owners, seen = {}, []
    for ip in ips:
        a = ipaddress.ip_address(ip)
        hit = next((s for s in seen if s["prefix"] and a in ipaddress.ip_network(s["prefix"], strict=False)), None)
        owners[ip] = dict(hit) if hit else lookup(ip)
        if not hit and "error" not in owners[ip] and owners[ip].get("prefix"):
            seen.append(owners[ip])
            time.sleep(1)
    bad = [ip for ip, o in owners.items() if "error" in o]
    C.save(od, "owners", "ripestat", {"what": "prefix-overview per announced prefix", "count": len(ips)}, 200, owners)
    if bad:
        C.failed(f"address owner ({len(bad)} of {len(ips)})", "RIPEstat", owners[bad[0]]["error"], "partial")
    C.finish()


if __name__ == "__main__":
    main()
