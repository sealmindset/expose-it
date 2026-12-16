#!/usr/bin/env python3
"""What DNS answers for every name, from the outside and from the inside. Read-only; no host is contacted.

  python3 -I dns_read.py <project>

Public view: DNS-over-HTTPS to the resolvers in the config ("doh", default dns.google then Cloudflare), A and AAAA.
  The answer carries the CNAME chain. From this network plain DNS to outside resolvers is blocked, so the public view
  is read over HTTPS; the resolver passes the zone's own authoritative answer through (its "Comment" names the server).
Internal view: dig against the private nameservers this Mac uses (scutil --dns), or the config's "internal_resolvers".
  No private nameserver (off the corporate network): the internal view is NOT ASSESSED, never "no record".
Controls, per view: the zone's SOA answers (the view can see the zone), and a random name that cannot exist
  (expose-it-probe-<random>) -- if it resolves, the zone has a wildcard and a guessed name's answer proves nothing.
PTR: every address either view returned, looked up in both views.
Route 53: when the config names an AWS profile, the hosted zone's record list is read (route53:ListResourceRecordSets).
  Without one it is recorded as not read, with the right that closes it.

Writes data/raw/dns-<stamp>/{public,internal,ptr,controls,route53}.json. A name whose lookup got no answer (timeout,
refused) is listed under "unanswered" in its view and stays NOT ASSESSED in that view.
"""
import concurrent.futures as cf
import ipaddress
import json
import os
import re
import secrets
import subprocess
import sys
import urllib.parse
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _expose as X  # noqa: E402

C = X.C
TYPES = {1: "A", 5: "CNAME", 28: "AAAA", 12: "PTR", 6: "SOA", 2: "NS"}
STATUS = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 5: "REFUSED"}
_ctx = C.tls()


def doh_one(resolvers, name, rtype):
    """One DoH lookup. Returns {"status", "answer": [{name,type,data}], "via", "server"} or {"error"}."""
    last = None
    for base in resolvers:
        url = f"{base}?{urllib.parse.urlencode({'name': name, 'type': rtype})}"
        req = urllib.request.Request(url, headers={"accept": "application/dns-json"})
        for _ in range(2):
            try:
                with urllib.request.urlopen(req, timeout=10, context=_ctx) as r:
                    j = json.load(r)
                return {"status": STATUS.get(j.get("Status"), str(j.get("Status"))),
                        "answer": [{"name": a.get("name", "").rstrip(".").lower(), "type": TYPES.get(a.get("type"), str(a.get("type"))),
                                    "data": str(a.get("data", "")).rstrip(".").lower()} for a in j.get("Answer") or []],
                        "via": urllib.parse.urlparse(base).hostname, "server": j.get("Comment", "")}
            except Exception as e:  # noqa: BLE001  (timeout, refused, bad JSON: try again, then the next resolver)
                last = type(e).__name__
    return {"error": last or "no answer"}


def private_resolvers(cfg):
    if cfg.get("internal_resolvers"):
        return list(cfg["internal_resolvers"])
    out = subprocess.run(["scutil", "--dns"], capture_output=True, text=True).stdout if sys.platform == "darwin" else ""
    if not out and os.path.isfile("/etc/resolv.conf"):
        out = open("/etc/resolv.conf", encoding="utf-8").read().replace("nameserver", "nameserver[0] :")
    ns = []
    for ip in re.findall(r"nameserver\[\d+\]\s*:\s*(\S+)", out):
        try:
            # a home router (192.168.x) or a loopback stub is not the corporate resolver
            if X.ip_scope(ip, []) == "private" and not ip.startswith(("192.168.", "127.")) and ip not in ns:
                ns.append(ip)
        except ValueError:
            continue
    return ns


def dig_batch(server, queries):
    """[(name, type)] -> {(name, type): {"status", "answer"}}. A query with no block in dig's output had no answer."""
    got = {}
    for part in X.chunks(queries, 200):
        lines = "\n".join(f"{n} {t}" for n, t in part) + "\n"
        try:
            r = subprocess.run(["dig", f"@{server}", "+tries=1", "+time=3", "+noall", "+comments", "+question", "+answer", "-f", "-"],
                               input=lines, capture_output=True, text=True, timeout=60 + 4 * len(part))
            text = r.stdout
        except (OSError, subprocess.TimeoutExpired):
            continue
        for block in text.split(";; Got answer:")[1:]:
            st = re.search(r"status: (\w+)", block)
            q = re.search(r"^;([^\s;]\S*)\s+IN\s+(\w+)\s*$", block, re.M)
            if not (st and q):
                continue
            key = (q.group(1).rstrip(".").lower(), q.group(2).upper())
            ans = []
            for m in re.finditer(r"^([^;\s]\S*)\s+\d+\s+IN\s+(\w+)\s+(.+)$", block, re.M):
                ans.append({"name": m.group(1).rstrip(".").lower(), "type": m.group(2), "data": m.group(3).strip().rstrip(".").lower()})
            got[key] = {"status": st.group(1), "answer": ans}
    return got


def view_record(a, aaaa):
    """Combine the A and AAAA lookups of one name into its view record."""
    if "error" in a and "error" in aaaa:
        return {"answered": False, "error": a.get("error")}
    main = a if "error" not in a else aaaa
    rec = {"answered": True, "status": main["status"], "cname": [], "a": [], "aaaa": []}
    for part in (a, aaaa):
        for x in part.get("answer", []):
            if x["type"] == "CNAME" and x not in rec["cname"]:
                rec["cname"].append(x)
            elif x["type"] == "A" and x["data"] not in rec["a"]:
                rec["a"].append(x["data"])
            elif x["type"] == "AAAA" and x["data"] not in rec["aaaa"]:
                rec["aaaa"].append(x["data"])
    if main.get("server"):
        rec["server"] = main["server"]
    return rec


def ptr_name(ip):
    return ipaddress.ip_address(ip).reverse_pointer


def route53(cfg, domains):
    prof = cfg.get("aws_profile")
    closes = "route53:ListHostedZonesByName and route53:ListResourceRecordSets on the hosted zone, granted by the AWS account owner"
    if not prof:
        return "not read", {"why": "no aws_profile in the config", "closes_it": closes}
    out = {}
    for d in domains:
        try:
            z = subprocess.run(["aws", "--profile", prof, "route53", "list-hosted-zones-by-name", "--dns-name", d, "--max-items", "1",
                                "--output", "json"], capture_output=True, text=True, timeout=60)
        except (OSError, subprocess.TimeoutExpired):
            return "no answer", {"why": "aws CLI did not answer", "closes_it": closes}
        if z.returncode != 0:
            return f"aws exit {z.returncode}", {"why": "the profile could not list hosted zones (signed out, or no right)", "closes_it": closes}
        zones = [h for h in json.loads(z.stdout).get("HostedZones", []) if h.get("Name", "").rstrip(".") == d]
        for h in zones:
            rr = subprocess.run(["aws", "--profile", prof, "route53", "list-resource-record-sets", "--hosted-zone-id", h["Id"],
                                 "--output", "json"], capture_output=True, text=True, timeout=600)
            if rr.returncode != 0:
                return f"aws exit {rr.returncode}", {"why": "the record list was refused", "closes_it": closes}
            out[d] = [{"name": r["Name"].rstrip(".").lower(), "type": r["Type"],
                       "values": [v["Value"] for v in r.get("ResourceRecords", [])],
                       "alias": (r.get("AliasTarget") or {}).get("DNSName")} for r in json.loads(rr.stdout).get("ResourceRecordSets", [])]
    return 200, out


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    project = sys.argv[1]
    cfg = X.config()
    names = [n["name"] for n in X.names(project)]
    domains = sorted({n.partition(".")[2] for n in names})
    od = X.outdir(project, "dns")
    print(f"/expose-it {X.version()}: DNS for {len(names):,} names, public (DNS over HTTPS) and internal (dig); no host is contacted")

    # --- controls: can each view see each zone, and does the zone answer every name (wildcard)? -------------
    probes = {d: f"expose-it-probe-{secrets.token_hex(4)}.{d}" for d in domains}
    resolvers = private_resolvers(cfg)
    controls = {"public": {}, "internal": {}, "internal_resolvers": resolvers, "doh": cfg["doh"]}
    for d in domains:
        soa = doh_one(cfg["doh"], d, "SOA")
        wc = doh_one(cfg["doh"], probes[d], "A")
        controls["public"][d] = {"soa": soa, "probe": probes[d], "probe_answer": wc,
                                 "wildcard": bool(wc.get("answer")) and wc.get("status") == "NOERROR"}
    internal_server = None
    for ns in resolvers:
        got = dig_batch(ns, [(d, "SOA") for d in domains] + [(probes[d], "A") for d in domains])
        if got:
            internal_server = ns
            for d in domains:
                p = got.get((probes[d], "A"), {})
                controls["internal"][d] = {"server": ns, "soa": got.get((d, "SOA"), {"error": "no answer"}), "probe": probes[d],
                                           "probe_answer": p or {"error": "no answer"},
                                           "wildcard": bool(p.get("answer")) and p.get("status") == "NOERROR"}
            break
    controls["internal_server"] = internal_server
    C.save(od, "controls", "dns", {"what": "SOA and a random name per zone, in each view"}, 200, controls)

    # --- public view ------------------------------------------------------------------------------------------
    public, unanswered = {}, []
    with cf.ThreadPoolExecutor(8) as ex:
        futs = {ex.submit(lambda n: (doh_one(cfg["doh"], n, "A"), doh_one(cfg["doh"], n, "AAAA")), n): n for n in names}
        for f in cf.as_completed(futs):
            n = futs[f]
            public[n] = view_record(*f.result())
            if not public[n]["answered"]:
                unanswered.append(n)
    public = {n: public[n] for n in names}
    C.save(od, "public", "dns", {"view": "public", "via": cfg["doh"], "types": ["A", "AAAA"]}, 200,
           {"names": public, "unanswered": sorted(unanswered)})
    if unanswered:
        C.failed(f"public DNS ({len(unanswered)} names)", "DNS over HTTPS", "no answer", "partial")

    # --- internal view ----------------------------------------------------------------------------------------
    internal, i_unanswered = {}, []
    if internal_server:
        got = dig_batch(internal_server, [(n, t) for n in names for t in ("A", "AAAA")])
        for n in names:
            a, aaaa = got.get((n, "A"), {"error": "no answer"}), got.get((n, "AAAA"), {"error": "no answer"})
            internal[n] = view_record(a, aaaa)
            if not internal[n]["answered"]:
                i_unanswered.append(n)
        C.save(od, "internal", "dns", {"view": "internal", "server": internal_server, "types": ["A", "AAAA"]}, 200,
               {"names": internal, "unanswered": i_unanswered})
        if i_unanswered:
            C.failed(f"internal DNS ({len(i_unanswered)} names)", "internal resolver", "no answer", "partial")
    else:
        C.save(od, "internal", "dns", {"view": "internal", "servers_tried": resolvers}, "not read",
               {"why": "no private nameserver answered (off the corporate network?)" if resolvers else "this Mac uses no private nameserver"})
        C.failed("internal DNS", "internal resolver", "no private nameserver answered" if resolvers else "none configured", "partial")

    # --- PTR for every address either view returned -------------------------------------------------------------
    ips = sorted({ip for v in (public, internal) for r in v.values() if r.get("answered") for ip in r["a"] + r["aaaa"]})
    ptr = {}
    with cf.ThreadPoolExecutor(8) as ex:
        res = dict(zip(ips, ex.map(lambda ip: doh_one(cfg["doh"], ptr_name(ip), "PTR"), ips)))
    i_ptr = dig_batch(internal_server, [(ptr_name(ip), "PTR") for ip in ips]) if internal_server and ips else {}
    for ip in ips:
        pub = res[ip]
        intr = i_ptr.get((ptr_name(ip), "PTR"), {"error": "no answer" if internal_server else "not read"})
        ptr[ip] = {"public": [a["data"] for a in pub.get("answer", []) if a["type"] == "PTR"] if "error" not in pub else None,
                   "internal": [a["data"] for a in intr.get("answer", []) if a["type"] == "PTR"] if "error" not in intr else None}
    C.save(od, "ptr", "dns", {"what": "PTR for every address, both views"}, 200, ptr)

    st, r53 = route53(cfg, domains)
    C.save(od, "route53", "dns", {"what": "Route 53 record list", "profile_set": bool(cfg.get("aws_profile"))}, st, r53)

    n_pub = sum(1 for r in public.values() if r.get("answered") and (r["a"] or r["aaaa"] or r["cname"]))
    n_int = sum(1 for r in internal.values() if r.get("answered") and (r["a"] or r["aaaa"] or r["cname"]))
    print(f"public: {n_pub:,} of {len(names):,} names have a record; internal: "
          + (f"{n_int:,} (server {internal_server})" if internal_server else "NOT ASSESSED") + f"; {len(ips):,} addresses")
    for d in domains:
        for v in ("public", "internal"):
            if controls[v].get(d, {}).get("wildcard"):
                print(f"WILDCARD: {d} answers any name in the {v} view, so a guessed name's answer there proves nothing")
    C.finish()


if __name__ == "__main__":
    main()
