#!/usr/bin/env python3
"""One record per name, decided only from the saved reads (references/states.md). No network call.

  python3 -I classify.py <project>

Reads the newest dns-, easm-, owner-, defender- and entra- read sets, every nmap-*/tier1.json and tier2.json, the
config's window and references/parking.json. Writes:
  data/derived/inventory.json   {"version", "made", "window_days", "zone_label", "coverage", "gaps", "names": [record]}
  data/derived/headline.json    [{"label", "value", "in_brief"}]: the figures the report pair must carry (check_pair.py)

A record:
  name, sources, public_dns, internal_dns, dns {public, internal}, ips [{ip, views, scope, owner}],
  state     {value: NO RECORD | ALIVE | PARKED | DANGLING | NOT PROVEN, reason, evidence: [...]}
  exposure  {value: EXTERNAL | INTERNAL | NOT PROVEN | n/a, reason, evidence}
  iis       {value: YES | NO | NOT PROVEN | n/a, reason, evidence}
  os        {value (or NOT PROVEN / n/a), source, evidence}
  hostname  {value (or NOT PROVEN / n/a), source, all: [{value, source}]}
  accessed  {devices: [...], users: [...], inbound: [...], defender, entra}   (the window's successful access)
Evidence: {"source", "fact", "where" (where a reader looks for it themselves), "seen" (YYYY-MM-DD or "")}.
"""
import datetime as dt
import glob
import ipaddress
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _expose as X  # noqa: E402

IIS = re.compile(r"\bIIS\b|Internet Information Services|Microsoft-IIS", re.I)
NA = "n/a"
NP = "NOT PROVEN"


def ev(source, fact, where, seen=""):
    return {"source": source, "fact": fact, "where": where, "seen": (seen or "")[:10]}


def ok(rec):
    return bool(rec) and rec.get("http_status") == 200


def parse_t(s):
    if not s:
        return None
    try:
        return dt.datetime.fromisoformat(str(s).replace("Z", "+00:00"))
    except ValueError:
        return None


class Reads:
    def __init__(self, project):
        self.p = project
        d = X.latest(project, "dns")
        self.dns_dir = d
        self.pub, self.int = X.read(d, "public"), X.read(d, "internal")
        self.controls, self.ptr, self.r53 = X.read(d, "controls"), X.read(d, "ptr"), X.read(d, "route53")
        e = X.latest(project, "easm")
        self.easm_ws = X.read(e, "easm_workspace")
        self.blocks_rec = X.read(e, "easm_ipblocks")
        self.hosts, self.eips = X.read(e, "easm_hosts"), X.read(e, "easm_ips")
        self.owners = X.read(X.latest(project, "owner"), "owners")
        f = X.latest(project, "defender")
        self.def_dir = f
        self.dq = {n: X.read(f, n) for n in ("def_devices_by_ip", "def_devices", "def_iis_installed", "def_iis_running",
                                              "def_reached_by_ip", "def_reached_by_name", "def_inbound", "def_dns_lookups", "def_skipped")}
        g = X.latest(project, "entra")
        self.ent_dir = g
        self.matched = X.read(g, "entra_matched")
        self.apps_all, self.sps_all, self.proxy = X.read(g, "entra_apps_all"), X.read(g, "entra_sps_all"), X.read(g, "entra_app_proxy")
        self.signins = {os.path.basename(p)[len("entra_signins_"):-5]: X.read(g, os.path.basename(p)[:-5])
                        for p in sorted(glob.glob(os.path.join(g, "entra_signins_*.json")))} if g else {}
        self.nmap = {"tier1": [], "tier2": []}
        for t in ("tier1", "tier2"):
            for p in sorted(glob.glob(os.path.join(project, "data", "raw", "nmap-*", f"{t}.json"))):
                with open(p, encoding="utf-8") as fh:
                    self.nmap[t].append(json.load(fh))
        # an availability check (check.py) is both: which ports answered, and what answered on them
        for p in sorted(glob.glob(os.path.join(project, "data", "raw", "check-*", "check.json"))):
            with open(p, encoding="utf-8") as fh:
                rec = json.load(fh)
            self.nmap["tier1"].append(rec)
            self.nmap["tier2"].append(rec)


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    project = sys.argv[1]
    cfg = X.config()
    W = int(cfg.get("window_days") or 30)
    now = X.now()
    since = now - dt.timedelta(days=W)
    R = Reads(project)
    names = X.names(project)
    parking = json.load(open(os.path.join(X.SUPPORT, "references", "parking.json"), encoding="utf-8"))
    p_asn = {a: p["name"] for p in parking["providers"] for a in p["asns"]}
    p_net = [(ipaddress.ip_network(n), p["name"]) for p in parking["providers"] for n in p["prefixes"]]
    p_cname = [(s.lower(), p["name"]) for p in parking["providers"] for s in p["cname_suffixes"]]
    titles = [t.lower() for t in parking["title_patterns"]]
    blocks = R.blocks_rec["result"] if ok(R.blocks_rec) else []
    wname = (R.easm_ws["result"][0]["name"] if ok(R.easm_ws) and R.easm_ws["result"] else "(not read)")
    int_server = (R.controls["result"].get("internal_server") if ok(R.controls) else None) or "the internal resolver"
    pub = R.pub["result"]["names"] if ok(R.pub) else None
    intr = R.int["result"]["names"] if ok(R.int) else None
    ctl = R.controls["result"] if ok(R.controls) else {"public": {}, "internal": {}}

    def recent(s):
        t = parse_t(s)
        return bool(t) and t >= since

    # ---- coverage: what was read, what was not, and what closes each gap --------------------------------------
    gaps = []

    def gap(source, what, closes):
        gaps.append({"source": source, "not_read": what, "closes_it": closes})

    if pub is None:
        gap("Public DNS", "no public DNS answers were read", "DNS over HTTPS to a public resolver from this Mac")
    if intr is None:
        gap("Internal DNS", "no internal DNS answers were read", "running from the corporate network (a private resolver answering)")
    for v, rec in (("public", R.pub), ("internal", R.int)):
        if ok(rec) and rec["result"].get("unanswered"):
            gap(f"{v.capitalize()} DNS", f"{len(rec['result']['unanswered'])} names got no answer", "a re-run of the DNS read")
    if not ok(R.r53):
        why = (R.r53 or {}).get("result", {}) if R.r53 else {}
        gap("Route 53 zone listing", "the public zone's own record list (names no pattern guessed)",
            why.get("closes_it", "route53:ListResourceRecordSets on the hosted zone, granted by the AWS account owner"))
    gap("Internal zone listing", "the internal zone's own record list (internal names no pattern guessed)",
        "a read-only API key for the internal DNS service (Infoblox BloxOne DDI: DNS data, read), from the DDI administrator")
    if not ok(R.blocks_rec):
        gap("Defender EASM", "our confirmed public address blocks", "read access to the Defender EASM workspace")
    if not ok(R.hosts):
        gap("Defender EASM", "the internet-side view of each host (exposure)", "read access to the Defender EASM workspace")
    elif any(v["status"] not in (200, 404) for v in R.hosts["result"].values()):
        gap("Defender EASM", "some host assets did not answer", "a re-run of the EASM read")
    def_ok = {k: ok(v) for k, v in R.dq.items()}
    if R.def_dir is None:
        gap("Defender for Endpoint", "devices, OS, IIS and successful connections",
            "the Defender hunting app (ThreatHunting.Read.All) with its credentials file present")
    else:
        for k in ("def_devices_by_ip", "def_devices", "def_reached_by_ip", "def_reached_by_name"):
            if R.dq[k] is not None and not def_ok[k]:
                gap("Defender for Endpoint", f"query {k} ({R.dq[k].get('http_status')})", "a re-run of the Defender read")
    if R.ent_dir is None:
        gap("Entra sign-ins", "which users signed in to applications on the hosts", "Graph application read and a Log Analytics workspace with SigninLogs")
    else:
        if R.proxy and not ok(R.proxy):
            gap("Entra App Proxy", "which App Proxy applications publish the hosts",
                "Application.Read.All or Directory.Read.All (delegated) for the reader, granted by an Entra administrator")
        for wsn, rec in R.signins.items():
            if rec and not ok(rec):
                gap("Entra sign-ins", f"workspace {wsn} ({rec.get('http_status')})", "Log Analytics Reader on that workspace")
    if not R.nmap["tier1"]:
        gap("Port check", "which ports answer on our addresses that the passive reads left NOT PROVEN",
            "the skill's availability check from this Mac (a connection, a TLS handshake and one HEAD per address; no root)")
    gap("Unmanaged and outside sources", "access from devices without Defender and from the internet",
        "the hosts' web server logs (W3CIISLog) or the firewall's logs (CommonSecurityLog), collected into a workspace by the team that runs it")

    # ---- indexes over the reads ----------------------------------------------------------------------------------
    holder = {}      # ip -> [device rows from DeviceNetworkInfo]
    for r in (R.dq["def_devices_by_ip"] or {}).get("result") or [] if def_ok.get("def_devices_by_ip") else []:
        holder.setdefault(r["Address"], []).append(r)
    dev = {r["DeviceId"]: r for r in ((R.dq["def_devices"] or {}).get("result") or [])} if def_ok.get("def_devices") else {}
    dev_by_short = {}
    for r in dev.values():
        dev_by_short.setdefault(str(r.get("DeviceName", "")).split(".")[0].lower(), []).append(r)
    tvm = {r["DeviceId"]: r for r in ((R.dq["def_iis_installed"] or {}).get("result") or [])} if def_ok.get("def_iis_installed") else None
    w3wp = {r["DeviceId"]: r for r in ((R.dq["def_iis_running"] or {}).get("result") or [])} if def_ok.get("def_iis_running") else None
    reach_ip = {}
    for r in ((R.dq["def_reached_by_ip"] or {}).get("result") or []) if def_ok.get("def_reached_by_ip") else []:
        reach_ip.setdefault(r["RemoteIP"], []).append(r)
    reach_nm = {}
    for r in ((R.dq["def_reached_by_name"] or {}).get("result") or []) if def_ok.get("def_reached_by_name") else []:
        reach_nm.setdefault(r["Host"], []).append(r)
    inbound = {}
    for r in ((R.dq["def_inbound"] or {}).get("result") or []) if def_ok.get("def_inbound") else []:
        inbound.setdefault(r["DeviceId"], []).append(r)
    lookups = {}
    for r in ((R.dq["def_dns_lookups"] or {}).get("result") or []) if def_ok.get("def_dns_lookups") else []:
        lookups.setdefault(r["Q"], []).append(r)
    # Defender counts as read when both "who connected" queries answered (by address: or there was no address to ask
    # about), or when it was skipped because no name had a record
    defender_read = R.def_dir is not None and (bool(def_ok.get("def_skipped")) or (
        def_ok.get("def_reached_by_name", False) and (def_ok.get("def_reached_by_ip", False) or R.dq["def_reached_by_ip"] is None)))
    apps_ok = ok(R.apps_all) and ok(R.sps_all) and ok(R.matched)
    app_hosts = {}   # host -> [(appId, displayName, via)]
    if apps_ok:
        for app_id, m in R.matched["result"].items():
            for h in m["hosts"]:
                # 1.4.1 reads say per host; a 1.3.x read only listed the certificate names for the application
                cn = (m["cert_hosts"].get(h) or []) if "cert_hosts" in m else (m.get("cert_names") or [])
                app_hosts.setdefault(h, []).append((app_id, m.get("displayName"), ", ".join(m.get("via", []))
                                                    + (f" (by {', '.join(cn)}, a name on the host's certificate)" if cn else "")))
    signin_rows = {}  # appId -> [(workspace, row)]
    for wsn, rec in R.signins.items():
        if ok(rec):
            for r in rec["result"]:
                signin_rows.setdefault(r["Matched"], []).append((wsn, r))
    # tier -> ip -> (scan, host); the newest read of each address wins. A result the scan's controls cannot vouch for is
    # discarded, never used (references/scanning.md): any result where the never-used address answered (a tunnel or proxy
    # answers for everything); private addresses need the internal control to have answered; public ones are dropped when
    # the public control failed; any address where most ports answer is dropped (something in between answers for it).
    # A discarded later check never erases an earlier one its controls vouched for: that earlier result stands, and the
    # discarded re-check is reported apart from the addresses left with no result at all.
    PROXY = ("something between the checking machine and the address answered for every address, the never-used one "
             "included (a tunnel or proxy), so nothing in that check came from the host")
    CLOSES = {"proxy": "the skill's availability check from a vantage where the never-used address stays silent and a known-open "
                       "address of ours answers on the same path: a login on a server inside the corporate network (granted by "
                       "the team that runs it), or a route no tunnel client answers for (the VPN connected, with a control on its "
                       "route; or a bypass of the tunnel for these addresses, from the tunnel's administrator)",
              "internal": "a port check from a host inside the corporate network, where the internal control answers (a login "
                          "there, granted by the team that runs it)",
              "public": "the skill's availability check from a network that reaches our public addresses, with its public control "
                        "answering on the same path (off any tunnel, or with the tunnel's administrator bypassing these addresses)"}
    nm, discarded, dkind = {"tier1": {}, "tier2": {}}, {}, {}
    for t in ("tier1", "tier2"):
        for rec in R.nmap[t]:
            res = rec["result"]
            vc, ctl_ips = res.get("vantage_checks") or {}, set(res.get("control_ips") or [])
            for h in res["hosts"]:
                a = h["address"]
                if a in ctl_ips:
                    continue
                checked = len(h["ports"]) + ((h.get("other_ports") or {}).get("count") or 0)
                n_open = sum(1 for p in h["ports"] if p["state"] == "open")
                if vc.get("proxy_answers"):
                    discarded[a], dkind[a] = PROXY, "proxy"
                elif X.ip_scope(a, blocks) == "private" and vc.get("internal_reachable") is not True:
                    discarded[a], dkind[a] = ("the port check's internal control did not answer (this Mac could not reach internal addresses)"
                                              if vc.get("internal_reachable") is False else "the port check had no internal control"), "internal"
                elif X.ip_scope(a, blocks) != "private" and vc.get("public_reachable") is False:
                    discarded[a], dkind[a] = "the port check's public control did not answer", "public"
                elif checked >= 10 and n_open >= 0.8 * checked:
                    discarded[a], dkind[a] = f"{n_open} of {checked} ports answered: something between here and the host answers for it", "proxy"
                else:
                    nm[t][a] = (res["scan"], h, vc)
                    discarded.pop(a, None)
                    dkind.pop(a, None)
    # a discarded re-check of an address whose earlier check stands is not a gap in the verdict, but it is a limit on the
    # re-check: it is said apart, with what would let a re-check count
    superseded = {a: discarded.pop(a) for a in list(discarded) if a in nm["tier1"]}
    s_kind = {a: dkind.pop(a) for a in superseded}
    for k in sorted(set(dkind.values())):
        n_k = [a for a in discarded if dkind[a] == k]
        gap("Port check", f"results for {len(n_k)} address(es) discarded, and no earlier check of them stands: "
            + (PROXY if k == "proxy" else "the port check's internal control did not answer" if k == "internal"
               else "the port check's public control did not answer"), CLOSES[k])
    for k in sorted(set(s_kind.values())):
        n_k = [a for a in superseded if s_kind[a] == k]
        gap("Port check (re-check)", f"a later check of {len(n_k)} address(es) was discarded, so it neither confirms nor changes "
            "the verdict; the earlier check of those addresses, whose controls answered, stands: "
            + (PROXY if k == "proxy" else "the port check's internal control did not answer" if k == "internal"
               else "the port check's public control did not answer"), CLOSES[k])
    ip_names = {}
    for n in names:
        for v in (pub, intr):
            r = (v or {}).get(n["name"]) or {}
            for ip in r.get("a", []) + r.get("aaaa", []):
                ip_names.setdefault(ip, set()).add(n["name"])

    def easm_asset(kind, key):
        rec = R.hosts if kind == "host" else R.eips
        if not ok(rec):
            return None
        v = rec["result"].get(key)
        if not v or v["status"] != 200 or not v["asset"].get("in_inventory"):
            return {}
        return v["asset"]

    def owner(ip):
        if not ok(R.owners):
            return None
        return R.owners["result"].get(ip)

    # ---- one record per name ------------------------------------------------------------------------------------
    out = []
    for n in names:
        name = n["name"]
        domain = name.partition(".")[2]
        rec = {"name": name, "sources": n["sources"]}
        views = {}
        for label, v in (("public", pub), ("internal", intr)):
            r = (v or {}).get(name) if v is not None else None
            if r is None or not r.get("answered"):
                views[label] = None
                continue
            wc = (ctl.get(label) or {}).get(domain, {})
            wc_ips = {a["data"] for a in (wc.get("probe_answer") or {}).get("answer", []) if a.get("type") in ("A", "AAAA")}
            is_wc = bool(wc.get("wildcard")) and set(r["a"] + r["aaaa"]) <= wc_ips and not r["cname"]
            views[label] = {"status": r["status"], "cname": [c["data"] for c in r["cname"]], "a": r["a"], "aaaa": r["aaaa"],
                            "wildcard": is_wc, "has": bool(r["a"] or r["aaaa"] or r["cname"]) and not is_wc}
        rec["dns"] = views
        has_pub = bool(views["public"] and views["public"]["has"])
        has_int = bool(views["internal"] and views["internal"]["has"])
        rec["public_dns"] = "yes" if has_pub else ("no" if views["public"] else NP)
        rec["internal_dns"] = "yes" if has_int else ("no" if views["internal"] else NP)
        ips = []
        for label in ("public", "internal"):
            for ip in (views[label] or {}).get("a", []) + (views[label] or {}).get("aaaa", []):
                if (views[label] or {}).get("wildcard"):
                    continue
                e = next((x for x in ips if x["ip"] == ip), None)
                if e:
                    e["views"].append(label)
                    continue
                sc = X.ip_scope(ip, blocks)
                ips.append({"ip": ip, "views": [label], "scope": sc, "owner": owner(ip) if sc == "foreign" else None,
                            "shared_with": len(ip_names.get(ip, ())) - 1})
        rec["ips"] = ips
        dns_where = lambda lab: (f"public DNS (any outside resolver): {name}" if lab == "public" else f"internal DNS ({int_server}): {name}")

        def done(state, reason, evidence, **na):
            rec["state"] = {"value": state, "reason": reason, "evidence": evidence}
            for k in ("exposure", "iis", "os", "hostname"):
                rec.setdefault(k, {"value": na.get(k, NA), "reason": "", "evidence": []} if k != "hostname"
                               else {"value": na.get(k, NA), "source": "", "all": []})
            rec.setdefault("accessed", {"devices": [], "users": [], "inbound": [], "defender": NA, "entra": NA})
            out.append(rec)

        # --- 1. no record in any view -----------------------------------------------------------------------
        if not has_pub and not has_int:
            unread = [lab for lab in ("public", "internal") if views[lab] is None]
            wc_note = [lab for lab in ("public", "internal") if (views[lab] or {}).get("wildcard")]
            if unread:
                done(NP, f"no record where DNS was read, but the {' and '.join(unread)} view was not read", [])
            else:
                evid = [ev("DNS", f"{lab} view: {views[lab]['status']}" + (" (only the zone's wildcard answer)" if lab in wc_note else ""),
                           dns_where(lab)) for lab in ("public", "internal")]
                done("NO RECORD", "no address or alias in public or internal DNS", evid)
            continue

        dns_ev = [ev("DNS", f"{lab} view: " + ", ".join((["CNAME " + " > ".join(views[lab]["cname"])] if views[lab]["cname"] else [])
                                                      + views[lab]["a"] + views[lab]["aaaa"]) or views[lab]["status"], dns_where(lab))
                  for lab in ("public", "internal") if views[lab] and views[lab]["has"]]

        # --- 2. an alias that leads nowhere ------------------------------------------------------------------
        dangling_cname = [lab for lab in ("public", "internal") if views[lab] and views[lab]["cname"] and not (views[lab]["a"] or views[lab]["aaaa"])]
        if dangling_cname:
            lab = dangling_cname[0]
            done("DANGLING", f"its alias {views[lab]['cname'][-1]} has no address ({views[lab]['status']}): whoever registers that "
                 "name or resource controls this one", dns_ev + [ev("DNS", f"{lab} view: alias target {views[lab]['cname'][-1]} answers "
                                                                     f"{views[lab]['status']} with no address", dns_where(lab))],
                 exposure=NA)
            rec["public_dns"] = "yes" if lab == "public" or has_pub else rec["public_dns"]
            continue

        # --- 3. parked: the address, alias or page belongs to a parking service -------------------------------
        park = []
        for ip in ips:
            a = ipaddress.ip_address(ip["ip"])
            for net, prov in p_net:
                if a.version == net.version and a in net:
                    park.append(ev("Routing (RIPEstat)", f"{ip['ip']} is in {net}, a block of {prov}", f"public routing data for {ip['ip']}"))
            for o in (ip.get("owner") or {}).get("asns", []):
                if o.get("asn") in p_asn:
                    park.append(ev("Routing (RIPEstat)", f"{ip['ip']} is announced by AS{o['asn']} ({o.get('holder')}), {p_asn[o['asn']]}",
                                   f"public routing data for {ip['ip']}"))
        for lab in ("public", "internal"):
            for c in (views[lab] or {}).get("cname", []):
                for suf, prov in p_cname:
                    if c.endswith(suf):
                        park.append(ev("DNS", f"alias {c} belongs to {prov}", dns_where(lab)))
        for ip in ips:
            got = nm["tier2"].get(ip["ip"])
            if got:
                for p in got[1]["ports"]:
                    t = (p["scripts"].get("http-title") or {}).get("output", "").lower()
                    if t and any(k in t for k in titles):
                        park.append(ev("Port check", f"{ip['ip']}:{p['port']} serves a page titled '{t[:80]}'",
                                       f"port check from a Sleep Number Mac, {got[0].get('start', '')}", got[0].get("start", "")))
        if park:
            done("PARKED", "it points at a domain-parking or domain-sale service", dns_ev + park)
            continue

        # --- 4. alive: something answered or was used inside the window ------------------------------------------
        alive, svc_ext, ext_ports = [], [], set()
        host_asset = easm_asset("host", name)
        assets = [("host", name, host_asset)] + [("ipAddress", ip["ip"], easm_asset("ipAddress", ip["ip"])) for ip in ips if ip["scope"] != "private"]
        for kind, key, asset in assets:
            for s in (asset or {}).get("services", []):
                if s.get("portState") == "open" and recent(s.get("portStateSeen")):
                    e = ev("Defender EASM", f"port {s['port']} open on {key} (internet-side scan)",
                           f"Defender EASM workspace {wname} > Inventory > {kind} {key} > Services", s.get("portStateSeen"))
                    alive.append(e)
                    svc_ext.append(e)
                    ext_ports.add(int(s['port']))
        for ip in ips:
            for t in ("tier1", "tier2"):
                got = nm[t].get(ip["ip"])
                if got:
                    op = [p["port"] for p in got[1]["ports"] if p["state"] == "open"]
                    if op:
                        how = ", ".join(sorted({p.get("reason") or "?" for p in got[1]["ports"] if p["state"] == "open"}))
                        alive.append(ev("Port check", f"{ip['ip']}: port {', '.join(map(str, op))} open ({how})",
                                        f"port check from a Sleep Number Mac, {got[0].get('start', '')}", got[0].get("start", "")))
                        break
        devices = {}
        for ip in ips:
            for r in reach_ip.get(ip["ip"], []):
                d = devices.setdefault(r["DeviceName"], {"device": r["DeviceName"], "accounts": set(), "ports": set(), "events": 0, "first": r["First"], "last": r["Last"], "via": set()})
                d["accounts"] |= {a for a in (r.get("Accounts") or []) + (r.get("AccountNames") or []) if a and a != "\\"}
                d["ports"] |= set(r.get("Ports") or [])
                d["events"] += r.get("Events") or 0
                d["first"], d["last"] = min(d["first"], r["First"]), max(d["last"], r["Last"])
                d["via"].add(f"address {ip['ip']}" + (f" (shared by {ip['shared_with'] + 1} names)" if ip["shared_with"] else ""))
        counted = {ip["ip"] for ip in ips} if def_ok.get("def_reached_by_ip") else set()
        for r in reach_nm.get(name, []):
            d = devices.setdefault(r["DeviceName"], {"device": r["DeviceName"], "accounts": set(), "ports": set(), "events": 0, "first": r["First"], "last": r["Last"], "via": set()})
            d["accounts"] |= {a for a in (r.get("Accounts") or []) if a}
            d["ports"] |= set(r.get("Ports") or [])
            if r.get("RemoteIP") not in counted:   # a connection by name to an address already counted is the same event
                d["events"] += r.get("Events") or 0
            d["first"], d["last"] = min(d["first"], r["First"]), max(d["last"], r["Last"])
            d["via"].add("host name")
        devices = [dict(v, accounts=sorted(v["accounts"]), ports=sorted(v["ports"]), via=sorted(v["via"]), first=v["first"][:10], last=v["last"][:10])
                   for v in sorted(devices.values(), key=lambda x: -x["events"])]
        if devices:
            ips_q = " or ".join(f"RemoteIP == '{ip['ip']}'" for ip in ips) or "false"
            by_addr = any(v.startswith("address") for d in devices for v in d["via"])
            n_name = sum(1 for d in devices if "host name" in d["via"])
            how = ("to its address" + (f" ({n_name} of them by this name)" if n_name else "")) if by_addr else "by this name"
            alive.append(ev("Defender for Endpoint", f"{len(devices)} managed device(s) connected successfully {how}, last {max(d['last'] for d in devices)}",
                            f"Defender XDR > Advanced hunting: DeviceNetworkEvents | where ActionType == 'ConnectionSuccess' and ({ips_q})",
                            max(d["last"] for d in devices)))
        holders = [h for ip in ips for h in holder.get(ip["ip"], [])]
        for h in holders:
            if recent(h.get("Last")):
                alive.append(ev("Defender for Endpoint", f"device {h['DeviceName']} held {h['Address']} until {h['Last'][:10]}",
                                f"Defender XDR > Device inventory > {h['DeviceName']} > IP addresses", h["Last"]))
        users = []
        for app_id, disp, via in app_hosts.get(name, []):
            for wsn, r in signin_rows.get(app_id, []):
                users.append({"user": r["UserPrincipalName"], "app": disp, "app_id": app_id, "signins": r["Signins"],
                              "first": str(r["First"])[:10], "last": str(r["Last"])[:10], "workspace": wsn, "matched_by": via})
        if users:
            last_u = max(u["last"] for u in users)
            certs = sorted({m.group(1) for u in users for m in [re.search(r"\(by (.+), a name on the host's certificate\)", u["matched_by"] or "")] if m})
            link = f" (linked through {', '.join(certs)}, a name on the host's certificate)" if certs and all("certificate" in (u["matched_by"] or "") for u in users) else ""
            alive.append(ev("Entra sign-ins", f"{len({u['user'] for u in users})} user(s) signed in successfully to "
                            f"{', '.join(sorted({u['app'] or u['app_id'] for u in users}))}{link}, last {last_u}",
                            "Log Analytics: SigninLogs | where ResultType == '0' and AppId in ("
                            + ", ".join(sorted({repr(u['app_id']) for u in users})) + ")", last_u))

        # --- accessed (recorded for every name that resolves) --------------------------------------------------
        holder_ids = sorted({h["DeviceId"] for h in holders})
        inb = []
        for did in holder_ids:
            for r in sorted(inbound.get(did, []), key=lambda x: -x.get("Events", 0))[:20]:
                inb.append({"source_address": r["RemoteIP"], "ports": r.get("Ports"), "events": r.get("Events"), "last": str(r.get("Last"))[:10],
                            "on_device": r.get("DeviceName")})
        ent_status = ("NOT ASSESSED (application lists not read)" if not apps_ok else
                      "no Entra application names this host" if not app_hosts.get(name) else
                      "read" if any(ok(x) for x in R.signins.values()) else "NOT ASSESSED (no workspace read)")
        rec["accessed"] = {"devices": devices, "users": users, "inbound": inb,
                           "defender": "read" if defender_read else "NOT ASSESSED",
                           "entra": ent_status, "lookups": [{"device": r["DeviceName"], "events": r["Events"], "last": str(r["Last"])[:10]}
                                                           for r in lookups.get(name, [])][:20]}

        # --- facts about the machine: OS, hostname, IIS ---------------------------------------------------------
        hn = []
        os_val, os_src, os_ev = None, "", []
        named = dev_by_short.get(name.split(".")[0], [])
        for h in holders:
            d = dev.get(h["DeviceId"])
            if d:
                hn.append({"value": d["DeviceName"], "source": "Defender (device holding the address)"})
                if not os_val:
                    os_val = " ".join(x for x in (d.get("OSPlatform"), d.get("OSVersion") or "", d.get("OSDistribution") or "") if x).strip()
                    os_src = "Defender for Endpoint"
                    os_ev = [ev("Defender for Endpoint", f"{d['DeviceName']}: {os_val} (sensor {d.get('SensorHealthState')})",
                                f"Defender XDR > Device inventory > {d['DeviceName']}", d.get("LastSeen"))]
        if not holders:
            for d in named:
                hn.append({"value": d["DeviceName"], "source": "Defender (device with the host's name, address not matched)"})
        scripts = {}
        for ip in ips:
            got = nm["tier2"].get(ip["ip"])
            if not got:
                continue
            scan, h = got[0], got[1]
            for p in h["ports"]:
                for sid, sc in p["scripts"].items():
                    scripts.setdefault(sid, []).append((ip["ip"], p, sc, scan))
            for sid, sc in h.get("hostscripts", {}).items():
                scripts.setdefault(sid, []).append((ip["ip"], None, sc, scan))
            if not os_val and h["os"] and h["os"][0]["accuracy"] >= 90:
                os_val, os_src = f"{h['os'][0]['name']} (nmap guess, {h['os'][0]['accuracy']}%)", "port check (OS guess)"
                os_ev = [ev("Port check", f"{ip['ip']}: OS guess {h['os'][0]['name']} at {h['os'][0]['accuracy']}%",
                            f"port check from a Sleep Number Mac, {scan.get('start', '')}", scan.get("start", ""))]
        for sid in ("http-ntlm-info", "rdp-ntlm-info"):
            for ip_, p, sc, scan in scripts.get(sid, []):
                el = sc.get("elems", {})
                for k in ("DNS_Computer_Name", "NetBIOS_Computer_Name"):
                    if el.get(k):
                        hn.append({"value": el[k], "source": f"{sid} on {ip_}:{p['port'] if p else ''} (the server's own answer)"})
                if not os_val and el.get("Product_Version"):
                    os_val, os_src = f"Windows (build {el['Product_Version']})", f"{sid} (the server's own answer)"
                    os_ev = [ev("Port check", f"{ip_}: {sid} Product_Version {el['Product_Version']}",
                                f"port check from a Sleep Number Mac, {scan.get('start', '')}", scan.get("start", ""))]
        for ip_, p, sc, scan in scripts.get("smb-os-discovery", []):
            el = sc.get("elems", {})
            if el.get("fqdn"):
                hn.append({"value": el["fqdn"], "source": f"smb-os-discovery on {ip_}"})
            if not os_val and el.get("os"):
                os_val, os_src = el["os"], "smb-os-discovery (the server's own answer)"
        for ip in ips:
            pr = (R.ptr["result"].get(ip["ip"]) if ok(R.ptr) else None) or {}
            for lab in ("internal", "public"):
                for v in pr.get(lab) or []:
                    hn.append({"value": v, "source": f"PTR ({lab} DNS) of {ip['ip']}"})
        for kind, key, asset in assets:
            for c in (asset or {}).get("sslCerts", [])[:3]:
                for cn in c.get("subject") or []:
                    hn.append({"value": cn, "source": f"certificate on {key} (Defender EASM, seen {str(c.get('lastSeen'))[:10]})"})
        for ip_, p, sc, scan in scripts.get("ssl-cert", []):
            cn = ((sc.get("elems") or {}).get("subject") or {}).get("commonName")
            if cn:
                hn.append({"value": cn, "source": f"certificate on {ip_}:{p['port']} (port check)"})
        seen_hn, hn_u = set(), []
        for h in hn:
            k = (h["value"].lower(), h["source"])
            if k not in seen_hn:
                seen_hn.add(k)
                hn_u.append(h)

        iis_yes, iis_no = [], []
        easm_named, easm_open = {}, set()   # port -> [(component, key, kind, lastSeen)] / ports EASM saw open, in the window
        for kind, key, asset in assets:
            for c in (asset or {}).get("webComponents", []):
                if not recent(c.get("lastSeen")):   # older sightings are history, not today's web server
                    continue
                if IIS.search(f"{c.get('name')}"):
                    iis_yes.append(ev("Defender EASM", f"{c['name']} {c.get('version') or ''} on {key} port {', '.join(map(str, c.get('ports') or [])) or '?'}".strip(),
                                      f"Defender EASM workspace {wname} > Inventory > {kind} {key} > Web components", c.get("lastSeen")))
                elif c.get("name"):
                    for p in c.get("ports") or []:
                        easm_named.setdefault(p, []).append((c["name"], key, kind, c.get("lastSeen")))
            for s in (asset or {}).get("services", []):
                if s.get("portState") == "open" and recent(s.get("portStateSeen")):
                    easm_open.add(s.get("port"))
        easm_seen = "; ".join(f"port {p}: {', '.join(sorted({n for n, *_ in easm_named[p]}))}" for p in sorted(easm_named))
        # NO from EASM only when every port EASM saw open in the window names its server, and none is IIS
        if easm_open and not iis_yes and all(p in easm_named for p in easm_open):
            last = max(str(x[3]) for p in easm_open for x in easm_named[p])
            k0 = easm_named[min(easm_open)][0]
            iis_no.append(ev("Defender EASM", f"every port seen open from the internet in {W} days names its server, none IIS ({easm_seen})",
                             f"Defender EASM workspace {wname} > Inventory > {k0[2]} {k0[1]} > Web components and Services", last))
        web_products = []
        for ip in ips:
            got = nm["tier2"].get(ip["ip"])
            if not got:
                continue
            scan, h = got[0], got[1]
            for p in h["ports"]:
                if p["state"] != "open":
                    continue
                prod = " ".join(x for x in (p["service"].get("product"), p["service"].get("version")) if x)
                hdr = (p["scripts"].get("http-server-header") or {}).get("output", "")
                if IIS.search(prod) or IIS.search(hdr):
                    iis_yes.append(ev("Port check", f"{ip['ip']}:{p['port']} answers as {prod or hdr}",
                                      f"port check from a Sleep Number Mac, {scan.get('start', '')}", scan.get("start", "")))
                elif p["service"].get("name", "").startswith(("http", "https", "ssl/http")):
                    web_products.append((ip["ip"], p["port"], prod or hdr or "unidentified"))
        for did in holder_ids:
            t, w = (tvm or {}).get(did), (w3wp or {}).get(did)
            dn = dev.get(did, {}).get("DeviceName", did)
            if t and t.get("IIS"):
                iis_yes.append(ev("Defender for Endpoint", f"{dn}: {', '.join(t['IIS'])} installed (software inventory)",
                                  f"Defender XDR > Device inventory > {dn} > Software inventory"))
            if w:
                iis_yes.append(ev("Defender for Endpoint", f"{dn}: IIS worker (w3wp.exe) started {w['Starts']} times, last {str(w['Last'])[:10]}",
                                  f"Defender XDR > Advanced hunting: DeviceProcessEvents | where DeviceName == '{dn}' and FileName =~ 'w3wp.exe'", w["Last"]))
            if tvm is not None and w3wp is not None and t and t.get("Software", 0) > 0 and not t.get("IIS") and not w:
                iis_no.append(ev("Defender for Endpoint", f"{dn}: {t['Software']} software items, none of them IIS, and no w3wp.exe in {W} days",
                                 f"Defender XDR > Device inventory > {dn} > Software inventory"))
        # NO from the port check only when every web port that answered named its server, and none is IIS
        if web_products and not iis_yes and all(pr != "unidentified" for _, _, pr in web_products):
            iis_no.append(ev("Port check", "web servers answering: " + "; ".join(f"{i}:{p} {pr}" for i, p, pr in web_products),
                             "port check from a Sleep Number Mac (service detection)"))

        def facts(state_ok):
            if not state_ok:
                return
            rec["iis"] = ({"value": "YES", "reason": "IIS seen on the host", "evidence": iis_yes} if iis_yes else
                          {"value": "NO", "reason": "the host's software or web servers were read and none is IIS", "evidence": iis_no} if iis_no else
                          {"value": NP, "reason": (f"Defender EASM saw web servers that are not IIS ({easm_seen}), but not every port "
                                                   f"open in {W} days named its server" if easm_seen else
                                                   "no source saw the web server on this host"), "evidence": []})
            rec["os"] = {"value": os_val or NP, "source": os_src, "evidence": os_ev}
            rec["hostname"] = {"value": hn_u[0]["value"] if hn_u else NP, "source": hn_u[0]["source"] if hn_u else "", "all": hn_u}
            if not has_pub:
                rec["exposure"] = {"value": "INTERNAL", "reason": "no public DNS record", "evidence": dns_ev}
            elif all(ip["scope"] == "private" for ip in ips if "public" in ip["views"]):
                rec["exposure"] = {"value": "INTERNAL", "reason": "public DNS gives only private addresses (an internal address published outside)",
                                   "evidence": dns_ev}
            elif svc_ext:
                rec["exposure"] = {"value": "EXTERNAL", "reason": f"Defender EASM saw a service open from the internet within {W} days", "evidence": svc_ext,
                                   "ports": sorted(ext_ports)}   # the ports EASM saw open in the window (dm_build's management-port lead)
            elif all(ip["scope"] == "foreign" for ip in ips if "public" in ip["views"]):
                holders = sorted({a.get("holder") or "?" for ip in ips for a in (ip.get("owner") or {}).get("asns", [])})
                rec["exposure"] = {"value": NP, "reason": "in public DNS on addresses outside our confirmed blocks"
                                   + (f" (routed by {', '.join(holders)})" if holders else "") + ": this skill never checks them, and "
                                   + (f"Defender EASM saw no open service on them in {W} days" if ok(R.hosts) else "Defender EASM was not read"),
                                   "evidence": dns_ev}
            else:
                rec["exposure"] = {"value": NP, "reason": f"in public DNS, but Defender EASM saw no open service in {W} days"
                                   + ("" if ok(R.hosts) else " (EASM not read)"), "evidence": dns_ev}

        if alive:
            facts(True)
            done("ALIVE", "something answered or was used within the window", dns_ev + alive)
            continue

        # --- 5. dangling: resolves to our space, the port check covered every address, nothing answered ----------
        ours = [ip for ip in ips if ip["scope"] in ("private", "ours")]
        foreign = [ip for ip in ips if ip["scope"] == "foreign"]
        # "nothing answered" proves something only where the scan's control for that kind of address answered: a vantage
        # that drops everything must never make a name DANGLING
        def vouched(ip):
            vc = nm["tier1"][ip["ip"]][2]
            return vc.get("internal_reachable" if ip["scope"] == "private" else "public_reachable") is True
        # a refused connection is an answer: something (the host, or a firewall in front of it) still holds the address
        refused = [ip for ip in ours if ip["ip"] in nm["tier1"] and vouched(ip)
                   and any(p["state"] == "closed" for p in nm["tier1"][ip["ip"]][1]["ports"])]
        scanned = [ip for ip in ours if ip["ip"] in nm["tier1"] and vouched(ip) and ip not in refused]
        unvouched = [ip for ip in ours if ip["ip"] in nm["tier1"] and not vouched(ip)]
        if ours and not foreign and len(scanned) == len(ours):
            sc0 = nm["tier1"][scanned[0]["ip"]][0]
            d_ev = [ev("Port check", f"{ip['ip']}: no port open of the {len(nm['tier1'][ip['ip']][1]['ports']) + ((nm['tier1'][ip['ip']][1].get('other_ports') or {}).get('count') or 0)} checked",
                       f"port check from a Sleep Number Mac, {sc0.get('start', '')}", sc0.get("start", "")) for ip in scanned]
            if ok(R.hosts):
                d_ev.append(ev("Defender EASM", f"no service seen open from the internet in {W} days",
                               f"Defender EASM workspace {wname} > Inventory > host {name}"))
            done("DANGLING", "it resolves to our address but nothing answered there when checked: the address can be reused or taken over "
                 "while the name still points at it", dns_ev + d_ev, exposure=NA)
            continue

        # --- 6. not proven -----------------------------------------------------------------------------------------
        need = []
        if foreign:
            need.append(f"{len(foreign)} third-party address(es), never scanned by this skill"
                        + (f" (routed by {', '.join(sorted({a.get('holder') or '?' for ip in foreign for a in (ip.get('owner') or {}).get('asns', [])}))})"
                           if any(ip.get("owner") for ip in foreign) else ""))
        for ip in refused:
            cl = [str(p["port"]) for p in nm["tier1"][ip["ip"]][1]["ports"] if p["state"] == "closed"]
            need.append(f"{ip['ip']} refused the connection on port {', '.join(cl)}: something still answers for the address, "
                        "but no service runs there")
        for ip in unvouched:
            need.append(f"nothing answered on {ip['ip']}, but the port check had no {'internal' if ip['scope'] == 'private' else 'public'} "
                        "control that answered, so silence there proves nothing")
        dropped = [ip for ip in ours if ip["ip"] in discarded]
        for ip in dropped:
            need.append(f"port check of {ip['ip']} discarded: {discarded[ip['ip']]}")
        if ours and len(scanned) + len(refused) + len(dropped) + len(unvouched) < len(ours):
            need.append(f"no port check of {len(ours) - len(scanned) - len(refused) - len(dropped) - len(unvouched)} of our address(es)")
        if not ok(R.hosts):
            need.append("Defender EASM not read")
        if not defender_read:
            need.append("Defender for Endpoint not read")
        facts(True)
        done(NP, "resolves, but nothing yet shows whether anything answers: " + "; ".join(need or ["no source decided it"]), dns_ev)

    # ---- totals -------------------------------------------------------------------------------------------------
    S = lambda v: sum(1 for r in out if r["state"]["value"] == v)
    alive = [r for r in out if r["state"]["value"] == "ALIVE"]
    resolving = [r for r in out if r["state"]["value"] != "NO RECORD"]
    zone_label = ", ".join(sorted({r["name"].partition(".")[2] for r in out}))
    # what each kind of port check covered: availability checks (check.py) apart from nmap's tiers
    def addrs(recs, want_check):
        return {h["address"] for rec in recs if (rec["result"]["scan"].get("kind") == "check") == want_check
                for h in rec["result"]["hosts"]}
    chk = [rec for rec in R.nmap["tier1"] if rec["result"]["scan"].get("kind") == "check"]
    # addresses with a check result that counts (an earlier one may stand under a discarded re-check), apart from those
    # checked with no result left, and the discarded re-checks
    port_cov = {"check": sum(1 for sc, _, _ in nm["tier1"].values() if sc.get("kind") == "check"),
                "check_discarded": len({a for a in discarded} & addrs(R.nmap["tier1"], True)),
                "check_superseded": len(set(superseded) & addrs(R.nmap["tier1"], True)),
                "check_ports": sorted({p["port"] for rec in chk for h in rec["result"]["hosts"] for p in h["ports"]}),
                "tier1": len(addrs(R.nmap["tier1"], False)), "tier2": len(addrs(R.nmap["tier2"], False))}
    dev_all = {d["device"] for r in out for d in r["accessed"]["devices"]}
    usr_all = {u["user"] for r in out for u in r["accessed"]["users"]}
    n_app = sum(1 for r in resolving if app_hosts.get(r["name"]))   # sign-ins are searched only through an application
    rec_ws = any(ok(v) for v in R.signins.values())
    # a port check that ran, but did not reach every address of ours still left NOT PROVEN, is a gap too
    if R.nmap["tier1"]:
        unreached = sorted({ip["ip"] for r in out if r["state"]["value"] == NP for ip in r["ips"]
                            if ip["scope"] != "foreign" and ip["ip"] not in nm["tier1"] and ip["ip"] not in discarded})
        if unreached:
            gap("Port check", f"which ports answer on {len(unreached)} of our address(es) left NOT PROVEN, which no port check reached",
                "the skill's availability check from a vantage where its controls answer on the same path as those addresses "
                "(off the VPN, or with a control on the tunnel path)")
    inv = {"version": X.version(), "made": now.isoformat(timespec="seconds"), "window_days": W, "zone_label": zone_label,
           "asked": (X.load_json(project, "data/curated/names.json") or {}).get("asked", []),
           "zone_outside_range": len((X.load_json(project, "data/curated/names.json") or {}).get("zone_outside_range", [])),
           "easm_workspace": wname, "internal_resolver": int_server, "gaps": gaps,
           "coverage": {"public_dns": pub is not None, "internal_dns": intr is not None, "easm": ok(R.hosts), "easm_blocks": len(blocks),
                        "defender": bool(defender_read), "entra_apps": apps_ok, "entra_workspaces": sorted(k for k, v in R.signins.items() if ok(v)),
                        "entra_names": n_app,
                        "port_check": port_cov,
                        "route53": ok(R.r53), "owners": ok(R.owners)},
           "names": out}
    # per zone: how many names, their states, the wildcard controls, and who may issue certificates (CAA)
    zones = {}
    for d in sorted({r["name"].partition(".")[2] for r in out}):
        rs = [r for r in out if r["name"].partition(".")[2] == d]
        pc, ic = ctl["public"].get(d) or {}, ctl["internal"].get(d) or {}
        caa = pc.get("caa")
        zones[d] = {"names": len(rs), "states": {s: sum(1 for r in rs if r["state"]["value"] == s)
                                                 for s in ("NO RECORD", "ALIVE", "PARKED", "DANGLING", NP)},
                    "wildcard_public": pc.get("wildcard"), "wildcard_internal": ic.get("wildcard"),
                    "caa": None if not caa or caa.get("error") else
                    [a["data"] for a in caa.get("answer", []) if a.get("type") in ("CAA", "257")]}
    inv["zones"] = zones
    X.write_json(project, "data/derived/inventory.json", inv)
    head = [
        ("Names checked", len(out), True), ("NO RECORD", S("NO RECORD"), True), ("ALIVE", S("ALIVE"), True),
        ("PARKED", S("PARKED"), True), ("DANGLING", S("DANGLING"), True), ("NOT PROVEN", S(NP), True),
        ("Names that resolve", len(resolving), True),
        ("In public DNS", sum(1 for r in out if r["public_dns"] == "yes"), True),
        ("ALIVE and EXTERNAL", sum(1 for r in alive if r["exposure"]["value"] == "EXTERNAL"), True),
        ("ALIVE and INTERNAL", sum(1 for r in alive if r["exposure"]["value"] == "INTERNAL"), True),
        ("ALIVE, exposure NOT PROVEN", sum(1 for r in alive if r["exposure"]["value"] == NP), True),
        ("ALIVE running IIS", sum(1 for r in alive if r["iis"]["value"] == "YES"), True),
        ("ALIVE, IIS NOT PROVEN", sum(1 for r in alive if r["iis"]["value"] == NP), False),
        ("Managed devices that connected", len(dev_all), True),
        ("Names linked to an Entra application (directly or by certificate)", n_app, True),
        ("Users who signed in", len(usr_all) if n_app and rec_ws else "not searched", True),
        ("Window (days)", W, True),
        ("Gaps", len(gaps), True),
    ]
    X.write_json(project, "data/derived/headline.json", [{"label": a, "value": b, "in_brief": c} for a, b, c in head])
    print(f"/expose-it {X.version()}: {len(out):,} names: " + ", ".join(f"{S(v):,} {v}" for v in ("NO RECORD", "ALIVE", "PARKED", "DANGLING", NP))
          + f"; {len(gaps)} gaps")


if __name__ == "__main__":
    main()
