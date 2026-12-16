#!/usr/bin/env python3
"""Read an nmap XML result into the project's evidence.

  python3 -I scan_read.py <project> <tier1.xml|tier2.xml> [...]

Each XML (written by the command scan_plan.py printed) becomes <tier>.json beside it, in the save() shape:
  {"scan": {args, start, end, nmap version}, "hosts": [{address, status, reason, hostnames, ports: [{port, protocol,
   state, reason, service: {name, product, version, extrainfo, ostype}, scripts: {id: {output, elems}}}],
   os: [{name, accuracy, family, vendor, gen}]}]}
The plan that printed the command (data/curated/scan-*/plan.json naming this XML) gives the controls; each is judged
here: {"internal_reachable": true|false|null, "public_reachable": true|false|null} (null: no control of that kind).
A file that is not nmap's XML, or a scan nmap did not finish (no runstats), is refused: nothing is saved.
"""
import glob
import json
import os
import shutil
import sys
import xml.etree.ElementTree as ET

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _expose as X  # noqa: E402

C = X.C


def elems(node):
    out = {}
    for e in node.findall("elem"):
        if e.get("key"):
            out[e.get("key")] = (e.text or "").strip()
    for t in node.findall("table"):
        if t.get("key"):
            out[t.get("key")] = elems(t)
    return out


def parse(path):
    root = ET.parse(path).getroot()
    if root.tag != "nmaprun":
        raise ValueError("not an nmap XML result")
    fin = root.find("runstats/finished")
    if fin is None:
        raise ValueError("the scan did not finish (no runstats)")
    hosts = []
    for h in root.findall("host"):
        addr = next((a.get("addr") for a in h.findall("address") if a.get("addrtype") in ("ipv4", "ipv6")), None)
        st = h.find("status")
        ports = []
        for p in h.findall("ports/port"):
            s, sv = p.find("state"), p.find("service")
            ports.append({
                "port": int(p.get("portid")), "protocol": p.get("protocol"),
                "state": s.get("state") if s is not None else None, "reason": s.get("reason") if s is not None else None,
                "service": {k: sv.get(k) for k in ("name", "product", "version", "extrainfo", "ostype") if sv is not None and sv.get(k)},
                "scripts": {sc.get("id"): {"output": (sc.get("output") or "").strip()[:2000], "elems": elems(sc)} for sc in p.findall("script")},
            })
        extra = h.find("ports/extraports")
        oses = []
        for m in h.findall("os/osmatch"):
            c = m.find("osclass")
            oses.append({"name": m.get("name"), "accuracy": int(m.get("accuracy") or 0),
                         "family": c.get("osfamily") if c is not None else None, "vendor": c.get("vendor") if c is not None else None,
                         "gen": c.get("osgen") if c is not None else None})
        hostscripts = {sc.get("id"): {"output": (sc.get("output") or "").strip()[:2000], "elems": elems(sc)} for sc in h.findall("hostscript/script")}
        hosts.append({"address": addr, "status": st.get("state") if st is not None else None, "reason": st.get("reason") if st is not None else None,
                      "hostnames": [n.get("name") for n in h.findall("hostnames/hostname")], "ports": ports,
                      "other_ports": {"state": extra.get("state"), "count": int(extra.get("count"))} if extra is not None else None,
                      "os": oses[:5], "hostscripts": hostscripts})
    return {"scan": {"args": root.get("args"), "start": root.get("startstr"), "end": fin.get("timestr"), "nmap": root.get("version"),
                     "exit": fin.get("exit"), "summary": fin.get("summary")}, "hosts": hosts}


def main():
    if len(sys.argv) < 3:
        sys.exit(__doc__)
    project = sys.argv[1]
    for path in sys.argv[2:]:
        # the scratch XML a plan named (nmap ran as root from /tmp): copy it and nmap's log into the plan's data/raw
        # folder first, then read the copy; any other file outside data/raw is still refused below
        for pp in glob.glob(os.path.join(project, "data", "curated", "scan-*", "plan.json")):
            with open(pp, encoding="utf-8") as fh:
                cand = json.load(fh)
            if cand.get("scratch_xml") and os.path.abspath(cand["scratch_xml"]) == os.path.abspath(path):
                try:
                    parse(path)
                except (ET.ParseError, ValueError, OSError) as e:
                    sys.exit(f"expose-it: {path} was not read: {e}. Nothing was saved.")
                os.makedirs(os.path.dirname(cand["xml"]), exist_ok=True)
                shutil.copyfile(path, cand["xml"])
                if cand.get("scratch_log") and os.path.exists(cand["scratch_log"]):
                    shutil.copyfile(cand["scratch_log"], os.path.splitext(cand["xml"])[0] + ".log")
                path = cand["xml"]
                break
        tier = os.path.splitext(os.path.basename(path))[0]
        try:
            res = parse(path)
        except (ET.ParseError, ValueError, OSError) as e:
            sys.exit(f"expose-it: {path} was not read: {e}. Nothing was saved.")
        d = os.path.dirname(os.path.abspath(path))
        if not d.startswith(os.path.join(os.path.abspath(project), "data", "raw")):
            sys.exit(f"expose-it: {path} is not inside this project's data/raw: run the command scan_plan.py printed. Nothing was saved.")
        plan = None
        for pp in glob.glob(os.path.join(project, "data", "curated", "scan-*", "plan.json")):
            with open(pp, encoding="utf-8") as fh:
                cand = json.load(fh)
            if os.path.abspath(cand.get("xml", "")) == os.path.abspath(path):
                plan = cand
        controls = (plan or {}).get("controls", {})
        judged = {}
        for kind in ("internal", "public"):
            c = controls.get(kind)
            if not c:
                judged[f"{kind}_reachable"] = None
                continue
            h = next((x for x in res["hosts"] if x["address"] == c["ip"]), None)
            judged[f"{kind}_reachable"] = bool(h and any(p["port"] == c["port"] and p["state"] == "open" for p in h["ports"]))
        res["controls"], res["vantage_checks"] = controls, judged
        res["vantage"] = (plan or {}).get("vantage")
        # addresses that are only controls: a control that is also a target keeps its own result
        res["control_ips"] = sorted(c["ip"] for c in controls.values() if c["ip"] not in ((plan or {}).get("targets") or {}))
        C.save(d, tier, "nmap", {"file": os.path.basename(path), "args": res["scan"]["args"]}, 200, res)
        up = [h for h in res["hosts"] if any(p["state"] == "open" for p in h["ports"])]
        print(f"/expose-it {X.version()}: {tier}: {len(res['hosts'])} addresses read, {len(up)} with an open port; controls: "
              + (", ".join(f"{k} {'answered' if v else 'DID NOT answer'}" for k, v in judged.items() if v is not None) or "none"))
        for k, v in judged.items():
            if v is False:
                print(f"CONTROL FAILED: {k.replace('_reachable', '')} control did not answer, so this scan proves nothing about "
                      f"{'private' if k.startswith('internal') else 'public'} addresses; they stay NOT PROVEN")


if __name__ == "__main__":
    main()
