#!/usr/bin/env python3
"""Plan a port check of the addresses the passive reads could not settle. Writes the command; never runs it.

  python3 -I scan_plan.py <project> tier1 [--ports 80,443,...]
  python3 -I scan_plan.py <project> tier2

tier1  stealth port check: SYN only (half-open, no full connection), no DNS, slow (-T2, at most 20 packets a
       second), one retry. Targets: every address of a name still NOT PROVEN in data/derived/inventory.json (its
       state, IIS, OS or hostname), that is private or inside an EASM-confirmed block of ours.
tier2  what answers: service and version (-sV), OS guess (-O), and the scripts that name a Windows host and its web
       server (http-server-header, http-title, http-ntlm-info, ssl-cert, rdp-ntlm-info, smb-os-discovery). Only the
       ports tier1 found open, only on those addresses. NOT stealthy: it completes connections and sends requests.

Never scanned: an address outside our space (a cloud provider's, a parking service's, anyone else's). Each one is
listed in plan.json with its name and why.

Controls (references/scanning.md): a scan from the wrong place proves nothing, so every plan adds addresses whose answer
is known. With private targets, the internal resolver on TCP 53: if it does not answer, this Mac cannot reach internal
addresses (a home network, a tunnel that carries applications but not raw packets) and the scan's results for private
addresses are discarded. With public targets, one of our addresses Defender EASM saw open inside the window, when
there is one. classify.py also discards any address where most ports answer: something in between answers for it.

Both need root (raw packets): the skill never holds sudo. It prints the exact command for the person to run
(`! sudo nmap ...` in Claude Code), and a heads-up for the security operations team, which it never sends: the scan
will raise network detections (ExtraHop, Defender, the firewall) from this Mac's address.

Writes data/curated/scan-<tier>-<stamp>/{targets.txt, plan.json, heads-up.txt}; nmap writes its XML into
data/raw/nmap-<stamp>/<tier>.xml, which scan_read.py then reads.
"""
import glob
import json
import os
import re
import socket
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _expose as X  # noqa: E402

PORTS = [21, 22, 23, 25, 53, 80, 81, 88, 110, 135, 139, 143, 389, 443, 445, 465, 587, 636, 993, 995, 1433, 1521, 3306, 3389,
         5432, 5985, 5986, 8000, 8008, 8080, 8081, 8082, 8443, 8888, 9443]
SCRIPTS = "http-server-header,http-title,http-ntlm-info,ssl-cert,rdp-ntlm-info,smb-os-discovery"
RATE = 20


def vantage(ip):
    """Which interface and source address the scan leaves from: the report calls it an inside view from here."""
    out = {"host": socket.gethostname()}
    try:
        r = subprocess.run(["route", "-n", "get", ip], capture_output=True, text=True, timeout=10).stdout
        for k in ("interface", "gateway"):
            m = re.search(rf"{k}:\s*(\S+)", r)
            if m:
                out[k] = m.group(1)
        if out.get("interface"):
            i = subprocess.run(["ifconfig", out["interface"]], capture_output=True, text=True, timeout=10).stdout
            m = re.search(r"inet (\d+\.\d+\.\d+\.\d+)", i)
            out["source_address"] = m.group(1) if m else None
    except (OSError, subprocess.TimeoutExpired):
        out["error"] = "route lookup failed"
    return out


def main():
    a = sys.argv[1:]
    if len(a) < 2 or a[1] not in ("tier1", "tier2"):
        sys.exit(__doc__)
    project, tier = a[0], a[1]
    ports = PORTS
    if "--ports" in a:
        ports = sorted({int(p) for p in a[a.index("--ports") + 1].split(",") if p.strip()})
    inv = X.load_json(project, "data/derived/inventory.json")
    if not inv:
        sys.exit("expose-it: classify the passive reads first (classify.py): the plan scans only what they left NOT PROVEN")
    targets, excluded, why = {}, [], {}
    for r in inv["names"]:
        if r["state"]["value"] in ("NO RECORD", "PARKED"):
            continue
        open_q = [k for k in ("state", "iis", "os", "hostname") if r[k]["value"] == "NOT PROVEN"]
        if not open_q:
            continue
        for ip in r["ips"]:
            if ip["scope"] in ("private", "ours"):
                targets.setdefault(ip["ip"], set()).add(r["name"])
                why.setdefault(ip["ip"], set()).update(open_q)
            else:
                excluded.append({"name": r["name"], "ip": ip["ip"], "why": f"{ip['scope']} address: not ours to scan"})
    scan_ports = ports
    if tier == "tier2":
        reads = sorted(glob.glob(os.path.join(project, "data", "raw", "nmap-*", "tier1.json")))
        if not reads:
            sys.exit("expose-it: no tier1 result read yet (scan_read.py): tier2 checks only what tier1 found open")
        with open(reads[-1], encoding="utf-8") as f:
            t1 = json.load(f)["result"]
        open_ports = {h["address"]: sorted({p["port"] for p in h["ports"] if p["state"] == "open"}) for h in t1["hosts"]}
        targets = {ip: n for ip, n in targets.items() if open_ports.get(ip)}
        scan_ports = sorted({p for ip in targets for p in open_ports[ip]})
    controls = {}   # both tiers carry their own controls: each scan vouches for itself (references/scanning.md)
    if any(X.ip_scope(ip, []) == "private" for ip in targets):
        dns_c = X.read(X.latest(project, "dns"), "controls")
        srv = (dns_c or {}).get("result", {}).get("internal_server") if dns_c else None
        if srv:
            controls["internal"] = {"ip": srv, "port": 53, "why": "the internal resolver: answers on TCP 53 when this Mac can reach internal addresses"}
            if 53 not in scan_ports:
                scan_ports = sorted(scan_ports + [53])
    if any(X.ip_scope(ip, []) != "private" for ip in targets):
        eips = X.read(X.latest(project, "easm"), "easm_ips")
        brec = X.read(X.latest(project, "easm"), "easm_ipblocks")
        blocks = brec["result"] if brec and brec.get("http_status") == 200 else []
        cut = (X.now() - __import__("datetime").timedelta(days=inv["window_days"])).isoformat()
        pc = X.config().get("public_control") or ""
        if pc:   # named by the person: ip:port, one of ours known to answer
            ip_, _, port_ = pc.rpartition(":")
            if X.ip_scope(ip_, blocks) != "ours" or not port_.isdigit():
                sys.exit(f"expose-it: public_control {pc} is not ip:port inside one of our EASM-confirmed blocks. Nothing was written.")
            controls["public"] = {"ip": ip_, "port": int(port_), "why": "named in the config (public_control)"}
            if int(port_) not in scan_ports:
                scan_ports = sorted(scan_ports + [int(port_)])
        # candidates: EASM's address records, and its host records mapped to the host's public addresses (the same
        # sightings classify.py counts for EXTERNAL); the newest sighting wins. A control may also be a target: scan_read
        # keeps a target's own result even when it is the control.
        def open_svcs(asset):
            return [s_ for s_ in ((asset or {}).get("services") or []) if s_.get("portState") == "open"
                    and (s_.get("portStateSeen") or "") >= cut[:19] and s_.get("port")]
        ehosts = X.read(X.latest(project, "easm"), "easm_hosts")
        cands = []
        for ip, v in ((eips or {}).get("result") or {}).items():
            cands += [(s_["portStateSeen"], ip, s_["port"], f"Defender EASM saw port {s_['port']} open on {ip} on {s_['portStateSeen'][:10]}")
                      for s_ in open_svcs(v.get("asset"))]
        for r in inv["names"]:
            v = ((ehosts or {}).get("result") or {}).get(r["name"]) or {}
            for s_ in open_svcs(v.get("asset")):
                cands += [(s_["portStateSeen"], ip["ip"], s_["port"], f"Defender EASM saw port {s_['port']} open on {r['name']} "
                           f"({ip['ip']}) on {s_['portStateSeen'][:10]}") for ip in r["ips"] if "public" in ip["views"]]
        for seen, ip, port, why_ in ([] if pc else sorted(cands, reverse=True)):
            if X.ip_scope(ip, blocks) == "ours":   # a control is scanned too: ours only
                controls["public"] = {"ip": ip, "port": port, "why": why_}
                if port not in scan_ports:
                    scan_ports = sorted(scan_ports + [port])
                break
    if not targets:
        print(f"/expose-it {X.version()}: nothing to scan in {tier}: no address of ours is left NOT PROVEN"
              + (" with an open port" if tier == "tier2" else ""))
        return
    # the last line of defence: nothing outside our space reaches the target list, control or not
    brec = X.read(X.latest(project, "easm"), "easm_ipblocks")
    ours_blocks = brec["result"] if brec and brec.get("http_status") == 200 else []
    stray = sorted(ip for ip in set(targets) | {c["ip"] for c in controls.values()} if X.ip_scope(ip, ours_blocks) == "foreign")
    if stray:
        sys.exit(f"expose-it: refusing to plan a scan of {len(stray)} address(es) outside our space ({', '.join(stray[:5])}). Nothing was written.")
    stamp = X.stamp()
    cur = os.path.join(project, "data", "curated", f"scan-{tier}-{stamp}")
    raw = os.path.join(project, "data", "raw", f"nmap-{stamp}")
    os.makedirs(cur, exist_ok=True)
    os.makedirs(raw, exist_ok=True)
    tfile, xml = os.path.join(cur, "targets.txt"), os.path.join(raw, f"{tier}.xml")
    with open(tfile, "w", encoding="utf-8") as f:
        allt = set(targets) | {c["ip"] for c in controls.values()}
        f.write("\n".join(sorted(allt, key=lambda s: tuple(int(x) if x.isdigit() else 0 for x in re.split(r"[.:]", s)))) + "\n")
    p = ",".join(map(str, scan_ports))
    common = f"-Pn -n -T2 --max-retries 1 --max-rate {RATE} --reason -p {p} -iL {tfile} -oX {xml}"
    cmd = (f"sudo nmap -sS {common}" if tier == "tier1" else
           f"sudo nmap -sS -sV --version-light -O --osscan-limit --script {SCRIPTS} {common}")
    probes = len(targets) * len(scan_ports) * 2
    v = vantage(next(iter(targets)))
    plan = {"tier": tier, "made": X.now().isoformat(timespec="seconds"), "version": X.version(), "command": cmd,
            "targets": {ip: sorted(n) for ip, n in targets.items()}, "open_questions": {ip: sorted(q) for ip, q in why.items() if ip in targets},
            "ports": scan_ports, "rate_pps": RATE, "probes_at_most": probes, "minutes_at_least": round(probes / RATE / 60, 1),
            "excluded": excluded, "vantage": v, "xml": os.path.abspath(xml), "stealthy": tier == "tier1", "controls": controls}
    X.write_json(cur, "plan.json", plan)
    src = v.get("source_address") or "this Mac's address"
    heads = (f"Heads-up - running a {'slow SYN-only port check' if tier == 'tier1' else 'service and OS check'} from my Mac {v.get('host')} "
             f"(local address {src}; you may see it as my VPN or Zscaler address) against {len(targets)} of our own addresses, {len(scan_ports)} ports, at most {RATE} packets a second, "
             f"starting <time> - expect scan detections from it in ExtraHop, Defender and the firewall for about "
             f"{max(1, round(probes / RATE / 60))} minute(s) - it is part of a check of which {inv['zone_label']} names are still in use, "
             "and nothing is changed on any host.")
    with open(os.path.join(cur, "heads-up.txt"), "w", encoding="utf-8") as f:
        f.write(heads + "\n")
    print(f"/expose-it {X.version()}: {tier} plan, {len(targets)} addresses x {len(scan_ports)} ports "
          f"(~{plan['minutes_at_least']} min at {RATE}/s); {len(excluded)} third-party addresses NOT scanned")
    print(f"vantage: leaves through {v.get('interface')} ({src}) via {v.get('gateway')}; neither an inside nor the internet's view is "
          "assumed: the controls decide what the result can prove")
    for k, c in controls.items():
        print(f"control ({k}): {c['ip']}:{c['port']} - {c['why']}")
    if any(X.ip_scope(ip, []) != "private" for ip in targets) and "public" not in controls:
        print("NOTE: no public control (no address of ours with an open port in EASM's window, and no public_control in the config): "
              "an open port still counts, but silence on a public address will prove nothing (it stays NOT PROVEN)")
    if any(X.ip_scope(ip, []) == "private" for ip in targets) and "internal" not in controls:
        print("WARNING: private targets but no internal control (the internal resolver was not read): private results will be discarded")
    print("\nHeads-up for the security operations team (draft, never sent by the skill):\n" + heads)
    print("\nRun it yourself when the team has the heads-up (the skill never holds sudo):\n! " + cmd)
    print(f"\nThen: python3 -I {os.path.join(X.HERE, 'scan_read.py')} {project} {xml}")


if __name__ == "__main__":
    main()
