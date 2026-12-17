#!/usr/bin/env python3
"""Plan a port check of the addresses the passive reads could not settle. Writes the command; never runs it.

  python3 -I scan_plan.py <project> tier1 [--ports 80,443,...] [--recheck DANGLING[,ALIVE]]
  python3 -I scan_plan.py <project> tier2

tier1  stealth port check: SYN only (half-open, no full connection), no DNS, slow (-T2, at most 20 packets a
       second), one retry. Targets: every address of a name still NOT PROVEN in data/derived/inventory.json (its
       state, IIS, OS or hostname), that is private or inside an EASM-confirmed block of ours. --recheck DANGLING (or
       ALIVE) also takes our addresses behind names in that state, to re-verify them from another vantage.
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

Both need root (raw packets). `sudo` cannot ask for a password without a terminal, so the command runs nmap through
macOS's administrator prompt (osascript ... with administrator privileges): the person types the password into the macOS
window, which is the approval for that run. nmap runs in the background from a scratch folder outside ~/Documents
(/tmp/expose-it-<stamp>/: targets, XML, log); scan_read.py copies the finished XML and the log into the project. It also
prints a heads-up for the security operations team, which it never sends: the scan will raise network detections
(ExtraHop, Defender, the firewall) from this Mac's address. The default port check is check.py (availability checks, no
root); this nmap plan is for a deeper look the person asks for.

Writes data/curated/scan-<tier>-<stamp>/{targets.txt, plan.json, heads-up.txt} and /tmp/expose-it-<stamp>/targets.txt;
scan_read.py copies nmap's XML into data/raw/nmap-<stamp>/<tier>.xml and reads it there.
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
POLITE_DELAY = 0.4   # seconds nmap -T2 waits between probes
NMAP = "/opt/homebrew/bin/nmap"   # osascript's do shell script runs with a bare PATH: name nmap by its full path


def vantage(ip):
    """Which interface and source address the scan leaves from: the report calls it an inside view from here."""
    out = {"host": socket.gethostname()}
    try:
        try:   # macOS (and BSD)
            r = subprocess.run(["route", "-n", "get", ip], capture_output=True, text=True, timeout=10).stdout
        except OSError:
            r = ""
        for k in ("interface", "gateway"):
            m = re.search(rf"{k}:\s*(\S+)", r)
            if m:
                out[k] = m.group(1)
        if not out.get("interface"):   # Linux: "ip route get" says dev, via and src on one line
            try:
                r = subprocess.run(["ip", "-o", "route", "get", ip], capture_output=True, text=True, timeout=10).stdout
            except OSError:
                r = ""
            for k, key in (("dev", "interface"), ("via", "gateway"), ("src", "source_address")):
                m = re.search(rf"\b{k}\s+(\S+)", r)
                if m:
                    out[key] = m.group(1)
        if out.get("interface") and not out.get("source_address"):
            i = subprocess.run(["ifconfig", out["interface"]], capture_output=True, text=True, timeout=10).stdout
            m = re.search(r"inet (\d+\.\d+\.\d+\.\d+)", i)
            out["source_address"] = m.group(1) if m else None
    except (OSError, subprocess.TimeoutExpired):
        out["error"] = "route lookup failed"
    return out


RECHECK = ("DANGLING", "ALIVE")   # states whose addresses --recheck may add; NO RECORD has none, PARKED is a third party's


def pick_targets(inv, recheck=()):
    """Our addresses (private, or inside an EASM-confirmed block) behind every name with a NOT PROVEN field, and, with
    --recheck, behind every name in those states (to re-verify a verdict from another vantage); a third party's address
    is listed in `excluded` with its name and why, never a target."""
    bad = [s_ for s_ in recheck if s_ not in RECHECK]
    if bad:
        sys.exit(f"expose-it: --recheck takes {' or '.join(RECHECK)}, not {', '.join(bad)}")
    targets, excluded, why = {}, [], {}
    for r in inv["names"]:
        if r["state"]["value"] in ("NO RECORD", "PARKED"):
            continue
        open_q = [k for k in ("state", "iis", "os", "hostname") if r[k]["value"] == "NOT PROVEN"]
        if r["state"]["value"] in recheck:
            open_q.append(f"re-check of {r['state']['value']}")
        if not open_q:
            continue
        for ip in r["ips"]:
            if ip["scope"] in ("private", "ours"):
                targets.setdefault(ip["ip"], set()).add(r["name"])
                why.setdefault(ip["ip"], set()).update(open_q)
            else:
                excluded.append({"name": r["name"], "ip": ip["ip"], "why": f"{ip['scope']} address: not ours to scan"})
    return targets, excluded, why


def recheck_of(a):
    """The states named by --recheck (comma-separated), upper-cased; none by default."""
    if "--recheck" not in a:
        return ()
    i = a.index("--recheck") + 1
    return tuple(x.strip().upper() for x in (a[i] if i < len(a) else "").split(",") if x.strip())


def ours_blocks(project):
    brec = X.read(X.latest(project, "easm"), "easm_ipblocks")
    return brec["result"] if brec and brec.get("http_status") == 200 else []


# Ports EASM may report open that usually answer over UDP (SNMP, IKE, NTP, OpenVPN, SIP, ...): a TCP check or a SYN
# probe there fails even when the path is fine, so a control on one would discard every result. EASM does not say which.
UDP_LIKE = {53, 67, 68, 69, 123, 137, 138, 161, 162, 500, 514, 520, 1194, 1701, 1812, 1813, 1900, 4500, 5060, 5353, 11211}


def pick_controls(project, inv, targets, ports=None, route_ok=None):
    """Addresses whose answer is known, so a result can prove something (references/scanning.md). Internal: the
    internal resolver on TCP 53. Public: `public_control` in the config, else an open service Defender EASM saw on one
    of ours inside the window -- its address records, and its host records mapped to the host's public addresses (the
    same sightings classify.py counts for EXTERNAL) -- on one of the ports being checked when there is one (the control
    then vouches for that very port from here), else on another port that answers over TCP; newest first. A control
    may also be a target. route_ok(ip): when given, only a control that leaves this Mac the same way as the targets
    (the same interface) can vouch for them."""
    same = route_ok or (lambda ip: True)
    controls = {}
    if any(X.ip_scope(ip, []) == "private" for ip in targets):
        dns_c = X.read(X.latest(project, "dns"), "controls")
        srv = (dns_c or {}).get("result", {}).get("internal_server") if dns_c else None
        if srv and same(srv):
            controls["internal"] = {"ip": srv, "port": 53, "why": "the internal resolver: answers on TCP 53 when this Mac can reach internal addresses"}
    if any(X.ip_scope(ip, []) != "private" for ip in targets):
        eips = X.read(X.latest(project, "easm"), "easm_ips")
        blocks = ours_blocks(project)
        cut = (X.now() - __import__("datetime").timedelta(days=inv["window_days"])).isoformat()
        pc = X.config().get("public_control") or ""
        if pc:   # named by the person: ip:port, one of ours known to answer
            ip_, _, port_ = pc.rpartition(":")
            if X.ip_scope(ip_, blocks) != "ours" or not port_.isdigit():
                sys.exit(f"expose-it: public_control {pc} is not ip:port inside one of our EASM-confirmed blocks. Nothing was written.")
            if same(ip_):
                controls["public"] = {"ip": ip_, "port": int(port_), "why": "named in the config (public_control)"}
            return controls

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
        want = set(ports or [])
        cands = [c_ for c_ in cands if c_[2] not in UDP_LIKE]
        for seen, ip, port, why_ in sorted(cands, key=lambda c_: (c_[2] in want, c_[0]), reverse=True):
            if X.ip_scope(ip, blocks) == "ours" and same(ip):   # a control is checked too: ours only, on the targets' path
                controls["public"] = {"ip": ip, "port": port, "why": why_}
                break
    return controls


def refuse_strays(project, targets, controls, what="scan"):
    """The last line of defence: nothing outside our space reaches the target list, control or not."""
    blocks = ours_blocks(project)
    stray = sorted(ip for ip in set(targets) | {c["ip"] for c in controls.values()} if X.ip_scope(ip, blocks) == "foreign")
    if stray:
        sys.exit(f"expose-it: refusing to plan a {what} of {len(stray)} address(es) outside our space ({', '.join(stray[:5])}). Nothing was written.")


def port_reads(project):
    """Every port result -- nmap tier1 reads and availability checks (check.py; one per path) -- oldest first, by stamp."""
    reads = glob.glob(os.path.join(project, "data", "raw", "nmap-*", "tier1.json")) + \
        glob.glob(os.path.join(project, "data", "raw", "check-*", "check.json"))
    return sorted(reads, key=lambda p: os.path.basename(os.path.dirname(p)).split("-", 1)[1])


def newest_port_read(project):
    """The newest port result, by its stamp."""
    reads = port_reads(project)
    return reads[-1] if reads else None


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
    targets, excluded, why = pick_targets(inv, recheck_of(a))
    scan_ports = ports
    if tier == "tier2":
        reads = port_reads(project)
        if not reads:
            sys.exit("expose-it: no tier1 or availability-check result yet: tier2 looks only at what one found open")
        open_ports = {}   # the newest result of each address wins (a check runs one result per path)
        for rp in reads:
            with open(rp, encoding="utf-8") as f:
                t1 = json.load(f)["result"]
            for h in t1["hosts"]:
                open_ports[h["address"]] = sorted({p["port"] for p in h["ports"] if p["state"] == "open"})
        targets = {ip: n for ip, n in targets.items() if open_ports.get(ip)}
        scan_ports = sorted({p for ip in targets for p in open_ports[ip]})
    controls = pick_controls(project, inv, targets, scan_ports)   # both tiers carry their own controls: each scan vouches for itself
    for c in controls.values():
        if c["port"] not in scan_ports:
            scan_ports = sorted(scan_ports + [c["port"]])
    if not targets:
        print(f"/expose-it {X.version()}: nothing to scan in {tier}: no address of ours is left NOT PROVEN"
              + (" with an open port" if tier == "tier2" else ""))
        return
    refuse_strays(project, targets, controls)
    stamp = X.stamp()
    cur = os.path.join(project, "data", "curated", f"scan-{tier}-{stamp}")
    raw = os.path.join(project, "data", "raw", f"nmap-{stamp}")
    # nmap runs as root through macOS's administrator prompt; its inputs and outputs live in a scratch folder outside
    # ~/Documents (privacy protection can stop a root process there), and scan_read.py copies the result into data/raw
    scratch = os.path.join(os.environ.get("EXPOSE_IT_SCRATCH", "/tmp"), f"expose-it-{stamp}")
    for d_ in (cur, raw, scratch):
        os.makedirs(d_, exist_ok=True)
    os.chmod(scratch, 0o755)
    tfile, xml = os.path.join(cur, "targets.txt"), os.path.join(raw, f"{tier}.xml")
    s_tfile, s_xml, s_log = (os.path.join(scratch, f) for f in ("targets.txt", f"{tier}.xml", "nmap.log"))
    allt = set(targets) | {c["ip"] for c in controls.values()}
    body = "\n".join(sorted(allt, key=lambda s: tuple(int(x) if x.isdigit() else 0 for x in re.split(r"[.:]", s)))) + "\n"
    for f_ in (tfile, s_tfile):
        with open(f_, "w", encoding="utf-8") as f:
            f.write(body)
    os.chmod(s_tfile, 0o644)
    p = ",".join(map(str, scan_ports))
    nmap = NMAP if os.path.exists(NMAP) else "nmap"
    common = f"-Pn -n -T2 --max-retries 1 --max-rate {RATE} --reason -p {p} -iL {s_tfile} -oX {s_xml}"
    run = (f"{nmap} -sS {common}" if tier == "tier1" else
           f"{nmap} -sS -sV --version-light -O --osscan-limit --script {SCRIPTS} {common}")
    cmd = f"osascript -e 'do shell script \"{run} > {s_log} 2>&1 &\" with administrator privileges'"
    # -T2 ("polite") waits 0.4 s between probes across the whole scan, so the delay sets the pace, not the rate cap
    probes = len(allt) * len(scan_ports) * 2
    minutes = round(max(probes / RATE, probes * POLITE_DELAY) / 60)
    v = vantage(next(iter(targets)))
    plan = {"tier": tier, "made": X.now().isoformat(timespec="seconds"), "version": X.version(), "command": cmd,
            "targets": {ip: sorted(n) for ip, n in targets.items()}, "open_questions": {ip: sorted(q) for ip, q in why.items() if ip in targets},
            "ports": scan_ports, "rate_pps": RATE, "probes_at_most": probes, "minutes_at_most": minutes,
            "excluded": excluded, "vantage": v, "xml": os.path.abspath(xml), "scratch_xml": s_xml, "scratch_log": s_log,
            "stealthy": tier == "tier1", "controls": controls}
    X.write_json(cur, "plan.json", plan)
    src = v.get("source_address") or "this Mac's address"
    heads = (f"Heads-up - running a {'slow SYN-only port check' if tier == 'tier1' else 'service and OS check'} from my Mac {v.get('host')} "
             f"(local address {src}; you may see it as my VPN or Zscaler address) against {len(targets)} of our own addresses, {len(scan_ports)} ports, "
             f"one probe every {POLITE_DELAY} s at most, starting <time> - expect scan detections from it in ExtraHop, Defender and the firewall "
             f"for up to {minutes} minute(s) - it is part of a check of which {inv['zone_label']} names are still in use, "
             "and nothing is changed on any host.")
    with open(os.path.join(cur, "heads-up.txt"), "w", encoding="utf-8") as f:
        f.write(heads + "\n")
    print(f"/expose-it {X.version()}: {tier} plan, {len(targets)} addresses x {len(scan_ports)} ports "
          f"(up to ~{minutes} min: -T2 waits {POLITE_DELAY} s between probes); {len(excluded)} third-party addresses NOT scanned")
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
    print("\nRun as root through macOS's administrator prompt (the password goes into the macOS window, never into the chat; "
          "the command returns at once and nmap runs in the background):\n" + cmd)
    print(f"\nWhen {s_xml} ends with </nmaprun>: python3 -I {os.path.join(X.HERE, 'scan_read.py')} {project} {s_xml}"
          f"\n(it copies the result and nmap's log into {raw}/ and reads it there)")


if __name__ == "__main__":
    main()
