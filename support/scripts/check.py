#!/usr/bin/env python3
"""Availability checks of the addresses the passive reads could not settle -- what a monitor does, not a scan.

  python3 -I check.py <project> [--ports 443,80] [--workers 4] [--gap 2-8] [--pause 20-60] [--every 15-30]
                                [--timeout 3] [--http-ports 80,8080] [--tls-ports 443,8443]
                                [--control-public ip:port] [--control-internal ip:port] [--blackhole ip:port]
                                [--recheck DANGLING[,ALIVE]] [--dry-run]

Targets: the same as scan_plan.py's -- every address of ours (private, or inside an EASM-confirmed block) behind a name
still NOT PROVEN in data/derived/inventory.json; with --recheck DANGLING (or ALIVE), also our addresses behind names in
that state, to re-verify a verdict from another vantage. A third party's address is never touched (refused, control
or not).

Each address, the way an uptime monitor checks a site, under the host name it serves:
  443  a full TCP connection, a TLS handshake naming the host (SNI), then one HTTP HEAD / for the host name
  80   a full TCP connection and one HTTP HEAD / for the host name
  any other port given: a TCP connection only (one HEAD when it is listed in --http-ports)
Every request says what it is (User-Agent "expose-it/<version> availability check"). No root, no raw packets, no
half-open connections, nothing beyond the handshake and one HEAD. Per port it records open (and, when they come back,
the certificate's subject, names and issuer, and the Server header), closed (refused) or silent (no answer in time).

Timing: a few workers (default 4), each checking one address at a time, in random order, with a random gap between
addresses (default 2-8 s) and a longer random pause (default 20-60 s) after a random number of them (default every
15-30). The traffic looks like what it is -- availability checks spread over minutes -- not a sweep.

Paths: the targets are grouped by the interface this Mac sends them out of (a split VPN sends some through the tunnel
and the rest out of the local network). Each path is checked on its own, with controls on that same path -- a control
that leaves another way vouches for nothing here -- and saves its own data/raw/check-<stamp>/check.json. A path with no
never-used address on it is not checked; its addresses stay NOT PROVEN.

Controls (references/scanning.md), per path, each checked at the start, the middle and the end:
  public     one of ours known to answer (config public_control, else the newest open service Defender EASM saw on one
             of ours inside the window); every check of it must answer, or silence on a public address proves nothing
  internal   the internal resolver on TCP 53, when there are private targets; the same
  blackhole  192.0.2.1:443 (TEST-NET-1, never in use) must never answer: if it does, something between this Mac and the
             addresses answers for everything (a proxy), and every result is discarded. When 192.0.2.1 leaves another
             way than the path's targets, port 9 (discard) on the path's control address takes its place

Writes data/raw/check-<stamp>/check.json (save() shape). classify.py reads it as a port check: the ports with their
state, why, and what answered. Prints the heads-up draft for the security operations team first; never sends it.
"""
import os
import random
import socket
import ssl
import sys
import tempfile
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _expose as X  # noqa: E402
import scan_plan as SP  # noqa: E402

C = X.C
RNG = random.SystemRandom()
BLACKHOLE = "192.0.2.1:443"
TLS_PORTS = {443, 8443, 9443}
HTTP_PORTS = {80, 8000, 8008, 8080, 8081, 8082, 8888}


class Opt:
    def __init__(self, a):
        def val(flag, default):
            return a[a.index(flag) + 1] if flag in a and a.index(flag) + 1 < len(a) else default

        def rng(flag, default):
            lo, _, hi = val(flag, default).partition("-")
            return float(lo), float(hi or lo)

        def ints(flag, default):
            return [int(p) for p in val(flag, default).split(",") if p.strip()]
        self.project = a[0]
        self.ports = ints("--ports", "443,80")
        self.workers = max(1, int(val("--workers", "4")))
        self.gap, self.pause, self.every = rng("--gap", "2-8"), rng("--pause", "20-60"), rng("--every", "15-30")
        self.timeout = float(val("--timeout", "3"))
        self.tls_ports = set(ints("--tls-ports", ",".join(map(str, sorted(TLS_PORTS)))))
        self.http_ports = set(ints("--http-ports", ",".join(map(str, sorted(HTTP_PORTS)))))
        self.c_public, self.c_internal = val("--control-public", ""), val("--control-internal", "")
        self.blackhole = val("--blackhole", BLACKHOLE)
        self.dry = "--dry-run" in a
        self.recheck = SP.recheck_of(a)
        self.ua = f"expose-it/{X.version()} availability check"


def cert_info(der):
    """Subject, names and issuer of the certificate the host presented (stdlib only; None when it cannot be read)."""
    if not der:
        return None
    fn = None
    try:
        with tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False) as f:
            f.write(ssl.DER_cert_to_PEM_cert(der))
            fn = f.name
        d = ssl._ssl._test_decode_cert(fn)
    except Exception:   # an unreadable certificate is recorded as not read, never guessed
        return None
    finally:
        if fn:
            os.unlink(fn)
    subj = {k: v for rdn in d.get("subject", ()) for k, v in rdn}
    iss = {k: v for rdn in d.get("issuer", ()) for k, v in rdn}
    return {"subject": {"commonName": subj.get("commonName")}, "issuer": {"organizationName": iss.get("organizationName"),
            "commonName": iss.get("commonName")}, "notAfter": d.get("notAfter"),
            "names": [v for t, v in d.get("subjectAltName", ()) if t == "DNS"][:20]}


def head(sock, host, ua, timeout):
    """One HTTP HEAD / for the host name; the status line and the headers that name the server, or None."""
    req = f"HEAD / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {ua}\r\nAccept: */*\r\nConnection: close\r\n\r\n"
    data = b""
    try:
        sock.settimeout(timeout)
        sock.sendall(req.encode("ascii", "ignore"))
        while len(data) < 16384 and b"\r\n\r\n" not in data:
            chunk = sock.recv(4096)
            if not chunk:
                break
            data += chunk
    except (OSError, ssl.SSLError):
        pass
    if not data.startswith(b"HTTP/"):
        return None
    lines = data.split(b"\r\n\r\n")[0].decode("latin-1").split("\r\n")
    hdrs = {}
    for ln in lines[1:]:
        k, _, v = ln.partition(":")
        hdrs[k.strip().lower()] = v.strip()
    return {"status": lines[0][:100], "server": hdrs.get("server", "")[:200], "powered_by": hdrs.get("x-powered-by", "")[:100],
            "location": hdrs.get("location", "")[:300]}


def check_port(ip, port, host, opt, connect_only=False):
    out = {"port": port, "protocol": "tcp", "service": {}, "scripts": {}}
    t0 = time.time()
    try:
        s = socket.create_connection((ip, port), timeout=opt.timeout)
    except ConnectionRefusedError:
        out.update(state="closed", reason="conn-refused")
        return out
    except (socket.timeout, TimeoutError):
        out.update(state="filtered", reason="no-response")
        return out
    except OSError as e:
        out.update(state="filtered", reason=f"no connection ({e.strerror or type(e).__name__})")
        return out
    out.update(state="open", reason="tcp-connect", seconds=round(time.time() - t0, 2))
    try:
        if connect_only:
            return out
        if port in opt.tls_ports:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE   # record what is presented; trust is not the question
            try:
                s = ctx.wrap_socket(s, server_hostname=host if not host[:1].isdigit() else None)
                out["reason"], out["service"] = "tls-handshake", {"name": "ssl"}
                ci = cert_info(s.getpeercert(binary_form=True))
                if ci:
                    out["scripts"]["ssl-cert"] = {"output": f"subject {ci['subject']['commonName']}; issuer "
                                                            f"{ci['issuer']['organizationName'] or ci['issuer']['commonName']}", "elems": ci}
                h = head(s, host, opt.ua, opt.timeout)
            except (ssl.SSLError, OSError) as e:
                out["tls_error"], h = str(e)[:200], None
            if h:
                out["reason"], out["http"] = "tls-handshake, http-response", h
                out["service"] = dict({"name": "https"}, **({"product": h["server"]} if h["server"] else {}))
                out["scripts"]["http-server-header"] = {"output": h["server"], "elems": {}}
        elif port in opt.http_ports:
            h = head(s, host, opt.ua, opt.timeout)
            if h:
                out["reason"], out["http"] = "http-response", h
                out["service"] = dict({"name": "http"}, **({"product": h["server"]} if h["server"] else {}))
                out["scripts"]["http-server-header"] = {"output": h["server"], "elems": {}}
    finally:
        try:
            s.close()
        except OSError:
            pass
    return out


def ipport(s):
    ip, _, port = s.rpartition(":")
    if not ip or not port.isdigit():
        sys.exit(f"expose-it: '{s}' is not ip:port. Nothing was checked.")
    return ip, int(port)


def route_of(ip, cache):
    """The interface this Mac sends ip out of (the vantage for that address). When no route can be read, every address
    is on one path, "unknown": targets and controls are then compared alike, as before paths existed."""
    if ip not in cache:
        cache[ip] = SP.vantage(ip)
    return cache[ip].get("interface") or "unknown"


def plan_groups(project, inv, opt, targets):
    """Targets grouped by the interface they leave through (a split VPN sends some through the tunnel, the rest out of
    the local network). Each group gets controls on its own path -- a control on another path vouches for nothing here
    -- and a blackhole on its own path: 192.0.2.1 when it leaves the same way, else the public control's address on
    port 9 (discard, never in use). A group with no blackhole on its path is not checked: an answer there could be
    something in between answering for everything."""
    rc = {}
    by = {}
    for ip in targets:
        by.setdefault(route_of(ip, rc), []).append(ip)
    by_ip = {}
    for r in inv["names"]:
        for ip in r["ips"]:
            by_ip.setdefault(ip["ip"], []).append(r["name"])
    bh_ip0, bh_port0 = ipport(opt.blackhole)
    named = {k: dict(zip(("ip", "port"), ipport(v_)), why="named on the command line")
             for k, v_ in (("public", opt.c_public), ("internal", opt.c_internal)) if v_}
    SP.refuse_strays(project, {}, named, "check")   # a named control must be ours, whichever way it leaves
    groups = []
    for iface, ips in sorted(by.items(), key=lambda kv: -len(kv[1])):
        tg = {ip: targets[ip] for ip in ips}
        controls = SP.pick_controls(project, inv, tg, opt.ports, route_ok=lambda ip, i=iface: route_of(ip, rc) == i)
        for kind, c in named.items():
            if route_of(c["ip"], rc) == iface:
                controls[kind] = dict(c)
        SP.refuse_strays(project, tg, controls, "check")
        for c in controls.values():
            c["host"] = sorted(by_ip.get(c["ip"], [c["ip"]]))[0]
        if route_of(bh_ip0, rc) == iface:
            bh = {"ip": bh_ip0, "port": bh_port0, "why": "never in use: must stay silent"}
        elif controls:
            k = "public" if "public" in controls else "internal"
            bh = {"ip": controls[k]["ip"], "port": 9, "why": f"{opt.blackhole} leaves another way; port 9 (discard) on the "
                  f"{k} control's address, on this path, is never in use: must stay silent"}
        else:
            bh = None
        groups.append({"interface": iface, "targets": tg, "controls": controls, "blackhole": bh, "vantage": rc[ips[0]]})
    return groups


def main():
    a = sys.argv[1:]
    if not a or a[0].startswith("-"):
        sys.exit(__doc__)
    opt = Opt(a)
    project = opt.project
    inv = X.load_json(project, "data/derived/inventory.json")
    if not inv:
        sys.exit("expose-it: classify the passive reads first (classify.py): the check looks only at what they left NOT PROVEN")
    targets, excluded, why = SP.pick_targets(inv, opt.recheck)
    if not targets:
        print(f"/expose-it {X.version()}: nothing to check: no address of ours is left NOT PROVEN"
              + (f" or behind a {' or '.join(opt.recheck)} name" if opt.recheck else ""))
        return
    groups = plan_groups(project, inv, opt, targets)
    run = [g for g in groups if g["blackhole"]]
    n_all = sum(len(g["targets"]) for g in run)
    per = len(opt.ports) * opt.timeout + sum(opt.gap) / 2
    est = 0
    for g in run:
        pauses = len(g["targets"]) / max(1.0, sum(opt.every) / 2) * (sum(opt.pause) / 2)
        est += (len(g["targets"]) * per + pauses) / opt.workers / 60
    est = round(est) or 1
    print(f"/expose-it {X.version()}: availability check of {n_all} of our addresses, ports {', '.join(map(str, opt.ports))}; "
          f"{opt.workers} at a time, random order, {opt.gap[0]:g}-{opt.gap[1]:g} s apart, a {opt.pause[0]:g}-{opt.pause[1]:g} s pause "
          f"every {opt.every[0]:g}-{opt.every[1]:g}; up to ~{est} min; {len(excluded)} third-party address(es) never touched"
          + (f"; {len(groups)} paths, each with its own controls" if len(groups) > 1 else ""))
    for g in groups:
        v = g["vantage"]
        print(f"vantage{' (' + str(len(g['targets'])) + ' addresses)' if len(groups) > 1 else ''}: leaves through {v.get('interface')} "
              f"({v.get('source_address') or 'this Mac' + chr(39) + 's address'}) via {v.get('gateway')}; the controls decide what the result can prove")
        for k, c in g["controls"].items():
            print(f"  control ({k}): {c['ip']}:{c['port']} - {c['why']}")
        if g["blackhole"]:
            print(f"  control (blackhole): {g['blackhole']['ip']}:{g['blackhole']['port']} - {g['blackhole']['why']}")
        else:
            print(f"  NOT CHECKED: no never-used address leaves through {g['interface']} (no control on that path to borrow "
                  "port 9 from), so an answer there could be something in between: these addresses stay NOT PROVEN")
        if g["blackhole"] and any(X.ip_scope(ip, []) != "private" for ip in g["targets"]) and "public" not in g["controls"]:
            print("  NOTE: no public control on this path: an answer still counts, but silence on a public address proves nothing")
        if any(X.ip_scope(ip, []) == "private" for ip in g["targets"]) and "internal" not in g["controls"]:
            print("  WARNING: private targets but no internal control on this path: their results will be discarded")
    v0 = groups[0]["vantage"]
    srcs = ", ".join(sorted({g["vantage"].get("source_address") or "?" for g in run})) or "?"
    heads = (f"Heads-up - running availability checks from my Mac {v0.get('host')} (local address {srcs}; you may see it as my VPN or "
             f"Zscaler address) against {n_all} of our own addresses on port(s) {', '.join(map(str, opt.ports))}: a normal connection, "
             f"a TLS handshake and one HTTP HEAD request each, user agent \"{opt.ua}\", {opt.workers} at a time with random "
             f"gaps, starting <time>, for up to {est} minute(s) - it is part of a check of which {inv['zone_label']} names are still in "
             "use, and nothing is changed on any host.")
    print("\nHeads-up for the security operations team (draft, never sent by the skill):\n" + heads)
    if opt.dry:
        print("\n--dry-run: nothing was checked")
        return
    for i, g in enumerate(run):
        if i:
            time.sleep(1.1)   # each path saves its own check-<stamp>: never two in the same second
        if len(run) > 1:
            print(f"--- path {i + 1} of {len(run)}: {len(g['targets'])} addresses through {g['interface']}", flush=True)
        run_group(project, opt, g, excluded, why)


def run_group(project, opt, g, excluded, why):
    targets, controls, v = g["targets"], g["controls"], g["vantage"]
    bh_ip, bh_port = g["blackhole"]["ip"], g["blackhole"]["port"]
    order = list(targets)
    RNG.shuffle(order)
    lock = threading.Lock()
    results, checks = {}, {k: [] for k in controls}
    checks["blackhole"] = []
    done = [0]

    def control_round(label):
        for k, c in controls.items():
            r = check_port(c["ip"], c["port"], c["host"], opt, connect_only=True)
            checks[k].append({"at": label, "time": X.now().isoformat(timespec="seconds"), "state": r["state"], "reason": r["reason"]})
        r = check_port(bh_ip, bh_port, bh_ip, opt, connect_only=True)
        checks["blackhole"].append({"at": label, "time": X.now().isoformat(timespec="seconds"), "state": r["state"], "reason": r["reason"]})
        print(f"controls ({label}): " + ", ".join(f"{k} {'answered' if v_[-1]['state'] in ('open', 'closed') else 'silent'}"
                                                  for k, v_ in checks.items()), flush=True)

    queue = list(order)
    mid = len(order) // 2

    def worker():
        since, nxt = 0, RNG.uniform(*opt.every)
        while True:
            with lock:
                if not queue:
                    return
                ip = queue.pop()
            host = sorted(targets[ip])[0]
            ports = [check_port(ip, p, host, opt) for p in opt.ports]
            with lock:
                results[ip] = {"address": ip, "name": host, "checked_at": X.now().isoformat(timespec="seconds"), "ports": ports}
                done[0] += 1
                n = done[0]
                if n % max(1, len(order) // 10) == 0 or n == len(order):
                    op = sum(1 for r in results.values() if any(p["state"] == "open" for p in r["ports"]))
                    print(f"  {n}/{len(order)} checked, {op} with an open port", flush=True)
            if n == mid:
                control_round("middle")
            since += 1
            time.sleep(RNG.uniform(*opt.gap))
            if since >= nxt:
                time.sleep(RNG.uniform(*opt.pause))
                since, nxt = 0, RNG.uniform(*opt.every)

    start = X.now().isoformat(timespec="seconds")
    control_round("start")
    exit_ = "success"
    try:
        ts = [threading.Thread(target=worker, daemon=True) for _ in range(min(opt.workers, len(order)))]
        for t in ts:
            t.start()
        for t in ts:
            while t.is_alive():
                t.join(0.5)
        control_round("end")
    except KeyboardInterrupt:
        exit_ = "interrupted"
        print("interrupted: saving what was checked", flush=True)
    end = X.now().isoformat(timespec="seconds")

    def answered(k):
        got = checks.get(k) or []
        return None if k not in controls else (bool(got) and all(c["state"] in ("open", "closed") for c in got))
    proxy = any(c["state"] == "open" for c in checks["blackhole"])
    raw = {"internal": answered("internal"), "public": answered("public")}
    vc = {"internal_reachable": raw["internal"], "public_reachable": raw["public"], "proxy_answers": proxy}
    if proxy:   # something answers for an address that is never in use: no answer here proves anything
        # *_reachable then means "can this path vouch": no, whatever the controls did. What they did is kept apart, so a
        # reader never takes the discard for a control that failed.
        vc["internal_reachable"] = False if "internal" in controls else None
        vc["public_reachable"] = False if "public" in controls else None
        vc["controls_answered"] = {k: v_ for k, v_ in raw.items() if v_ is not None}
        print("PROXY: the never-used address answered: something between this Mac and the targets answers for everything; "
              "every result is discarded")
    hosts = []
    for ip in order:
        r = results.get(ip)
        if not r:
            continue
        st = "up" if any(p["state"] in ("open", "closed") for p in r["ports"]) else "unknown"
        hosts.append({"address": ip, "status": st, "reason": "availability check", "hostnames": [r["name"]], "ports": r["ports"],
                      "other_ports": None, "os": [], "hostscripts": {}, "checked_at": r["checked_at"]})
    res = {"scan": {"kind": "check", "args": f"expose-it availability check: ports {','.join(map(str, opt.ports))}, TCP connect, "
                    f"TLS handshake with the host name, one HTTP HEAD; user agent {opt.ua}", "start": start, "end": end,
                    "nmap": None, "exit": exit_, "summary": f"{len(hosts)} of {len(order)} addresses checked"},
           "hosts": hosts, "controls": dict(controls, blackhole={"ip": bh_ip, "port": bh_port, "why": g["blackhole"]["why"]}),
           "control_checks": checks, "vantage_checks": vc, "vantage": v,
           "control_ips": sorted(({c["ip"] for c in controls.values()} | {bh_ip}) - set(targets)),   # a target keeps its own result
           "path": {"interface": g["interface"], "why": "the controls and the blackhole leave this Mac the same way as these targets"},
           "timing": {"workers": opt.workers, "gap_s": opt.gap, "pause_s": opt.pause, "every": opt.every, "timeout_s": opt.timeout,
                      "order": "random"}, "excluded": excluded, "open_questions": {ip: sorted(q) for ip, q in why.items()}}
    od = X.outdir(project, "check")
    C.save(od, "check", "check", {"targets": len(order), "ports": opt.ports, "user_agent": opt.ua}, 200, res)
    op = [h for h in hosts if any(p["state"] == "open" for p in h["ports"])]
    print(f"/expose-it {X.version()}: {len(hosts)} addresses checked ({exit_}), {len(op)} with an open port; controls: "
          + ", ".join(f"{k} {'answered' if v_ else 'DID NOT answer'}" for k, v_ in raw.items() if v_ is not None)
          + ("; the never-used address answered too: every result is discarded, open ports included" if proxy else ""))
    for k in ("internal_reachable", "public_reachable"):
        if vc[k] is False and not proxy:
            print(f"CONTROL FAILED: {k.replace('_reachable', '')} control did not answer every time, so silence on those addresses "
                  "proves nothing (they stay NOT PROVEN); an open port still counts")
    print(f"saved {os.path.relpath(od, project)}/check.json")


if __name__ == "__main__":
    main()
