#!/usr/bin/env python3
"""The generated tables of technical.md, written between markers from data/derived/inventory.json.

  python3 -I blocks.py <project>          # write them into technical.md
  (check_expose.py imports blocks() and holds technical.md to it)

technical.md carries each pair of marker lines once, where the run wants the table:
  <!-- expose-it:counts -->    ... <!-- /expose-it:counts -->     every count, by state and by question
  <!-- expose-it:coverage -->  ... <!-- /expose-it:coverage -->   each source: read or not, and what it covers
  <!-- expose-it:findings -->  ... <!-- /expose-it:findings -->   every ALIVE, PARKED and DANGLING name with its evidence and
                                                                  where to look; NOT PROVEN grouped by what would settle it
  <!-- expose-it:gaps -->      ... <!-- /expose-it:gaps -->       every gap and the exact access that closes it
The run writes the prose around them; the build rewrites what is between them, so a figure cannot drift.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _expose as X  # noqa: E402
from inventory_build import STATES, cell, ranges  # noqa: E402

NAMES = ("counts", "coverage", "findings", "gaps")


def start(n):
    return f"<!-- expose-it:{n} -->"


def end(n):
    return f"<!-- /expose-it:{n} -->"


def blocks(inv):
    R = inv["names"]
    by = {s: [r for r in R if r["state"]["value"] == s] for s in STATES}
    alive = by["ALIVE"]
    resolving = [r for r in R if r["state"]["value"] != "NO RECORD"]
    W = inv["window_days"]
    out = {}

    c = ["| Measure | Count |", "|---|---|", f"| Names checked | {len(R):,} |"]
    c += [f"| {s} | {len(by[s]):,} |" for s in STATES]
    c += [f"| Names that resolve | {len(resolving):,} |",
          f"| In public DNS | {sum(1 for r in R if r['public_dns'] == 'yes'):,} |",
          f"| In internal DNS | {sum(1 for r in R if r['internal_dns'] == 'yes'):,} |"]
    for v in ("EXTERNAL", "INTERNAL", "NOT PROVEN"):
        c.append(f"| ALIVE, exposure {v} | {sum(1 for r in alive if r['exposure']['value'] == v):,} |")
    for v in ("YES", "NO", "NOT PROVEN"):
        c.append(f"| ALIVE, IIS {v} | {sum(1 for r in alive if r['iis']['value'] == v):,} |")
    c.append(f"| ALIVE, OS NOT PROVEN | {sum(1 for r in alive if r['os']['value'] == 'NOT PROVEN'):,} |")
    c.append(f"| ALIVE, hostname NOT PROVEN | {sum(1 for r in alive if r['hostname']['value'] == 'NOT PROVEN'):,} |")
    c.append(f"| Managed devices that connected (distinct, {W} days) | {len({d['device'] for r in R for d in r['accessed'].get('devices', [])}):,} |")
    cov = inv.get("coverage", {})
    c.append(f"| Names linked to an Entra application (directly or by certificate) | {cov.get('entra_names', 0):,} |")
    users = len({u['user'] for r in R for u in r['accessed'].get('users', [])})
    c.append(f"| Users who signed in (distinct, {W} days) | "
             + (f"{users:,}" if cov.get("entra_names") and cov.get("entra_workspaces") else
                "not searched (sign-ins are searched only through an application that names a host)") + " |")
    c.append(f"| Zone names outside the asked range (not checked) | {inv.get('zone_outside_range', 0):,} |")
    c.append(f"| Gaps | {len(inv['gaps']):,} |")
    zs = inv.get("zones") or {}
    if zs:   # per zone: a run over several domains must not hide one domain's names inside the totals
        yn = lambda v: "not read" if v is None else ("yes" if v else "no")
        c += ["", "| Zone | Names | NO RECORD | ALIVE | PARKED | DANGLING | NOT PROVEN | Wildcard (public / internal) | CAA (public) |",
              "|---|---|---|---|---|---|---|---|---|"]
        for d, z in zs.items():
            st = z["states"]
            caa = "not read" if z.get("caa") is None else ("; ".join(z["caa"]) or "none (any authority may issue)")
            c.append(f"| {d} | {z['names']:,} | " + " | ".join(f"{st.get(k, 0):,}" for k in ("NO RECORD", "ALIVE", "PARKED", "DANGLING", "NOT PROVEN"))
                     + f" | {yn(z.get('wildcard_public'))} / {yn(z.get('wildcard_internal'))} | {cell(caa)} |")
    out["counts"] = c

    cv = inv["coverage"]
    yn = lambda b: "read" if b else "NOT READ"
    pc = cv.get("port_check") or {}
    out["coverage"] = ["| Source | Status | What it decides |", "|---|---|---|",
                       f"| Public DNS (DNS over HTTPS) | {yn(cv['public_dns'])} | whether a name exists outside; its addresses and aliases |",
                       f"| Internal DNS ({cell(inv.get('internal_resolver', ''))}) | {yn(cv['internal_dns'])} | whether a name exists inside |",
                       f"| Route 53 zone listing | {yn(cv['route53'])} | names in the public zone that no pattern guessed |",
                       f"| Defender EASM ({cell(inv.get('easm_workspace', ''))}) | {yn(cv['easm'])}; {cv['easm_blocks']} confirmed blocks | "
                       "our address space; services seen open from the internet (EXTERNAL); web components (IIS) |",
                       f"| Address owners (RIPEstat) | {yn(cv['owners'])} | who holds a third-party address (PARKED) |",
                       f"| Defender for Endpoint (advanced hunting, {W} days) | {yn(cv['defender'])} | device, OS, IIS installed or running; managed devices that connected |",
                       f"| Entra applications | {yn(cv['entra_apps'])} | which application a host serves |",
                       f"| Entra sign-ins | {', '.join(cv['entra_workspaces']) or 'NOT READ'} | users who signed in successfully |",
                       f"| Availability check (a connection, a TLS handshake naming the host and one HEAD; ports "
                       f"{', '.join(map(str, pc.get('check_ports') or [])) or '-'}) | "
                       f"{str(pc.get('check', 0)) + ' addresses' if pc.get('check') or pc.get('check_discarded') else 'not run'}"
                       + (f"; {pc['check_discarded']} more checked, results discarded" if pc.get("check_discarded") else "")
                       + (f"; a later re-check of {pc['check_superseded']} discarded (their earlier result stands)" if pc.get("check_superseded") else "")
                       + " | "
                       "whether anything answers on those ports (ALIVE, or DANGLING when nothing does); IIS from the Server header; the host's name from its certificate |",
                       f"| nmap tier 1 (SYN only, 35 ports) | {str(pc.get('tier1', 0)) + ' addresses' if pc.get('tier1') else 'not run'} | whether anything answers (ALIVE or DANGLING) |",
                       f"| nmap tier 2 (service, OS, scripts) | {str(pc.get('tier2', 0)) + ' addresses' if pc.get('tier2') else 'not run'} | IIS, OS, the host's own name |"]

    f = []
    for s in ("ALIVE", "PARKED", "DANGLING"):
        f += [f"#### {s} ({len(by[s]):,})", ""]
        if not by[s]:
            f += ["None.", ""]
            continue
        if s == "ALIVE":
            f += ["| Name | Addresses | Internal / external | IIS | OS | Hostname | Evidence (where to look) |", "|---|---|---|---|---|---|---|"]
            for r in by[s]:
                items = []   # each fact once, even when it backs both the state and the exposure
                for e in r["state"]["evidence"] + r["exposure"].get("evidence", []) + r["iis"].get("evidence", []) + r["os"].get("evidence", []):
                    t = f"{e['fact']}" + (f", {e['seen']}" if e.get("seen") and e["seen"] not in e["fact"] else "") + f" [{e['where']}]"
                    if e["source"] != "DNS" and t not in items:
                        items.append(t)
                evid = "; ".join(items)
                f.append("| " + " | ".join(cell(v) for v in (
                    r["name"], ", ".join(f"{i['ip']} ({i['scope']})" for i in r["ips"]),
                    f"{r['exposure']['value']}: {r['exposure'].get('reason', '')}", r["iis"]["value"],
                    f"{r['os']['value']}" + (f" ({r['os']['source']})" if r["os"].get("source") else ""),
                    f"{r['hostname']['value']}" + (f" ({r['hostname']['source']})" if r["hostname"].get("source") else ""), evid)) + " |")
        else:
            f += ["| Name | Addresses | Why | Evidence (where to look) |", "|---|---|---|---|"]
            for r in by[s]:
                evid = "; ".join(f"{e['fact']} [{e['where']}]" for e in r["state"]["evidence"])
                f.append("| " + " | ".join(cell(v) for v in (r["name"], ", ".join(f"{i['ip']} ({i['scope']})" for i in r["ips"]) or "-",
                                                             r["state"]["reason"], evid)) + " |")
        f.append("")
    f += [f"#### NOT PROVEN ({len(by['NOT PROVEN']):,}), by what would settle it", ""]
    groups = {}
    for r in by["NOT PROVEN"]:
        groups.setdefault(r["state"]["reason"], []).append(r["name"])
    if not groups:
        f += ["None.", ""]
    else:
        f += ["| What is missing | Names | Which |", "|---|---|---|"]
        for why, ns in sorted(groups.items(), key=lambda kv: -len(kv[1])):
            f.append(f"| {cell(why)} | {len(ns):,} | {cell('; '.join(ranges(ns)))} |")
        f.append("")
    f += [f"#### NO RECORD ({len(by['NO RECORD']):,})", "", ("; ".join(ranges([r["name"] for r in by["NO RECORD"]])) or "None.") + ""]
    out["findings"] = f

    out["gaps"] = ["| Source | Not read | Closes it |", "|---|---|---|"] + [
        "| " + " | ".join(cell(v) for v in (g["source"], g["not_read"], g["closes_it"])) + " |" for g in inv["gaps"]]
    return {k: "\n".join([start(k)] + v + [end(k)]) for k, v in out.items()}


def inject(project, inv):
    p = os.path.join(project, "technical.md")
    if not os.path.isfile(p):
        return "no technical.md yet"
    raw = open(p, encoding="utf-8").read()
    txt = raw
    missing = []
    for k, b in blocks(inv).items():
        s, e = start(k), end(k)
        if txt.count(s) != 1 or txt.count(e) != 1 or txt.index(e) < txt.index(s):
            missing.append(f"{s} ... {e}")
            continue
        txt = txt[:txt.index(s)] + b + txt[txt.index(e) + len(e):]
    if missing:
        sys.exit("expose-it: technical.md needs each of these marker pairs once, where the table goes:\n  " + "\n  ".join(missing))
    if txt != raw:
        with open(p, "w", encoding="utf-8") as fh:
            fh.write(txt)
    return f"{len(NAMES)} generated tables in technical.md"


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    inv = X.load_json(sys.argv[1], "data/derived/inventory.json")
    if not inv:
        sys.exit("expose-it: no data/derived/inventory.json (run classify.py)")
    print(f"/expose-it {X.version()}: " + inject(sys.argv[1], inv))


if __name__ == "__main__":
    main()
