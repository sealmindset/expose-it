#!/usr/bin/env python3
"""Draft the messages for the CSIRT channel from data/derived/inventory.json. Drafts only: never posted or sent.

  python3 -I dm_build.py <project>

One lead per message, in one of two forms (references/dm.md):
  flag        <who or what> - <the fact>: <items>. <one line on what it means>. Should be triaged to answer <question>.
  precaution  Also discovered - <thing> - <what it can do> - should be <step> as a precaution, in case <risk>.
Leads, by area:
  still leave us open   internet-facing hosts with a management port open (ALIVE, EXTERNAL, and Defender EASM saw one of
                        MGMT open in the window: SNMP, SSH, RDP and the like), first; names in public DNS that point at
                        our addresses where nothing answers (DANGLING); names that point at a domain-parking service
                        (PARKED); internet-facing hosts running IIS (ALIVE, EXTERNAL, IIS YES)
  to confirm            live hosts on our addresses no Defender sensor watches (they may be appliances that cannot carry
                        one), counted by address, leaving out a host already raised for a management port
  hygiene               names only in internal DNS that point where nothing answers
The lead-in counts the messages by area from the same records; the counts are never typed. Plain text, no tables, no
bold. Items: the name, then its address in brackets, with "and" before the last; past 8, "and N more (all in the
appendix)". Writes dm.md (no messages: dm.md says so, and why).
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _expose as X  # noqa: E402

CAP = 8
# ports that serve management or data access, not a public service: open from the internet, each is its own lead
MGMT = {21: "FTP", 22: "SSH", 23: "Telnet", 135: "RPC", 139: "NetBIOS", 161: "SNMP", 445: "SMB", 623: "IPMI",
        1433: "SQL Server", 1521: "Oracle", 2375: "Docker API", 3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL",
        5900: "VNC", 5985: "WinRM", 5986: "WinRM", 6379: "Redis", 9200: "Elasticsearch", 11211: "memcached",
        27017: "MongoDB"}


def items(recs):
    xs = [f"{r['name']} ({', '.join(i['ip'] for i in r['ips']) or 'no address'})" for r in recs[:CAP]]
    more = len(recs) - CAP
    if more > 0:
        return ", ".join(xs) + f" and {more} more (all in the appendix)"
    return xs[0] if len(xs) == 1 else ", ".join(xs[:-1]) + " and " + xs[-1]


def mgmt_items(recs):
    """Like items(), with the management ports each host answered on."""
    def one(r):
        ports = ", ".join(f"{p} ({MGMT[p]})" for p in mgmt_ports(r))
        return f"{r['name']} ({', '.join(i['ip'] for i in r['ips']) or 'no address'}) port {ports}"
    xs = [one(r) for r in recs[:CAP]]
    more = len(recs) - CAP
    if more > 0:
        return ", ".join(xs) + f" and {more} more (all in the appendix)"
    return xs[0] if len(xs) == 1 else ", ".join(xs[:-1]) + " and " + xs[-1]


def mgmt_ports(r):
    return [p for p in r["exposure"].get("ports", []) if p in MGMT]


def plural(n, one, many):
    return f"{n} {one if n == 1 else many}"


def agree(n, one, many):
    return one if n == 1 else many


def zones(recs):
    return ", ".join(sorted({r["name"].partition(".")[2] for r in recs}))


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    project = sys.argv[1]
    inv = X.load_json(project, "data/derived/inventory.json")
    if not inv:
        sys.exit("expose-it: no data/derived/inventory.json (run classify.py)")
    zone, W = inv["zone_label"], inv["window_days"]
    R = inv["names"]
    msgs = []   # (area, text)

    mgmt = [r for r in R if r["state"]["value"] == "ALIVE" and r["exposure"]["value"] == "EXTERNAL" and mgmt_ports(r)]
    if mgmt:
        msgs.append(("open", f"{plural(len(mgmt), 'internet-facing host', 'internet-facing hosts')} under {zones(mgmt)} "
                             f"{agree(len(mgmt), 'answers', 'answer')} on a management port - Defender EASM saw "
                             f"{agree(len(mgmt), 'it', 'them')} open from the internet in the last {W} days: {mgmt_items(mgmt)}. "
                             "Management services are normally reachable only from the management network. Should be triaged to "
                             f"answer what {agree(len(mgmt), 'the device is', 'each device is')} and whether the port can be closed to the internet."))

    dang_pub = [r for r in R if r["state"]["value"] == "DANGLING" and r["public_dns"] == "yes"]
    if dang_pub:
        msgs.append(("open", f"Also discovered - {plural(len(dang_pub), 'name', 'names')} under {zones(dang_pub)} still in public DNS "
                             f"{agree(len(dang_pub), 'points', 'point')} at addresses where nothing answered when checked - {items(dang_pub)} - should be removed from public DNS as a "
                             "precaution, in case the address is reused or taken over and starts answering for our name."))
    parked = [r for r in R if r["state"]["value"] == "PARKED"]
    if parked:
        msgs.append(("open", f"Also discovered - {plural(len(parked), 'name', 'names')} under {zones(parked)} "
                             f"{agree(len(parked), 'points', 'point')} at a domain-parking service - "
                             f"{items(parked)} - should be removed or pointed back at us as a precaution, in case the service "
                             "shows ads, phishing or malware under our name."))
    iis_ext = [r for r in R if r["state"]["value"] == "ALIVE" and r["exposure"]["value"] == "EXTERNAL" and r["iis"]["value"] == "YES"]
    if iis_ext:
        msgs.append(("open", f"{plural(len(iis_ext), 'internet-facing IIS host', 'internet-facing IIS hosts')} {agree(len(iis_ext), 'answers', 'answer')} under {zones(iis_ext)} - "
                             f"Defender EASM saw {agree(len(iis_ext), 'it', 'them')} open from the internet in the last {W} days: {items(iis_ext)}. "
                             f"Should be triaged to answer whether {agree(len(iis_ext), 'it', 'each one')} still needs to be on the internet and is patched."))
    no_sensor = [r for r in R if r["state"]["value"] == "ALIVE" and r["accessed"].get("defender") == "read"
                 and not any("Defender (device holding the address)" in h["source"] for h in r["hostname"].get("all", []))
                 and any(i["scope"] in ("ours", "private") for i in r["ips"])
                 and r not in mgmt]   # a host with a management port open is already message 1: one lead per message
    if no_sensor:
        n_addr = len({i["ip"] for r in no_sensor for i in r["ips"] if i["scope"] in ("ours", "private")})
        what = plural(n_addr, "address", "addresses") + (f" ({plural(len(no_sensor), 'name', 'names')})" if n_addr != len(no_sensor) else "")
        msgs.append(("confirm", f"Live hosts on {what} under {zones(no_sensor)}, all ours, have no Defender sensor - {items(no_sensor)}. "
                                f"Something answers or is used there, and nothing on {agree(n_addr, 'it', 'them')} reports to us. Should be triaged to "
                                f"answer who owns {agree(n_addr, 'it', 'them')} and whether {agree(n_addr, 'it', 'each')} can carry a sensor "
                                f"or is an appliance watched another way."))
    dang_int = [r for r in R if r["state"]["value"] == "DANGLING" and r["public_dns"] != "yes"]
    if dang_int:
        msgs.append(("hygiene", f"Also discovered - {plural(len(dang_int), 'name', 'names')} under {zones(dang_int)} only in internal DNS "
                                f"{agree(len(dang_int), 'points', 'point')} at addresses where nothing answered when checked - {items(dang_int)} - should be removed from internal DNS as a "
                                "precaution, in case the address is handed to another machine that then answers for the old name."))
    n_open = sum(1 for a, _ in msgs if a == "open")
    n_hyg = sum(1 for a, _ in msgs if a == "hygiene")
    n_conf = sum(1 for a, _ in msgs if a == "confirm")
    L = ["# Messages for the CSIRT channel (drafts)", "",
         f"**/expose-it {X.version()}.** Drafted by the build from the inventory of {inv['made'][:10]}; never posted or sent by the "
         "skill. Each message raises one lead; the full answer is in the report pair.", ""]
    if not msgs:
        L += ["No message: no name is DANGLING or PARKED, no internet-facing host runs IIS or answers on a management port, and "
              "every live host on our addresses has a Defender sensor (where those were read; the report pair names what was "
              "not).", ""]
    else:
        parts = [plural(n_open, "that still leaves us open", "that still leave us open")] if n_open else []
        parts += [plural(n_conf, "to confirm", "to confirm")] if n_conf else []
        parts += [plural(n_hyg, "that is hygiene", "that are hygiene")] if n_hyg else []
        L += ["```", f"Found {plural(len(msgs), 'area', 'areas')} in the {zone} names that we should take a closer look into - "
              + " and ".join(parts) + ". Each one below is a lead for the team that owns it.", "```", ""]
        for i, (_, t) in enumerate(msgs, 1):
            L += [f"## Message {i}", "", "```", t, "```", ""]
    with open(os.path.join(project, "dm.md"), "w", encoding="utf-8") as f:
        f.write("\n".join(L))
    print(f"/expose-it {X.version()}: dm.md, {len(msgs)} draft message(s): {n_open} still leave us open, {n_conf} to confirm, {n_hyg} hygiene")


if __name__ == "__main__":
    main()
