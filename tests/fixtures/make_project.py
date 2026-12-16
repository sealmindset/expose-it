#!/usr/bin/env python3
"""Build a synthetic expose-it project for the tests: every read set in the save() shape, no tenant, no network.

  python3 -I make_project.py <project> <config.json>

Addresses are documentation ranges (RFC 5737) and example.com names. One name per path through classify.py:
  web.example.com        ALIVE, EXTERNAL, IIS YES (EASM + Defender), OS and hostname from Defender, 1 device, 1 user
  parked.example.com     PARKED (64.190.63.111, announced by AS47846, in parking.json)
  oldalias.example.com   DANGLING (its alias has no address)
  gone.example.com       DANGLING (ours, port check vouched by the public control, nothing open)
  intranet.example.com   ALIVE, INTERNAL (a managed device connected)
  saas.example.com       NOT PROVEN (a third party's address, never scanned)
  nothing.example.com    NO RECORD
  quiet.example.com      NOT PROVEN (private; the port check's internal control did not answer, so its result is discarded)
"""
import datetime as dt
import json
import os
import sys

P, CFG = sys.argv[1], sys.argv[2]
NOW = dt.datetime.now(dt.timezone.utc)
Y = (NOW - dt.timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
OLD = (NOW - dt.timedelta(days=400)).strftime("%Y-%m-%dT%H:%M:%SZ")
STAMP = NOW.strftime("%Y%m%dT%H%M%SZ")


def save(kind, name, result, status=200):
    d = os.path.join(P, "data", "raw", f"{kind}-{STAMP}")
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, f"{name}.json"), "w", encoding="utf-8") as f:
        json.dump({"name": name, "kind": kind, "request": {"fixture": True}, "run_at": NOW.isoformat(timespec="seconds"),
                   "http_status": status, "result": result}, f, indent=1)


def view(status, a=(), cname=()):
    return {"answered": True, "status": status, "a": list(a), "aaaa": [],
            "cname": [{"name": "x", "type": "CNAME", "data": c} for c in cname]}


NX = view("NXDOMAIN")
NAMES = ["web", "parked", "oldalias", "gone", "intranet", "saas", "nothing", "quiet"]
os.makedirs(os.path.join(P, "data", "curated"), exist_ok=True)
with open(os.path.join(P, "data", "curated", "names.json"), "w", encoding="utf-8") as f:
    json.dump({"asked": [f"{n}.example.com" for n in NAMES], "pad": "width", "patterns": [],
               "names": [{"name": f"{n}.example.com", "sources": ["list"]} for n in NAMES], "made": NOW.isoformat()}, f)

pub = {"web.example.com": view("NOERROR", ["203.0.113.10"]), "parked.example.com": view("NOERROR", ["64.190.63.111"]),
       "oldalias.example.com": view("NXDOMAIN", cname=["oldapp.azurewebsites.net"]), "gone.example.com": view("NOERROR", ["203.0.113.20"]),
       "intranet.example.com": NX, "saas.example.com": view("NOERROR", ["198.51.100.7"]), "nothing.example.com": NX,
       "quiet.example.com": NX}
intr = {n: NX for n in pub}
intr["intranet.example.com"] = view("NOERROR", ["10.1.2.3"])
intr["quiet.example.com"] = view("NOERROR", ["10.1.2.4"])
save("dns", "public", {"names": pub, "unanswered": []})
save("dns", "internal", {"names": intr, "unanswered": []})
save("dns", "controls", {"public": {"example.com": {"wildcard": False}}, "internal": {"example.com": {"wildcard": False}},
                         "internal_server": "10.0.0.53"})
save("dns", "ptr", {"203.0.113.10": {"public": ["web01.example.com"], "internal": []}})
save("dns", "route53", {"why": "no aws_profile in the config", "closes_it": "route53:ListResourceRecordSets on the hosted zone"}, "not read")

save("easm", "easm_workspace", [{"name": "ws-test"}])
save("easm", "easm_ipblocks", ["203.0.113.0/24"])
asset = lambda **k: {"status": 200, "asset": dict({"in_inventory": True, "state": "confirmed", "services": [], "webComponents": [], "sslCerts": []}, **k)}
save("easm", "easm_hosts", {
    "web.example.com": asset(services=[{"port": 443, "portState": "open", "portStateSeen": Y, "lastSeen": Y}],
                             webComponents=[{"name": "Microsoft IIS", "version": "10.0", "lastSeen": Y, "ports": [443]}]),
    "gone.example.com": asset(services=[{"port": 80, "portState": "open", "portStateSeen": OLD, "lastSeen": OLD}]),
    "parked.example.com": {"status": 200, "asset": {"in_inventory": False}},
    "saas.example.com": {"status": 200, "asset": {"in_inventory": False}},
})
save("easm", "easm_ips", {"203.0.113.10": asset(), "203.0.113.20": asset()})
save("owner", "owners", {"64.190.63.111": {"prefix": "64.190.62.0/23", "asns": [{"asn": 47846, "holder": "SEDO-AS SEDO GmbH"}]},
                         "198.51.100.7": {"prefix": "198.51.100.0/24", "asns": [{"asn": 64500, "holder": "EXAMPLE-CLOUD"}]}})

save("defender", "def_devices_by_ip", [{"Address": "203.0.113.10", "DeviceId": "d1", "DeviceName": "web01.corp.example", "First": Y, "Last": Y}])
save("defender", "def_devices", [{"DeviceId": "d1", "DeviceName": "web01.corp.example", "OSPlatform": "WindowsServer2019", "OSVersion": "10.0",
                                  "SensorHealthState": "Active", "LastSeen": Y}])
save("defender", "def_iis_installed", [{"DeviceId": "d1", "DeviceName": "web01.corp.example", "Software": 120, "IIS": ["internet_information_services 10.0"]}])
save("defender", "def_iis_running", [{"DeviceId": "d1", "DeviceName": "web01.corp.example", "Starts": 4, "First": Y, "Last": Y, "AppPools": ["Portal"]}])
save("defender", "def_inbound", [])
save("defender", "def_reached_by_ip", [
    {"RemoteIP": "203.0.113.10", "DeviceId": "c1", "DeviceName": "laptop-a", "Events": 5, "First": Y, "Last": Y, "Ports": [443],
     "Accounts": ["alice@example.com"], "AccountNames": ["corp\\alice"], "Processes": ["msedge.exe"]},
    {"RemoteIP": "10.1.2.3", "DeviceId": "c2", "DeviceName": "laptop-b", "Events": 2, "First": Y, "Last": Y, "Ports": [8080],
     "Accounts": [], "AccountNames": ["corp\\bob"], "Processes": ["chrome.exe"]}])
save("defender", "def_reached_by_name", [])
save("defender", "def_dns_lookups", [])

save("entra", "entra_apps_all", [{"appId": "app-1", "displayName": "Web portal", "web": {"redirectUris": ["https://web.example.com/signin"]}}])
save("entra", "entra_sps_all", [])
save("entra", "entra_app_proxy", {"error": "refused"}, 403)
save("entra", "entra_matched", {"app-1": {"displayName": "Web portal", "hosts": ["web.example.com"], "via": ["app registration URLs"]}})
save("entra", "entra_control_WS", [{"Count": 10}])
save("entra", "entra_signins_WS", [{"Matched": "app-1", "UserPrincipalName": "alice@example.com", "Signins": 3, "First": Y, "Last": Y,
                                    "IPs": ["192.0.2.5"], "Apps": ["Web portal"]}])

host = lambda ip, opened, other=34: {"address": ip, "status": "up", "reason": "user-set", "hostnames": [],
                                     "ports": [{"port": p, "protocol": "tcp", "state": "open", "reason": "syn-ack", "service": {}, "scripts": {}} for p in opened],
                                     "other_ports": {"state": "filtered", "count": other}, "os": [], "hostscripts": {}}
d = os.path.join(P, "data", "raw", f"nmap-{STAMP}")
os.makedirs(d, exist_ok=True)
with open(os.path.join(d, "tier1.json"), "w", encoding="utf-8") as f:
    json.dump({"name": "tier1", "kind": "nmap", "request": {}, "run_at": NOW.isoformat(), "http_status": 200, "result": {
        "scan": {"args": "nmap -sS (fixture)", "start": NOW.strftime("%a %b %d %H:%M:%S %Y"), "end": "", "nmap": "7.95"},
        "hosts": [host("203.0.113.20", [], 35), host("10.1.2.4", [], 35), host("203.0.113.30", [443]), host("10.0.0.53", [])],
        "controls": {"public": {"ip": "203.0.113.30", "port": 443}, "internal": {"ip": "10.0.0.53", "port": 53}},
        "vantage_checks": {"internal_reachable": False, "public_reachable": True}, "control_ips": ["10.0.0.53", "203.0.113.30"]}}, f)

with open(CFG, "w", encoding="utf-8") as f:
    json.dump({"window_days": 30, "workspaces": [{"name": "WS", "id": "00000000-0000-0000-0000-000000000000"}]}, f)
print(P)
