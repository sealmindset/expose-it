#!/usr/bin/env python3
"""What Defender for Endpoint saw of the hosts: which machine holds each address, its OS and name, whether IIS is on
it and running, and which managed devices connected to it successfully. Advanced hunting, read-only.

  python3 -I defender_read.py <project>

Credentials: the hunting app in the config (hunt_app_env: a file with GRAPH_TENANT_ID, GRAPH_CLIENT_ID,
GRAPH_CLIENT_SECRET; hunt_app_id: the client id that file must hold). The secret is read at run time, used once for
the token and never printed, saved or passed on. The token must carry ThreatHunting.Read.All, or nothing is queried.
Endpoint: POST https://graph.microsoft.com/v1.0/security/runHuntingQuery (30 days of data at most).

Queries (window = config window_days, at most 30), 20 seconds apart, stop at the first 429:
  def_devices_by_ip     devices that held one of the addresses (DeviceNetworkInfo)
  def_devices           those devices and the devices named like the hosts: name, OS, sensor, internet-facing (DeviceInfo)
  def_iis_installed     IIS in each device's software inventory, with the device's software count as the control (TVM)
  def_iis_running       w3wp.exe (the IIS worker) started on the device, with its application pools
  def_reached_by_ip     managed devices whose connection to one of the addresses succeeded (ConnectionSuccess)
  def_reached_by_name   the same, matched on the host name in the connection's URL
  def_inbound           connections the host itself accepted, by source address (only for hosts with a sensor)
  def_dns_lookups       devices that looked the names up (context: a lookup is not an access)

Only managed (onboarded) devices are seen: an unmanaged or outside source never shows here. Writes
data/raw/defender-<stamp>/<query>.json.
"""
import base64
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _expose as X  # noqa: E402

C = X.C
HUNT = "https://graph.microsoft.com/v1.0/security/runHuntingQuery"
_ctx = C.tls()


def token(cfg):
    env, want = cfg.get("hunt_app_env"), cfg.get("hunt_app_id")
    if not env or not want:
        C.failed("Defender hunting", "hunting app", "not set up: hunt_app_env and hunt_app_id in the config")
        C.finish()
    if not os.path.isfile(env):
        C.failed("Defender hunting", "hunting app", "credentials file not found (is its drive attached?)")
        C.finish()
    kv = {}
    with open(env, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            k = k.replace("export ", "").strip()
            if k in ("GRAPH_TENANT_ID", "GRAPH_CLIENT_ID", "GRAPH_CLIENT_SECRET"):
                kv[k] = v.strip().strip('"').strip("'")
    if kv.get("GRAPH_CLIENT_ID") != want:
        sys.exit("STOP: the credentials file is not for the expected hunting app; nothing was queried")
    body = urllib.parse.urlencode({"client_id": kv["GRAPH_CLIENT_ID"], "client_secret": kv.pop("GRAPH_CLIENT_SECRET", ""),
                                   "scope": "https://graph.microsoft.com/.default", "grant_type": "client_credentials"}).encode()
    try:
        with urllib.request.urlopen(urllib.request.Request(
                f"https://login.microsoftonline.com/{kv['GRAPH_TENANT_ID']}/oauth2/v2.0/token", data=body), timeout=60, context=_ctx) as r:
            tok = json.load(r)["access_token"]
    except urllib.error.HTTPError as e:
        sys.exit(f"STOP: the token request was refused (HTTP {e.code}); nothing was queried")
    del body
    p = tok.split(".")[1]
    if "ThreatHunting.Read.All" not in (json.loads(base64.urlsafe_b64decode(p + "=" * (-len(p) % 4))).get("roles") or []):
        sys.exit("STOP: the token lacks ThreatHunting.Read.All; nothing was queried")
    return tok


class Hunter:
    def __init__(self, tok, od):
        self.tok, self.od, self.first, self.stopped = tok, od, True, False

    def run(self, kql):
        if not self.first:
            time.sleep(20)
        self.first = False
        rq = urllib.request.Request(HUNT, data=json.dumps({"Query": kql}).encode(), method="POST",
                                    headers={"Authorization": f"Bearer {self.tok}", "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(rq, timeout=600, context=_ctx) as r:
                return r.status, json.load(r).get("results", [])
        except urllib.error.HTTPError as e:
            return e.code, {"error": C.reason(e.read().decode("utf-8", "replace"))}
        except OSError as e:
            return C.no_answer(e), {"error": {"code": "NoAnswer"}}

    def query(self, name, parts):
        """parts: [kql, ...] (one per chunk). Saves one file with every chunk's rows; None when any chunk failed."""
        if self.stopped:
            C.save(self.od, name, "defender_hunting", {"queries": parts}, "not run (stopped after a 429)", {"error": "not run"})
            C.failed(name, "Defender advanced hunting", "not run (stopped after a 429)")
            return None
        rows, status = [], 200
        for kql in parts:
            st, res = self.run(kql)
            if st != 200:
                status, rows = st, res
                if st == 429:
                    self.stopped = True
                break
            rows += res
        C.save(self.od, name, "defender_hunting", {"queries": parts}, status, rows)
        if status != 200:
            C.failed(name, "Defender advanced hunting", status)
            return None
        return rows


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    project = sys.argv[1]
    cfg = X.config()
    w = min(int(cfg.get("window_days") or 30), 30)
    dns = X.latest(project, "dns")
    views = [v["result"]["names"] for v in (X.read(dns, "public"), X.read(dns, "internal")) if v and v.get("http_status") == 200]
    if not views:
        sys.exit("expose-it: no DNS read in this project (run dns_read.py first)")
    fqdns = sorted({n for v in views for n, r in v.items() if r.get("answered") and (r["a"] or r["aaaa"] or r["cname"])})
    ips = sorted({ip for v in views for r in v.values() if r.get("answered") for ip in r["a"] + r["aaaa"]})
    labels = sorted({n.split(".")[0] for n in fqdns})
    domains = sorted({n.partition(".")[2] for n in fqdns})
    od = X.outdir(project, "defender")
    print(f"/expose-it {X.version()}: Defender advanced hunting, {w} days, {len(fqdns):,} names, {len(ips):,} addresses (read-only)")
    if not fqdns:
        C.save(od, "def_skipped", "defender_hunting", {"why": "no name has a DNS record"}, 200, [])
        return
    H = Hunter(token(cfg), od)
    T = f"Timestamp > ago({w}d)"

    by_ip = H.query("def_devices_by_ip", [
        f"DeviceNetworkInfo | where {T} | mv-expand ip=parse_json(IPAddresses) | extend Address=tostring(ip.IPAddress) "
        f"| where Address in ({X.kql_list(c)}) | summarize First=min(Timestamp), Last=max(Timestamp) by Address, DeviceId, DeviceName"
        for c in X.chunks(ips, 400)]) if ips else []
    ids = sorted({r["DeviceId"] for r in by_ip or []})
    devices = H.query("def_devices", [
        f"DeviceInfo | where {T} | extend Short=tolower(tostring(split(DeviceName, '.')[0])) "
        f"| where Short in ({X.kql_list(c)}) or tolower(DeviceName) in ({X.kql_list([n for n in fqdns if n.split('.')[0] in c])})"
        + (f" or DeviceId in ({X.kql_list(ids)})" if ids and i == 0 else "")
        + " | summarize arg_max(Timestamp, *) by DeviceId | project DeviceId, DeviceName, OSPlatform, OSVersion, OSBuild, "
          "OSDistribution, OSVersionInfo, DeviceType, OnboardingStatus, SensorHealthState, ExposureLevel, IsInternetFacing, "
          "PublicIP, MachineGroup, LastSeen=Timestamp"
        for i, c in enumerate(X.chunks(labels, 400))])
    ids = sorted(set(ids) | {r["DeviceId"] for r in devices or []})
    if ids:
        H.query("def_iis_installed", [
            f"DeviceTvmSoftwareInventory | where DeviceId in ({X.kql_list(c)}) "
            "| summarize Software=count(), IIS=make_set_if(strcat(SoftwareName, ' ', SoftwareVersion), "
            "SoftwareName has 'internet_information_services' or SoftwareName =~ 'iis') by DeviceId, DeviceName"
            for c in X.chunks(ids, 400)])
        H.query("def_iis_running", [
            f"DeviceProcessEvents | where {T} and DeviceId in ({X.kql_list(c)}) and FileName =~ 'w3wp.exe' "
            "| summarize Starts=count(), First=min(Timestamp), Last=max(Timestamp), "
            "AppPools=make_set(extract(@'-ap\\s+\"([^\"]+)\"', 1, ProcessCommandLine), 20) by DeviceId, DeviceName"
            for c in X.chunks(ids, 400)])
        H.query("def_inbound", [
            f"DeviceNetworkEvents | where {T} and DeviceId in ({X.kql_list(c)}) and ActionType == 'InboundConnectionAccepted' "
            "| summarize Events=count(), First=min(Timestamp), Last=max(Timestamp), Ports=make_set(LocalPort, 20) "
            "by DeviceId, DeviceName, RemoteIP | top 5000 by Events"
            for c in X.chunks(ids, 400)])
    else:
        for n in ("def_iis_installed", "def_iis_running", "def_inbound"):
            C.save(od, n, "defender_hunting", {"why": "no Defender device holds an address or has a host's name"}, 200, [])
    if ips:
        H.query("def_reached_by_ip", [
            f"DeviceNetworkEvents | where {T} and ActionType == 'ConnectionSuccess' and RemoteIP in ({X.kql_list(c)}) "
            "| summarize Events=count(), First=min(Timestamp), Last=max(Timestamp), Ports=make_set(RemotePort, 20), "
            "Accounts=make_set(InitiatingProcessAccountUpn, 20), "
            "AccountNames=make_set(strcat(InitiatingProcessAccountDomain, '\\\\', InitiatingProcessAccountName), 20), "
            "Processes=make_set(InitiatingProcessFileName, 20) by RemoteIP, DeviceId, DeviceName"
            for c in X.chunks(ips, 400)])
    H.query("def_reached_by_name", [
        f"DeviceNetworkEvents | where {T} and ActionType == 'ConnectionSuccess' and RemoteUrl has_any ({X.kql_list(domains)}) "
        "| extend Host=tolower(extract(@'^(?:[a-z]+://)?([^/:]+)', 1, RemoteUrl)) "
        f"| where Host in ({X.kql_list(c)}) "
        "| summarize Events=count(), First=min(Timestamp), Last=max(Timestamp), Ports=make_set(RemotePort, 20), "
        "Accounts=make_set(InitiatingProcessAccountUpn, 20), Processes=make_set(InitiatingProcessFileName, 20) "
        "by Host, RemoteIP, DeviceId, DeviceName"
        for c in X.chunks(fqdns, 400)])
    H.query("def_dns_lookups", [
        f"DeviceEvents | where {T} and ActionType == 'DnsQueryResponse' and AdditionalFields has_any ({X.kql_list(domains)}) "
        "| extend Q=tolower(tostring(parse_json(AdditionalFields).DnsQueryString)) "
        f"| where Q in ({X.kql_list(c)}) "
        "| summarize Events=count(), First=min(Timestamp), Last=max(Timestamp) by Q, DeviceName"
        for c in X.chunks(fqdns, 400)])
    C.save(od, "def_window", "defender_hunting", {"what": "the window every query used"}, 200, {"days": w})
    C.finish()


if __name__ == "__main__":
    main()
