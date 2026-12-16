#!/usr/bin/env python3
"""Who signed in successfully to an application served from the hosts. Microsoft Graph and Log Analytics, read-only.

  python3 -I entra_read.py <project>

Sign-ins are recorded per application, not per host, so each host is first matched to the Entra applications that
name it:
  entra_apps_all        every app registration (matched on redirect URIs, home page, identifier URIs)
  entra_sps_all         every service principal (matched on reply URLs, home page, login URL)
  entra_matched         the applications whose URL has one of the hosts as its host
  entra_app_proxy       App Proxy applications (tag WindowsAzureActiveDirectoryOnPremApp) whose external or internal URL
                        does; reading onPremisesPublishing needs Application.Read.All or Directory.Read.All. Refused:
                        recorded, and hosts published only through App Proxy stay NOT ASSESSED for sign-ins
Then, per Log Analytics workspace in the config ("workspaces"), every successful sign-in (ResultType 0) to a matched
application, as the client app or as the resource, in the window:
  entra_signins_<workspace>   AppId, UserPrincipalName, sign-ins, first, last, addresses
  entra_control_<workspace>   SigninLogs rows in the last day (the workspace answers and holds sign-ins)
Workspaces are reported one by one and never added up: two workspaces can hold the same sign-in.
Writes data/raw/entra-<stamp>/.
"""
import os
import sys
import urllib.parse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _expose as X  # noqa: E402

C = X.C
G = C.GRAPH


def host_of(u):
    try:
        h = urllib.parse.urlparse(u if "://" in u else f"//{u}").hostname
    except ValueError:
        return None
    return h.lower().rstrip(".") if h else None


def match(urls, names):
    return sorted({h for h in (host_of(u) for u in urls if isinstance(u, str)) if h in names})


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    project = sys.argv[1]
    cfg = X.config()
    w = int(cfg.get("window_days") or 30)
    dns = X.latest(project, "dns")
    views = [v["result"]["names"] for v in (X.read(dns, "public"), X.read(dns, "internal")) if v and v.get("http_status") == 200]
    if not views:
        sys.exit("expose-it: no DNS read in this project (run dns_read.py first)")
    names = {n for v in views for n, r in v.items() if r.get("answered") and (r["a"] or r["aaaa"] or r["cname"])}
    od = X.outdir(project, "entra")
    print(f"/expose-it {X.version()}: Entra applications naming {len(names):,} hosts, and their successful sign-ins over {w} days")

    matched = {}   # appId -> {"displayName", "hosts", "via"}

    def add(app_id, disp, hosts, via):
        if hosts:
            m = matched.setdefault(app_id, {"displayName": disp, "hosts": [], "via": []})
            m["hosts"] = sorted(set(m["hosts"]) | set(hosts))
            m["via"] = sorted(set(m["via"]) | {via})

    apps = C.graph_cached(od, "entra_apps_all", f"{G}/v1.0/applications?$select=id,appId,displayName,web,spa,identifierUris&$top=999")
    if apps is not None:
        for a in apps:
            urls = ((a.get("web") or {}).get("redirectUris") or []) + [(a.get("web") or {}).get("homePageUrl") or ""] \
                + ((a.get("spa") or {}).get("redirectUris") or []) + (a.get("identifierUris") or [])
            add(a["appId"], a.get("displayName"), match(urls, names), "app registration URLs")
    sps = C.graph_cached(od, "entra_sps_all",
                         f"{G}/v1.0/servicePrincipals?$select=id,appId,displayName,replyUrls,homepage,loginUrl,tags&$top=999")
    proxy, proxy_refused = [], None
    if sps is not None:
        for s in sps:
            add(s["appId"], s.get("displayName"), match((s.get("replyUrls") or []) + [s.get("homepage") or "", s.get("loginUrl") or ""], names),
                "service principal URLs")
        for s in [s for s in sps if "WindowsAzureActiveDirectoryOnPremApp" in (s.get("tags") or [])]:
            flt = urllib.parse.quote(f"appId eq '{s['appId']}'")   # spaces and quotes are not allowed raw in a URL
            st, r = C.http("GET", f"{G}/beta/applications?$filter={flt}&$select=appId,displayName,onPremisesPublishing", G)
            if st != 200:
                proxy_refused = st
                break
            for a in r.get("value", []):
                op = a.get("onPremisesPublishing") or {}
                hosts = match([op.get("externalUrl") or "", op.get("internalUrl") or ""], names)
                proxy.append({"appId": a["appId"], "displayName": a.get("displayName"), "externalUrl": op.get("externalUrl"),
                              "internalUrl": op.get("internalUrl"), "hosts": hosts})
                add(a["appId"], a.get("displayName"), hosts, "App Proxy URL")
    C.save(od, "entra_app_proxy", "graph", {"what": "onPremisesPublishing of App Proxy applications"},
           proxy_refused or 200, {"error": "refused"} if proxy_refused else proxy)
    if proxy_refused in (401, 403):   # no right to read it: a named gap (classify.py reports it), the run goes on
        print(f"NOT ASSESSED (no access): App Proxy URLs (HTTP {proxy_refused}); closes with Application.Read.All or Directory.Read.All")
    elif proxy_refused:
        C.failed("App Proxy URLs (onPremisesPublishing)", "Microsoft Graph", proxy_refused, "partial")
    # the full lists stay saved: "no application names this host" is a claim about all of them, and the fact-check
    # re-proves it from them
    C.save(od, "entra_matched", "derived", {"what": "applications naming a host"}, 200, matched)

    ws = cfg.get("workspaces") or []
    if not ws:
        C.save(od, "entra_signins_none", "log_analytics", {"why": "no workspaces in the config"}, "not read", {})
        C.failed("sign-ins", "Log Analytics", "no workspace in the config")
    ids = sorted(matched)
    for wsp in ws:
        tag = "".join(ch if ch.isalnum() else "_" for ch in wsp["name"])
        st, rows = C.la(wsp["id"], "SigninLogs | where TimeGenerated > ago(1d) | count", f"control {wsp['name']}", wsp["name"])
        C.save(od, f"entra_control_{tag}", "log_analytics", {"workspace": wsp["name"], "query": "SigninLogs last day count"}, st, rows)
        if st != 200:
            C.workspace_unread(wsp["name"], st)
            continue
        if not ids:
            C.save(od, f"entra_signins_{tag}", "log_analytics", {"workspace": wsp["name"], "why": "no application names a host"}, 200, [])
            continue
        q = (f"SigninLogs | where TimeGenerated > ago({w}d) | where tostring(ResultType) == '0' "
             f"| where AppId in ({X.kql_list(ids)}) or ResourceIdentity in ({X.kql_list(ids)}) "
             "| extend Matched=iff(AppId in (" + X.kql_list(ids) + "), AppId, ResourceIdentity) "
             "| summarize Signins=count(), First=min(TimeGenerated), Last=max(TimeGenerated), IPs=make_set(IPAddress, 20), "
             "Apps=make_set(AppDisplayName, 5) by Matched, UserPrincipalName")
        st, rows = C.la(wsp["id"], q, f"sign-ins {wsp['name']}", wsp["name"])
        C.save(od, f"entra_signins_{tag}", "log_analytics", {"workspace": wsp["name"], "query": q, "window_days": w}, st, rows)
        if st != 200:
            C.failed("sign-ins", wsp["name"], st)
    print(f"applications naming a host: {len(ids)}")
    C.finish()


if __name__ == "__main__":
    main()
