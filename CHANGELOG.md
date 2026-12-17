# Changelog

## 1.7.3 -- 2026-12-17

Found by the independent fact-check of the first `--recheck` run.

- check.py, on a path where the never-used address answered: it no longer prints "CONTROL FAILED ... an open port still
  counts" (nothing on that path counts, open ports included), and its summary says what the controls did and that the
  never-used address answered too. The saved record keeps what the controls did apart (`controls_answered`), so a
  reader never takes the discard for a failed control; `*_reachable` stays false there ("this path cannot vouch").
- The generated "Port check" gaps name who grants the access that closes them (a login on a server inside the
  corporate network, from the team that runs it; or a bypass of the tunnel, from its administrator), not only where to
  check from.
- tests/test-check.sh: the proxy run's messages, the kept control results, and the remedy naming the access. All three
  fail on 1.7.2.

## 1.7.2 -- 2026-12-17

- The remedy for a check discarded because something answered for every address no longer says "off the VPN": the
  tunnel that answered can be a security client's (a web-security tunnel), not the VPN. It now reads "a host inside
  the corporate network, or a machine whose traffic no VPN or security tunnel carries".

## 1.7.1 -- 2026-12-17

Found on the first `--recheck DANGLING` run through a VPN tunnel: the tunnel client accepted every connection itself,
the never-used address included, so the check rightly discarded every result -- but the inventory then described it
wrongly.

- A discarded check no longer reads as "the public control did not answer" when the never-used address answered: it
  says something in between answered for every address, and the remedy is a vantage where the never-used address stays
  silent (not "where the internal control answers", which was offered for public addresses too).
- A discarded re-check of an address whose earlier check stands is listed apart ("Port check (re-check)"): it neither
  confirms nor changes the verdict. Only addresses with no result left are a "Port check" gap.
- The coverage table counts only addresses with a result that counts, and names the discarded ones and the discarded
  re-checks separately (it had counted every address any check touched).
- tests/test-check.sh: the proxy discard's reason and remedy; a vouched check followed by a proxy re-check keeps its
  verdict, is listed apart, and counts once. Five of the new checks fail on 1.7.0.

## 1.7.0 -- 2026-12-17

New flag: `check <project> --recheck DANGLING` (also `ALIVE`, or both comma-separated). The availability check looked
only at addresses behind names still NOT PROVEN, so a DANGLING verdict could never be re-verified from another vantage
or network path -- for example from inside the corporate network through the VPN after a first check from outside.

- scan_plan.pick_targets takes the states to re-check; check.py and scan_plan.py pass `--recheck` through. Each added
  address says why ("re-check of DANGLING").
- Only our addresses are added (private, or inside an EASM-confirmed block); a third party's address stays excluded.
  NO RECORD (no address) and PARKED (a third party's) are refused.
- The newest check of an address still wins in classify, so a re-check replaces the earlier verdict for that address.
- tests/test-scan.sh: default excludes DANGLING, `--recheck` adds ours and never a third party's, refused states exit.

## 1.6.2 -- 2026-12-16

Found by CI on the upload of 1.2.0-1.6.1: the Linux runner has no "route -n get", so since 1.5.0 every target fell into
an "unknown" path while each control's route came back empty -- no path had a control, and the availability check
checked nothing. The same happens on any machine where the route lookup fails.

- A route that cannot be read is "unknown" for targets and controls alike, so they share one path and the check runs as
  it did before paths existed.
- On Linux the route comes from "ip route get" (interface, gateway, source address) when "route -n get" is missing.
- tests/test-check.sh: with no route readable, all addresses form one path that gets its control and blackhole.

## 1.6.1 -- 2026-12-16

From the three-domain run's third fact-check: generated text said more than the evidence, or pointed at nothing a
reader can consult.

- DANGLING reads "nothing answered there when checked" (verdict reason and CSIRT draft), not a timeless "nothing
  answers".
- Device evidence says what it counts: "connected successfully to its address (N of them by this name)", or "by this
  name". Sign-in evidence reached only through a certificate name says "linked through <name>, a name on the host's
  certificate".
- The counts row is "Names linked to an Entra application (directly or by certificate)".
- Evidence locators read "port check from a Sleep Number Mac, <time>" instead of "this Mac".
- The no-sensor draft counts addresses (and names when they differ), leaves out a host already raised for a management
  port, and is its own area, "to confirm", not "still leave us open".
- The appendix says it is built from the saved reads behind the run, and that the companion names any carried over.
- tests/test-access.sh and tests/test-classify.sh hold each of these.

## 1.6.0 -- 2026-12-16

Found in the three-domain run: the CSIRT drafts left out its most urgent lead -- a management port Defender EASM saw
open from the internet on one host -- and asked why live names on network appliances were "not onboarded" to
Defender, which an appliance cannot be.

- An ALIVE, EXTERNAL host on which Defender EASM saw a management or data-access port open in the window (SNMP, SSH,
  Telnet, RDP, SMB, VNC, WinRM, IPMI, FTP, RPC, NetBIOS, database and cache ports, the Docker API) is its own CSIRT draft,
  placed first, naming each host, its address and the port: "should be triaged to answer what the device is and whether
  the port can be closed to the internet".
- EXTERNAL verdicts keep the ports EASM saw open (`exposure.ports` in the inventory).
- The no-sensor draft now asks whether each host "can carry a sensor or is an appliance watched another way", instead of
  why it is not onboarded.
- tests/test-access.sh (management port kept and drafted first; a public port alone raises none) and
  tests/test-classify.sh (the appliance wording) hold it.

## 1.5.2 -- 2026-12-16

Found by the three-domain run's own build: the published gaps table named the skill's file ("an availability check
(check.py) ..."), which the local-references check refuses, so the build stopped.

- Both "Port check" gaps now say "the skill's availability check" instead of naming check.py: the one added in 1.5.1
  (a check that ran but did not reach every address) and the older one shown when no check ran at all.
- tests/test-access.sh holds it: no gap text names check.py.

## 1.5.1 -- 2026-12-16

Found in the three-domain run: Rob chose to skip the check of the addresses a VPN tunnel left without a
control, and the gaps table did not show them -- it listed "Port check" only when no check had run at all.

- A port check that ran but never reached some of our NOT PROVEN addresses is a gap: "which ports answer on N of our
  address(es) left NOT PROVEN, which no port check reached", closed by a check from a vantage where its controls
  answer on the same path. Addresses whose result was discarded keep their own gap and are not counted twice.
- tests/test-access.sh holds it.

## 1.5.0 -- 2026-12-16

Found starting the three-domain run's availability check with a split-tunnel VPN connected: one of our address
blocks went through the tunnel while another, and the blackhole, went out of the local
network, and the one public control (on the tunnel) vouched for nothing on the other path. Asked whether to disconnect
or check only one block, Rob: "Why can't both be true?" -- both can, with controls per path.

- check.py groups the targets by the interface each leaves through and checks each group with controls on its own path:
  the public and internal controls only when they leave the same way; the blackhole 192.0.2.1 when it does, else port 9
  (discard) on that path's control address. Each path saves its own check result with its vantage ("path"); a path with
  no never-used address on it is not checked and its addresses stay NOT PROVEN. A control named on the command line
  must still be ours, whichever way it leaves.
- scan_plan.py: pick_controls takes route_ok (a control must leave the same way as its targets); tier 2 merges every
  port result, newest per address, since a check now writes one result per path.
- tests/test-check.sh: every fixture target is on loopback (the test had reached real 10.x addresses through a VPN
  tunnel on this Mac), and the path grouping is tested with routes faked: the local path gets its control and
  blackhole; a tunnel path with no control is not checked; a control on the tunnel path vouches for it, with port 9 as
  its blackhole.

## 1.4.2 -- 2026-12-16

Found planning the three-domain run's availability check: the public control was on a UDP-typical port -- the newest
open service EASM saw, but one that answers over UDP. A TCP check there would fail on a sound path, and a failed control
discards every result.

- The public control comes from a port being checked when one exists (it then vouches for that very port from this
  vantage), else another port; never a UDP-typical one (SNMP, IKE, NTP, OpenVPN, SIP and the like). check.py passes its
  ports; the nmap planner passes its tier's.
- scanning.md says so; tests/test-scan.sh holds it.

## 1.4.1 -- 2026-12-16

Found in the first three-domain run: with the certificate's own name asked too, the applications name it directly, and
the first host was still credited with their users through its certificate -- but its evidence no longer said so.

- entra_read.py records per host which certificate names link it ("cert_hosts"), only for hosts no URL of the
  application names directly ("direct_hosts"), across app registration and service principal URLs; classify.py says
  "by <name>, a name on the host's certificate" for exactly those hosts. Reads from 1.3.x still classify as before.
- The matching is a module-level function (add_match), tested in tests/test-access.sh.

## 1.4.0 -- 2026-12-16

Rob: "We need to have more than one domain for example *.comfort.com, *.selectcomfort.com & *.sleepnumber.com" -- the
same bed range on each domain.

- A list in braces makes one spec per item, before ranges expand: `bed{1..999}.{comfort,selectcomfort,sleepnumber}.com`
  is three ranges (3,294 names with the default padding). Commas inside braces belong to the list; commas and spaces
  outside still separate specs, on the command line and in a file. An unclosed brace or an empty item is refused and
  nothing is written.
- dns_read.py reads each zone's CAA record in the public view (which certificate authorities may issue; none means
  any may), so the report's certificate claims come from a saved read.
- inventory.json gains "zones": per domain, the names, their states, the wildcard controls and CAA; technical.md's
  counts block gains a row per zone, so one domain's names never hide inside the totals.
- The readers already worked per domain (wildcard probe, SOA, Route 53, Defender's domain list); tests now hold a
  multi-domain run: tests/test-names.sh (lists, splitting, refusals, the zone merge per domain) and
  tests/test-access.sh (a row per zone, CAA shown, "none" when a zone has no CAA).

## 1.3.1 -- 2026-12-16

Found by the second independent fact-check of the first live report.

- inventory.csv and inventory.md say "not searched" for users where no Entra application names the host (1.3.0 fixed
  only the headline and the counts table), "not assessed" where the application lists were not read, and "n/a" for a
  name with no record -- never a bare 0.
- The gap for unmanaged and outside sources names who collects the logs (the team that runs the workspace).
- A name on a third party's addresses names who routes them ("routed by"), not an "owner": the routing holder is not
  the address's registrant.
- The appendix's list of what it leaves out is accurate: sign-in source addresses are not shown, and the Defender query
  keeps at most 20 accounts per device and address.
- tests/test-access.sh holds the first three.

## 1.3.0 -- 2026-12-16

Found by the independent fact-check of the first live report: the pair said "0 users signed in" to a live host,
but no sign-in had been searched. Entra matched applications only by the queried name, and the applications name a
different host -- the name on the live host's certificate.

- entra_read.py also matches the exact names on certificates Defender EASM saw on each host inside the window, and
  records which certificate name matched (cert_names).
- A host no application names has its users "not searched", never 0: headline.json gains "Names an Entra application
  names", "Users who signed in" reads "not searched" when none does, and the counts table says so.
- A managed device's connection matched both by name and by address is counted once (the appendix had added both).
- An ALIVE row's evidence shows each fact once, and no longer repeats a date the fact already gives.
- A name on a third party's addresses is described as "outside our confirmed blocks ... this skill never checks them",
  not as "Defender EASM does not scan them" (EASM does keep records for some).
- tests/test-access.sh holds all five; states.md and sources.md say how users and connections are counted.

## 1.2.2 -- 2026-12-16

Found building the first live report: the pair check failed every headline figure of 1,000 or more, because the
generated counts table writes "1,098" and the check looked only for "1098".

- check_pair.py finds a headline value written bare or with thousands separators; "11,098" and "1,098.5" still do not
  count as 1,098.
- tests/test-pair.sh holds it, with the existing rules (a briefing number the companion lacks fails; the briefing names
  the companion).

## 1.2.1 -- 2026-12-16

Found building the first live report: the coverage table in technical.md called the availability check "Port check,
tier 1 (SYN only)" and listed a tier 2 that never ran -- it counted every port result as nmap's.

- classify.py records what each kind of port check covered (availability checks, nmap tier 1, nmap tier 2) apart.
- The coverage table names the availability check with its ports, and says "not run" for an nmap tier that did not run.
- tests/test-check.sh holds both.

## 1.2.0 -- 2026-12-16

Rob, after the first live port check (a SYN sweep of 250 addresses that ran more than an hour and was stopped): "Work
smarter not harder. The lookup should have created a local cache of DNS > IP Addresses, and the scans should have
been timed randomly and at intervals, and behave like its doing checks not malicous look alike type of scans."

- **A local DNS cache.** dns_read.py keeps every answer (name -> addresses, NXDOMAIN included; PTR too) in
  `~/.claude/expose-it/cache/dns.json` and reuses one younger than `dns_cache_hours` (new config field, default 24);
  a lookup that got no answer is never cached. The controls are always asked live. `refresh <project> --fresh` asks
  for everything again. The saved read says how many answers came from the cache and when each was read.
- **Checks, not scans: check.py is the default port check.** What an uptime monitor does: a full connection, a TLS
  handshake naming the host and one `HEAD /` on 443 and 80, under `User-Agent: expose-it/<version> availability
  check`; 4 workers, random order, 2-8 s random gaps and a 20-60 s random pause every 15-30 addresses. No root, no raw
  packets. It keeps the certificate and the Server header, so IIS and the host's own name often come with it.
  Controls checked at the start, middle and end (each must answer every time), plus a never-used address
  (192.0.2.1:443) that must never answer -- if it does, a proxy answers for everything and the results are discarded.
  A test on this Mac showed connections leave directly (the Zscaler client does not answer for them).
- **A refused connection is an answer**: such a name stays NOT PROVEN with the ports that refused, never DANGLING.
- **nmap only when asked, as root through the macOS administrator prompt** (`osascript ... with administrator
  privileges`), never `sudo`: `sudo` cannot ask for a password without a terminal. nmap runs in the background from a
  scratch folder outside ~/Documents and keeps its log; scan_read.py copies the finished XML into the project. The
  time estimate now counts -T2's 0.4 s between probes (the first plan said ~15 minutes for a scan of about 2 hours).
- scan_plan.py's target and control choice are functions check.py shares (pick_targets, pick_controls, refuse_strays).
- New tests: tests/test-dns-cache.sh, tests/test-check.sh (a local web server whose Server header names IIS);
  tests/test-scan.sh covers the osascript command, the honest estimate and the scratch copy.

## 1.1.1 -- 2026-12-16

Found by the first live run's port-check plan. The plan for 250 of our addresses came out with no public control,
so silence on the 216.0.1.x addresses could never have proved anything: Defender EASM had bed88.comfort.com's 443
open (2026-12-13) on its host record, but the planner read only address records (where 443 showed filtered), and it
also skipped any address that was itself a target.

- The public control now comes from EASM's address records and its host records mapped to the host's public
  addresses, the newest sighting first -- the same sightings classify.py already counts for EXTERNAL.
- A control may be a target too: scan_read.py sets aside only control-only addresses, so the target keeps its result.
- scan_plan.py compared the whole state record to "NO RECORD"/"PARKED" (never equal), so parked names' addresses
  were listed as excluded; it now compares the state's value.

## 1.1.0 -- 2026-12-16

Found by the first live run (bed{1..999}.comfort.com). bed88.comfort.com came out IIS NOT PROVEN with the reason
"no source saw the web server on this host", although Defender EASM had named the server on its only open port
(443) as "Cisco ASA VPN Login" two days before. The reason was wrong and the answer to Rob's question ("are they
running IIS") was left open when the evidence settled it.

- IIS is now NO when every port EASM saw open from the internet inside the window has a web component EASM named
  inside the window, and none of them is IIS -- the same rule the tier 2 port check already had.
- When EASM named a non-IIS server but some open port named none, IIS stays NOT PROVEN and the reason says what EASM
  did name, never "no source saw the web server".
- references/states.md states the new rule; tests/test-classify.sh holds both cases.

## 1.0.0 -- 2026-12-16

First release. Rob asked for "a skill to determine if a list of DNS are alive or parked e.g., bed1.comfort.com,
bed001.comfort.com, through bed999.comfort.com", and for the live ones whether they run IIS, the OS, the hostname,
the IP address, who successfully accessed them, and whether they are internal only or externally exposed, using
threats-it as the template and nmap in stealth mode if necessary. His choices (2026-12-16):

- Its own repository laid out like threats-it, named /expose-it.
- Passive first; nmap only for what is left, on his go, and he runs it with sudo himself.
- Four states (NO RECORD, DANGLING, PARKED, ALIVE), plus NOT PROVEN where the evidence does not decide.
- Who accessed it: Defender for Endpoint (managed devices) and Entra sign-ins.
- Defender EASM decides external exposure.
- The report pair + appendix, the inventory as CSV, and CSIRT drafts.
- The zone first (Defender EASM's host inventory), then the guessed names, with bed1 and bed001 both checked.

Built in, from what the first runs against the tenant showed:

- EASM answers 200 with an empty stub for a name it does not track: only an asset with a state counts as known.
- EASM's port sightings and ASN lists keep years of history (bed* ports last seen open in 2023): only sightings
  inside the window count, and PARKED rests on the address's current owner (RIPEstat), not on EASM's ASN list.
- Plain DNS to outside resolvers is blocked from this network: the public view is read over HTTPS.
- From a home network, raw packets to internal addresses never arrive: every port check carries controls (the internal
  resolver; one of our public addresses known to answer), a result is used only as far as they vouch for it, and
  silence never makes a name DANGLING without a control that answered.
- Third-party addresses are never scanned, controls included; the planner refuses a plan that holds one.
