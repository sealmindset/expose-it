# The port check

Passive reads first, always. The port check only settles what they left NOT PROVEN, only on our own addresses, and
only when the person says go. The skill never holds sudo and never sends the heads-up.

## Tiers

| Tier | nmap | Stealthy | What it settles |
|---|---|---|---|
| 1 | `-sS -Pn -n -T2 --max-retries 1 --max-rate 20 --reason` on 35 common ports | Yes: SYN only, no connection completed, no DNS, at most 20 packets a second | whether anything answers (ALIVE, or DANGLING when nothing does) |
| 2 | `-sS -sV --version-light -O --osscan-limit` plus `http-server-header,http-title,http-ntlm-info,ssl-cert,rdp-ntlm-info,smb-os-discovery`, only the ports tier 1 found open | No: it completes connections and sends requests | IIS, OS, the host's own name, parking pages |

"Stealth" is the half-open SYN scan. Modern network detection (ExtraHop, Defender, the firewall) still sees it: tell
the security operations team first.

## Never scanned

An address outside our space: not private and not inside an EASM-confirmed block. A cloud provider's, a SaaS
provider's, a parking service's or anyone else's address is listed in the plan with its name and why, and the name
stays NOT PROVEN with the reason "third-party address". scan_plan.py refuses to write a plan holding one, control or
not.

## Controls: what a result can prove

A scan from the wrong place gives a confident wrong answer. From a home network, raw packets to internal addresses go
to the home router and die (everything "filtered": live hosts would read DANGLING); behind a proxy, every port can
answer (dead hosts would read ALIVE). So every plan adds addresses whose answer is known, and classify.py uses a result
only as far as they vouch for it:

| Control | Added when | If it answers | If it does not |
|---|---|---|---|
| Internal: the internal resolver, TCP 53 | the plan has private targets | private results count | private results are discarded |
| Public: an address of ours EASM saw open inside the window (its address record, or a host record mapped to the host's public address; the newest sighting wins), or `public_control` (ip:port) in the config. A control may also be a target: its own result is kept | the plan has public targets and one exists | silence on a public address can make it DANGLING | public results are discarded |
| (no public control) | none exists | an open port still counts as ALIVE | silence proves nothing: NOT PROVEN |
| Proxy check | always | | an address where 80% or more of 10+ checked ports answer is discarded |

## Vantage

The plan records the interface, source address and gateway the scan leaves through. The report states it as it is;
it never calls the scan the internet's view (EASM decides exposure) and never assumes an inside view.

## The heads-up

scan_plan.py prints a one-paragraph heads-up for the security operations team: from which Mac (and that they may see
its VPN or Zscaler address), how many of our addresses, how many ports, the rate, how long, that detections will fire,
and that nothing is changed. The person sends it, adds the start time, then runs the command themselves:
`! sudo nmap ...` in Claude Code. scan_read.py then reads the XML.
