# The port check: checks, not scans

Passive reads first, always. The port check only settles what they left NOT PROVEN, only on our own addresses, and
only when the person says go. It is done the way an uptime monitor checks a site, not the way an attacker sweeps a
range: few connections, complete and honest, spread out at random. The skill never holds sudo and never sends the
heads-up.

## The default: availability checks (check.py, no root)

| What | How |
|---|---|
| Targets | every address of ours (private, or inside an EASM-confirmed block) behind a name still NOT PROVEN; with `--recheck DANGLING` (or `ALIVE`), also behind names in that state, to re-verify a verdict from another vantage or network path (NO RECORD has no address; PARKED is a third party's, so neither can be named); the names come from the local DNS cache, so nothing is resolved again |
| Port 443 | a full TCP connection, a TLS handshake naming the host (SNI), one `HEAD /` for the host name |
| Port 80 | a full TCP connection, one `HEAD /` for the host name |
| Other ports (only when given) | a TCP connection only (a `HEAD` when listed in `--http-ports`) |
| Identity | every request carries `User-Agent: expose-it/<version> availability check` |
| Timing | 4 workers, one address each at a time; random order; 2-8 s random gap between addresses; a 20-60 s random pause after every 15-30 of them |
| Recorded | per port: open (with the certificate's subject, names and issuer, and the Server header when they come back), closed (refused), or silent (no answer within 3 s) |

It settles whether anything answers (ALIVE, or DANGLING when nothing does on the ports checked), and often IIS (the
Server header) and the host's own name (the certificate). It does not guess an OS.

## Only when asked: nmap (root, through the macOS administrator prompt)

| Tier | nmap | What it adds |
|---|---|---|
| 1 | `-sS -Pn -n -T2 --max-retries 1 --max-rate 20 --reason` on 35 common ports | more ports than the check covers |
| 2 | `-sS -sV --version-light -O --osscan-limit` plus `http-server-header,http-title,http-ntlm-info,ssl-cert,rdp-ntlm-info,smb-os-discovery`, only the ports already found open | an OS guess, the Windows host name, page titles |

nmap needs root. `sudo` cannot ask for a password without a terminal, so scan_plan.py prints
`osascript -e 'do shell script "<nmap ...> > <log> 2>&1 &" with administrator privileges'`: the person's password goes
into the macOS window, which is the approval for that run. nmap runs in the background from a scratch folder outside
`~/Documents` (`/tmp/expose-it-<stamp>/`: targets, XML, log); scan_read.py copies the finished XML and the log into
`data/raw/nmap-<stamp>/`. `-T2` waits 0.4 s between probes across the whole scan: 250 addresses x 35 ports with one
retry is about 2 hours, and the plan says so. A SYN sweep looks like reconnaissance to every detection tool; ask for it
only when the check cannot answer the question.

## Never touched

An address outside our space: not private and not inside an EASM-confirmed block. A cloud provider's, a SaaS
provider's, a parking service's or anyone else's address is listed with its name and why, and the name stays NOT
PROVEN with the reason "third-party address". check.py and scan_plan.py refuse a target list or a control holding one.

## Controls: what a result can prove

A check from the wrong place gives a confident wrong answer. From a home network, connections to internal addresses go
to the home router and die (live hosts would read DANGLING); behind a proxy, everything can answer (dead hosts would
read ALIVE). So every run adds addresses whose answer is known, and classify.py uses a result only as far as they vouch
for it. check.py checks its controls at the start, the middle and the end, and a control must answer every time.

| Control | Added when | If it behaves | If it does not |
|---|---|---|---|
| Internal: the internal resolver, TCP 53 | there are private targets | private results count | private results are discarded |
| Public: `public_control` (ip:port) in the config, else an open service Defender EASM saw on one of ours inside the window (its address record, or a host record mapped to the host's public address): on a port being checked when there is one, else another; never a port that usually answers over UDP (161, 500, 123, 1194, 5060 and the like: EASM does not say which protocol, and a TCP check there fails on a sound path); newest first. A control may also be a target: its own result is kept | there are public targets and one exists | silence on a public address can make it DANGLING | public results are discarded |
| (no public control) | none exists | an open port still counts as ALIVE | silence proves nothing: NOT PROVEN |

**Paths.** A control vouches only for the way it leaves this Mac. With a split VPN, some of our addresses go through the
tunnel and the rest out of the local network: check.py groups the targets by interface and checks each group with
controls on its own path (the public and internal controls only if they leave the same way; the blackhole 192.0.2.1 if
it does, else port 9 on that path's control). Each path saves its own result with its vantage; a path with no
never-used address on it is not checked. A result through the VPN tunnel says what answers from inside the VPN, not
what the internet sees; Defender EASM still decides exposure.
| Blackhole: 192.0.2.1:443 (TEST-NET-1, never in use), check.py only | always | it stays silent | it answered: something in between answers for everything; every result is discarded |
| Proxy check, nmap only | always | | an address where 80% or more of 10+ checked ports answer is discarded |

A refused connection is an answer, not silence: the name stays NOT PROVEN with the ports that refused, never DANGLING.

A discarded check never erases an earlier one its controls vouched for. When a re-check (for example `--recheck
DANGLING` through a tunnel) is discarded, the earlier result stands, and the inventory lists the re-check apart as
"Port check (re-check)": it neither confirms nor changes the verdict. Only addresses left with no result that counts are
a "Port check" gap, and only they are missing from the coverage table's count. A tunnel client that accepts every
connection itself (every TCP connect "succeeds" at once, the never-used address included) is caught by the blackhole:
its results are discarded with that reason, and the remedy is a vantage where the never-used address stays silent.

## Vantage

Each run records the interface, source address and gateway it leaves through. The report states it as it is; it never
calls the check the internet's view (EASM decides exposure) and never assumes an inside view.

## The heads-up

check.py and scan_plan.py print a one-paragraph heads-up for the security operations team: from which Mac (and that
they may see its VPN or Zscaler address), how many of our addresses, which ports, what is sent (for the check: a
connection, a TLS handshake and one HEAD, with its user agent), how long, and that nothing is changed. The person sends
it and adds the start time. The skill never sends it.
