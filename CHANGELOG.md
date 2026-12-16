# Changelog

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
