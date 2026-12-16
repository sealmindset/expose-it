**/expose-it 1.1.1.** `/expose-it update` installs a newer one from the clone (`~/code/expose-it`). What each release changed: `CHANGELOG.md` in the clone.

# /expose-it

A Claude Code skill that finds out whether a list of host names is still in use, and who can reach it.

Give it names, a file, or a range such as `bed{1..999}.comfort.com` (which also checks the zero-padded
`bed001`-`bed099`: 1,098 names). For every name it decides one state:

| State | Means |
|---|---|
| ALIVE | something answered, or was used, inside the window |
| PARKED | it points at a domain-parking or domain-sale service |
| DANGLING | it points at an alias that does not exist, or at our address where nothing answers: a takeover or reuse risk |
| NOT PROVEN | it resolves, and what would settle it was not read (named every time) |
| NO RECORD | neither public nor internal DNS has it |

For the names in use: IIS or not, the OS, the hostname, the IP addresses, internal only or exposed to the internet
(Defender EASM decides), and who successfully reached them (managed devices from Defender for Endpoint, users from
Entra sign-ins). Every verdict carries its evidence and where to look for it in our own systems.

## How it works

1. **Passive and read-only first**: public DNS (over HTTPS) and internal DNS, the zone's known hosts and our address
   blocks in Defender EASM, the owner of any third-party address (RIPEstat), Defender for Endpoint advanced hunting,
   Entra applications and sign-ins.
2. **Then, only on your go**, a stealth nmap port check of our own addresses still NOT PROVEN. The skill writes the
   command and a heads-up for the security operations team; you send the heads-up and run the command with sudo. It
   never scans an address outside our space, and adds controls so a scan from the wrong place (a home network, a
   proxy) proves nothing instead of something false (`support/references/scanning.md`).
3. **Ships** the leadership briefing + technical companion + generated appendix, the inventory as CSV, and drafts for
   the CSIRT channel (never sent), as Markdown and PDF, closed by an independent fact-check.

| You type | What happens |
|---|---|
| `/expose-it bed{1..999}.comfort.com` | 1,098 names, plus every name the zone's EASM inventory holds in that range |
| `/expose-it host1.x.com host2.x.com` or `@names.txt` | exactly those names |
| `--pad none` / `--pad all` | only as written / every padding width |
| `/expose-it scan <project> [tier1\|tier2]` | plan the port check for an earlier run |
| `/expose-it read-scan <project> <xml>` | read the port check's result, then rebuild |
| `/expose-it rebuild <project>` / `refresh <project>` | rebuild from the saved reads / read again, then rebuild |
| `/expose-it update` / `help` | install the clone's newer version / show the forms |

## Install

```sh
git clone https://github.com/sealmindset/expose-it.git ~/code/expose-it && cd ~/code/expose-it
bash install.sh            # installs ~/.claude/commands/expose-it.md and ~/.claude/expose-it-support/
bash install.sh --check    # 0 up to date, 2 an update is there, 1 the check could not be made
```

Settings live outside the repo in `~/.claude/expose-it/config.json` (never committed): the DoH resolvers, the internal
resolvers (default: the private ones this Mac uses), the Defender hunting app's credentials file and client id, the
Log Analytics workspaces holding SigninLogs, an optional AWS profile for Route 53, an optional `public_control`, and
the window (default 30 days). Field list: `support/scripts/_expose.py` (DEFAULTS).

Needs: Python 3.11+, `dig`, the Azure CLI signed in (`az login`), `nmap` for the port check, and pandoc + WeasyPrint
for the PDFs.

## Layout

| Path | What |
|---|---|
| `commands/expose-it.md` | the skill |
| `support/scripts/` | the readers (`dns_read.py`, `easm_read.py`, `owner_read.py`, `defender_read.py`, `entra_read.py`), the port check (`scan_plan.py`, `scan_read.py`), the verdicts (`classify.py`), the generators (`inventory_build.py`, `blocks.py`, `dm_build.py`) and the checks (`check_pair.py`, `check_expose.py`, `check_docs.py`) |
| `support/references/` | `states.md` (how each verdict is decided), `scanning.md`, `sources.md`, `parking.json` |
| `support/templates/` | the project's `build.sh`, `pdf.css`, and the briefing and technical templates |
| `support/VENDORED.md` | files copied unchanged from threats-it, with their hashes |
| `tests/` | `bash tests/run.sh` runs every test; no tenant, no network |
