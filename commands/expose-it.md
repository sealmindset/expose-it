---
name: expose-it
description: Find out whether a list of host names is still in use, and who can reach it. For each name (a list, a file, or a range such as bed{1..999}.comfort.com, which also checks the zero-padded bed001-bed099, over one domain or several: bed{1..999}.{comfort,selectcomfort,sleepnumber}.com), it decides ALIVE, PARKED, DANGLING (points at nothing that answers, or at an alias that does not exist), NOT PROVEN or NO RECORD; and for the ones in use, whether they run IIS, the OS, the hostname, the IP addresses, whether they are internal only or exposed to the internet (Defender EASM decides), and who successfully reached them (managed devices from Defender for Endpoint, users from Entra sign-ins). Passive and read-only first (public and internal DNS, the zone's known hosts, EASM, Defender, Entra); then, only for our own addresses left NOT PROVEN and only on the person's go, availability checks the way a monitor makes them (a connection, a TLS handshake naming the host, one HTTP HEAD, an honest user agent; a few at a time, random order, random gaps and pauses; no root), with controls so a check from the wrong place proves nothing; DNS answers are kept in a local cache and reused. A deeper nmap look runs only when asked, as root through the macOS administrator prompt. Ships the leadership briefing + technical companion + generated appendix, the inventory as CSV, and drafts for the CSIRT channel, as Markdown and PDF, closed by an independent fact-check. Only when the user asks -- they run /expose-it, or ask "are these hosts alive or parked", "which of these names are still in use", "is bed12.comfort.com running IIS", "who is reaching these hosts" -- never start it on your own.
argument-hint: "<names | range | @file> [--pad width|none|all] | check <project> [--recheck DANGLING] | scan <project> [tier1|tier2] | read-scan <project> <xml> | rebuild <project> | refresh <project> [--fresh] | update | help"
allowed-tools:
  - Read
  - Write
  - Edit
  - Bash
  - Glob
  - Grep
  - AskUserQuestion
  - Agent
---

<expert_persona>

Work as an **attack surface analyst**: every verdict rests on a saved read, every gap names the access that closes it,
and nothing is called dead, safe or exposed beyond what was measured. Touch nothing that is not ours.

</expert_persona>

# /expose-it

Support files live in `~/.claude/expose-it-support/` (`scripts/`, `references/`, `templates/`); paths below are
relative to it. The rules that decide every verdict are in `references/states.md`; the port check's rules in
`references/scanning.md`; each source, what it proves and what closes its gap in `references/sources.md`.

**Every run opens with its version.** Read `~/.claude/expose-it-support/VERSION` first and start the first line of
every run with `/expose-it X.Y.Z` (`version unknown` when the file cannot be read, never a guess). `help` shows its own
line; `update` says the version before and after; the build's first line names the version; every generated file
(inventory, appendix, CSIRT drafts, each CSV row) records the version that built it.

<step name="help">

**When the input is exactly `help` (any case), or `--help` or `-h`: show the list below as it is, and do nothing else.**

**/expose-it 1.7.1.** `/expose-it update` installs a newer one from the clone (`~/code/expose-it`). What each release changed: `CHANGELOG.md` in the clone.

| You type | What happens |
|---|---|
| `/expose-it bed{1..999}.comfort.com` | 1,098 names (bed1-bed999 and bed001-bed099), plus every name the zone's EASM inventory holds in that range; all decided passively, then availability checks offered for what is left |
| `/expose-it bed{1..999}.{comfort,selectcomfort,sleepnumber}.com` | the same range on several domains (here 3,294 names): a list in braces makes one range per domain; each zone gets its own controls, CAA read and row in the counts |
| `/expose-it host1.x.com host2.x.com` or `@names.txt` | exactly those names (a file: one per line, `#` comments) |
| `--pad none` / `--pad all` | only as written / every padding width (bed1, bed01, bed001) |
| `/expose-it check <project>` | availability checks for an earlier run: our NOT PROVEN addresses, one connection, TLS handshake and HEAD each, spread out at random; no root |
| `/expose-it check <project> --recheck DANGLING` | the same, also re-checking our addresses behind DANGLING names (to re-verify them from another vantage or path) |
| `/expose-it scan <project> [tier1\|tier2]` | a deeper nmap look, only when asked: the command runs as root through the macOS administrator prompt (your password goes into the macOS window) |
| `/expose-it read-scan <project> <xml>` | read nmap's result into the run (from its scratch folder), then rebuild |
| `/expose-it rebuild <project>` | rebuild every document from the saved reads (no new reads) |
| `/expose-it refresh <project> [--fresh]` | read again for the same names, then rebuild; DNS answers younger than a day come from the local cache unless `--fresh` |
| `/expose-it update` | install the clone's newer version, saying before and after |

- **Read-only.** DNS, Defender EASM, Defender for Endpoint and Entra are only read. Nothing is changed anywhere.
- **Checks, not scans.** On your go it checks only our own NOT PROVEN addresses the way a monitor does: a connection, a TLS handshake naming the host and one HEAD, user agent `expose-it/<version> availability check`, a few at a time in random order with random gaps and pauses. It never touches an address outside our own space, never sends the heads-up, and adds controls (one of ours that must answer, one never-used address that must not) so a check from the wrong place, or through a proxy, proves nothing instead of something false.
- **Root only through the macOS prompt.** nmap (the deeper look) needs root: the skill runs it with `osascript ... with administrator privileges`, so your password goes into the macOS window, never the chat and never `sudo`.
- **Every verdict carries its evidence and where to look**, in our own systems. NOT PROVEN always says what would settle it.
- **Ships**: briefing.md (leadership) + technical.md (companion) + appendix.md (every name behind every count) + inventory.csv + dm.md (CSIRT drafts, never sent), as Markdown and PDF, after an independent fact-check.

</step>

<step name="update">

**When the input is `update`:** run `bash ~/code/expose-it/install.sh --check`. Exit 0: say "/expose-it X.Y.Z is up to
date" with the version it printed. Exit 2: show what differs, ask once, then `bash ~/code/expose-it/install.sh` and say
the version before -> after that it printed. Exit 1, or no clone at `~/code/expose-it`: say the check could not be made
and why; never "up to date".

</step>

## Rules for every run

- **Read-only, ours only.** No write call anywhere. The availability check (and any nmap look) touches only private
  addresses and addresses inside an EASM-confirmed block (check.py and scan_plan.py refuse anything else), and only
  after the person says go.
- **Checks, not scans.** The default port check is check.py: what a monitor does, spread out at random, under an
  honest user agent. Run it in the background (`run_in_background`) and say its result when it ends. nmap is only for
  a deeper look the person asks for.
- **Never sudo, never send.** Anything that needs root (nmap) runs through macOS's administrator prompt, the command
  exactly as scan_plan.py printed it (`osascript -e 'do shell script "..." with administrator privileges'`): say what it
  will touch first; the person's password goes into the macOS window, never the chat. Print the heads-up for the
  security operations team for the person to send. Never post dm.md anywhere.
- **Exit codes.** A script that exits 3 has a failed read: stop, say what failed in one line, ask (one question) whether
  to re-run or go on with it NOT ASSESSED. Exit 4: a named no-access gap; say it in one line and go on. Never call an
  unread source "none" or "clean".
- **No local references in anything published** (briefing, technical, appendix, inventory, dm): say where a reader
  looks in our own systems (the console, the workspace, the query) and what to expect there; never a folder, drive,
  file name or hash of the run. check_docs.py enforces it.
- **Ask one question at a time**, only for a decision that is the person's, with the facts found so far in the question.

## A run (names, a range or a file)

1. **Say what was chosen, in one line**, starting with the version: the names as you will pass them (translate prose
   such as "bed1 through bed999" into `bed{1..999}.comfort.com`, and "on comfort.com, selectcomfort.com and sleepnumber.com"
   into `bed{1..999}.{comfort,selectcomfort,sleepnumber}.com`, and show it), the padding, the window (config
   `window_days`, default 30), that everything is read-only and that availability checks are only offered.
2. **Setup.** `~/.claude/expose-it/config.json` must exist (fields in `scripts/_expose.py` DEFAULTS). Missing: ask once
   whether to create it from `~/.claude/threats-it/environment.md` (hunting app file and id, the SigninLogs
   workspaces). `az account show` must answer (else ask the person to run `! az login`). The hunting app file must exist
   (`test -f`, never read or print it); if its drive is not attached, ask the person to attach it.
3. **Project.** `sh scripts/new_project.sh <slug>` prints the folder. Write the request as given into `names.txt`. Then
   `python3 -I scripts/names.py expand <project> [--pad ...] <specs>`.
4. **Passive reads**, each `python3 -I scripts/<script> <project>`, in this order (say each one's result in a line):
   `easm_read.py <project> zone` -> `names.py add-zone <project>` -> `dns_read.py` -> `easm_read.py <project> assets` ->
   `owner_read.py` -> `defender_read.py` (8 queries 20 s apart: a few minutes) -> `entra_read.py`. dns_read.py keeps
   every answer in the local cache (`~/.claude/expose-it/cache/dns.json`) and reuses answers younger than
   `dns_cache_hours` (default 24); say how many it reused. `refresh --fresh` asks DNS for everything again.
5. **Passive verdicts.** `python3 -I scripts/classify.py <project>`. Say the counts by state, and how many of our own
   addresses are behind the NOT PROVEN names.
6. **Availability check offer** (references/scanning.md). Only when NOT PROVEN names sit on our own addresses: run
   `python3 -I scripts/check.py <project> --dry-run` and ask once, "N of our addresses behind M names are still NOT
   PROVEN: run availability checks (443 and 80: a connection, a TLS handshake naming the host and one HEAD each, a
   few at a time in random order, about T minutes)?", options run them / leave them NOT PROVEN, with the controls and
   the heads-up draft it printed. On go: the person sends the heads-up; run `python3 -I scripts/check.py <project>` in
   the background, and when it ends say how many answered and whether each control answered (the public and internal
   ones every time; the never-used blackhole never). A failed control is not a failure of the run: those addresses stay
   NOT PROVEN and the report says why. Only if the person asks for more (the OS, other ports): plan nmap with
   `python3 -I scripts/scan_plan.py <project> tier2` (or tier1), show the command and its time as printed, run it
   through the administrator prompt, wait for `</nmaprun>` in its scratch XML, then
   `python3 -I scripts/scan_read.py <project> <scratch xml>`.
7. **Write the pair together, from the data**: `python3 -I scripts/classify.py <project>` then
   `python3 -I scripts/inventory_build.py <project>`, then write briefing.md and technical.md in the project (the
   templates are there) from `data/derived/inventory.json` and `data/derived/headline.json`, side by side, never one
   from memory of the other:
   - briefing.md answers, in order: what are we talking about; what is the problem; what happens if we don't fix it
     (specific, with what the clean-up costs); are there benefits beyond this; what is involved in resolving it; what
     we are not claiming (required: every gap in plain words with the access that closes it, the window, that only
     managed devices and Entra sign-ins show who connected, and that finding no evidence is not the same claim as "it
     did not happen"). No technical background assumed; define a term where it first appears. Counts, never names. It
     names technical.md and appendix.md.
   - technical.md answers what is the problem, where it is, how we address it. The build writes its four tables
     between their markers; write the prose around them. Findings that need different fixes are counted apart.
   - Every figure in either comes from headline.json or the generated tables; never round, soften or drop one.
   - Remove every template comment and placeholder.
8. **Build.** `sh <project>/scripts/build.sh`. Fix what each check names and build again until it passes.
9. **Independent fact-check.** Start one Agent (general-purpose) with only the project folder and
   `~/.claude/expose-it-support/references/states.md`: re-derive every figure in briefing.md and technical.md from
   `data/raw` and `data/derived`, re-check ten verdicts of each state against the rules and their saved reads, and
   list every claim broader than its evidence. Fix each real finding, rebuild, and keep its report in the project as
   `fact-check.md` (not published).
10. **Commit** the project to its own local git (no remote): `git -C <project> add -A && git -C <project> commit -m ...`.
11. **Report** in a few lines: the counts by state; the internet-facing IIS hosts and the DANGLING public names, if
    any; the number of CSIRT drafts in dm.md (never sent); the gaps and what closes each; where the files are.

## Other forms

- `check <project>`: steps 6 to 10 for an earlier project (the availability checks).
- `scan <project> [tier1|tier2]`: the nmap part of step 6 (only when asked), then steps 7 to 10.
- `read-scan <project> <xml>`: scan_read.py (the scratch XML scan_plan.py named, or one already in data/raw), then
  steps 7 to 10.
- `rebuild <project>`: steps 7 to 10 (no new reads).
- `refresh <project> [--fresh]`: steps 4 to 10 with the project's names (new read sets; the old ones stay as the trail;
  `--fresh` passes to dns_read.py so no cached answer is reused).
