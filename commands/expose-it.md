---
name: expose-it
description: Find out whether a list of host names is still in use, and who can reach it. For each name (a list, a file, or a range such as bed{1..999}.comfort.com, which also checks the zero-padded bed001-bed099), it decides ALIVE, PARKED, DANGLING (points at nothing that answers, or at an alias that does not exist), NOT PROVEN or NO RECORD; and for the ones in use, whether they run IIS, the OS, the hostname, the IP addresses, whether they are internal only or exposed to the internet (Defender EASM decides), and who successfully reached them (managed devices from Defender for Endpoint, users from Entra sign-ins). Passive and read-only first (public and internal DNS, the zone's known hosts, EASM, Defender, Entra); then, only for our own addresses left NOT PROVEN and only on the person's go, a stealth nmap port check the person runs themselves with sudo, with controls so a scan from the wrong place proves nothing. Ships the leadership briefing + technical companion + generated appendix, the inventory as CSV, and drafts for the CSIRT channel, as Markdown and PDF, closed by an independent fact-check. Only when the user asks -- they run /expose-it, or ask "are these hosts alive or parked", "which of these names are still in use", "is bed12.comfort.com running IIS", "who is reaching these hosts" -- never start it on your own.
argument-hint: "<names | range | @file> [--pad width|none|all] | scan <project> [tier1|tier2] | read-scan <project> <xml> | rebuild <project> | refresh <project> | update | help"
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

**/expose-it 1.0.0.** `/expose-it update` installs a newer one from the clone (`~/code/expose-it`). What each release changed: `CHANGELOG.md` in the clone.

| You type | What happens |
|---|---|
| `/expose-it bed{1..999}.comfort.com` | 1,098 names (bed1-bed999 and bed001-bed099), plus every name the zone's EASM inventory holds in that range; all decided passively, then a port check offered for what is left |
| `/expose-it host1.x.com host2.x.com` or `@names.txt` | exactly those names (a file: one per line, `#` comments) |
| `--pad none` / `--pad all` | only as written / every padding width (bed1, bed01, bed001) |
| `/expose-it scan <project> [tier1\|tier2]` | plan the port check for an earlier run: the command for you to run with sudo, and a heads-up for the security operations team |
| `/expose-it read-scan <project> <xml>` | read the port check's result into the run, then rebuild |
| `/expose-it rebuild <project>` | rebuild every document from the saved reads (no new reads) |
| `/expose-it refresh <project>` | read everything again for the same names, then rebuild |
| `/expose-it update` | install the clone's newer version, saying before and after |

- **Read-only.** DNS, Defender EASM, Defender for Endpoint and Entra are only read. Nothing is changed anywhere.
- **The port check is yours to run.** The skill plans it, never holds sudo, never sends the heads-up, never scans an address outside our own space, and adds controls so a scan from the wrong place (a home network, a proxy) proves nothing instead of something false.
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

- **Read-only, ours only.** No write call anywhere. The port check touches only private addresses and addresses inside
  an EASM-confirmed block (scan_plan.py refuses anything else), and only after the person says go.
- **Never sudo, never send.** Print the nmap command for the person to run (`! sudo nmap ...`); print the heads-up for
  the security operations team for the person to send. Never post dm.md anywhere.
- **Exit codes.** A script that exits 3 has a failed read: stop, say what failed in one line, ask (one question) whether
  to re-run or go on with it NOT ASSESSED. Exit 4: a named no-access gap; say it in one line and go on. Never call an
  unread source "none" or "clean".
- **No local references in anything published** (briefing, technical, appendix, inventory, dm): say where a reader
  looks in our own systems (the console, the workspace, the query) and what to expect there; never a folder, drive,
  file name or hash of the run. check_docs.py enforces it.
- **Ask one question at a time**, only for a decision that is the person's, with the facts found so far in the question.

## A run (names, a range or a file)

1. **Say what was chosen, in one line**, starting with the version: the names as you will pass them (translate prose
   such as "bed1 through bed999" into `bed{1..999}.comfort.com` and show it), the padding, the window (config
   `window_days`, default 30), that everything is read-only and that a port check is only offered.
2. **Setup.** `~/.claude/expose-it/config.json` must exist (fields in `scripts/_expose.py` DEFAULTS). Missing: ask once
   whether to create it from `~/.claude/threats-it/environment.md` (hunting app file and id, the SigninLogs
   workspaces). `az account show` must answer (else ask the person to run `! az login`). The hunting app file must exist
   (`test -f`, never read or print it); if its drive is not attached, ask the person to attach it.
3. **Project.** `sh scripts/new_project.sh <slug>` prints the folder. Write the request as given into `names.txt`. Then
   `python3 -I scripts/names.py expand <project> [--pad ...] <specs>`.
4. **Passive reads**, each `python3 -I scripts/<script> <project>`, in this order (say each one's result in a line):
   `easm_read.py <project> zone` -> `names.py add-zone <project>` -> `dns_read.py` -> `easm_read.py <project> assets` ->
   `owner_read.py` -> `defender_read.py` (8 queries 20 s apart: a few minutes) -> `entra_read.py`.
5. **Passive verdicts.** `python3 -I scripts/classify.py <project>`. Say the counts by state, and how many of our own
   addresses are behind the NOT PROVEN names.
6. **Port check offer** (references/scanning.md). Only when NOT PROVEN names sit on our own addresses: ask once,
   "N of our addresses behind M names are still NOT PROVEN: plan a stealth port check?", options plan it / leave them
   NOT PROVEN. Plan: `python3 -I scripts/scan_plan.py <project> tier1`; show the heads-up and the command exactly as
   printed, plus the controls and any NOTE or WARNING. The person sends the heads-up and runs the command. When they
   say it ran: `python3 -I scripts/scan_read.py <project> <xml>`; say whether each control answered. If ports were
   open and IIS, OS or hostname are still NOT PROVEN, offer tier 2 the same way, saying it is NOT stealthy.
   A failed control is not a failure of the run: those addresses stay NOT PROVEN and the report says why.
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

- `scan <project> [tier1|tier2]`: steps 6 to 10 for an earlier project.
- `read-scan <project> <xml>`: scan_read.py, then steps 7 to 10.
- `rebuild <project>`: steps 7 to 10 (no new reads).
- `refresh <project>`: steps 4 to 10 with the project's names (new read sets; the old ones stay as the trail).
