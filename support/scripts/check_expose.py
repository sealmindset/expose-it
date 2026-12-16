#!/usr/bin/env python3
"""The build's gate: every verdict stands on the evidence its rule needs, and every document agrees with the data.

  python3 -I check_expose.py <project>

Fails (exit 1, every problem listed) when:
  verdicts   an ALIVE name has no evidence beyond DNS; a DANGLING one has neither a dead alias nor a port check; a PARKED
             one has no parking evidence; EXTERNAL rests on anything but Defender EASM; IIS YES or NO has no evidence;
             NO RECORD was decided without both DNS views
  files      inventory.csv, inventory.md or appendix.md is missing, counts other rows than inventory.json, or does not
             open with the version line of the version building it
  technical  technical.md lacks a generated table, or one differs from what the data gives (blocks.py); it does not
             carry every gap's "closes it" text; it lacks "What is the problem", "Where" or "How we address it"
  briefing   briefing.md lacks one of the six sections (what are we talking about, the problem, what happens if we do
             not fix it, benefits beyond this, what is involved, what we are not claiming); does not name
             technical.md and appendix.md; or its "not claiming" section does not say that no evidence is not the same
             claim as "it did not happen"
  dm         dm.md has a table, or bold outside its version line
"""
import csv
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _expose as X  # noqa: E402
import blocks as B  # noqa: E402

SIX = [("what are we talking about", r"what (are|is) (we|this) (talking about|about)"), ("what is the problem", r"what is the problem"),
       ("what happens if we don't fix it", r"what happens if"), ("benefits beyond this", r"benefit"),
       ("what is involved in resolving it", r"what is involved|what it takes"), ("what we are not claiming", r"not claiming")]


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    p = sys.argv[1]
    inv = X.load_json(p, "data/derived/inventory.json")
    if not inv:
        sys.exit("expose-it: no data/derived/inventory.json (run classify.py)")
    V = X.version()
    fail = []
    R = inv["names"]

    for r in R:
        s, n = r["state"]["value"], r["name"]
        srcs = [e["source"] for e in r["state"]["evidence"]]
        if s == "ALIVE" and not [x for x in srcs if x != "DNS"]:
            fail.append(f"{n}: ALIVE with no evidence beyond DNS")
        if s == "DANGLING" and not (any("alias target" in e["fact"] for e in r["state"]["evidence"]) or "Port check" in srcs):
            fail.append(f"{n}: DANGLING without a dead alias or a port check")
        parking_ev = [e for e in r["state"]["evidence"] if e["source"] == "Routing (RIPEstat)"
                      or (e["source"] == "DNS" and "belongs to" in e["fact"]) or (e["source"] == "Port check" and "titled" in e["fact"])]
        if s == "PARKED" and not parking_ev:
            fail.append(f"{n}: PARKED without parking evidence (an owner, an alias or a page title)")
        if s == "NO RECORD" and len([x for x in srcs if x == "DNS"]) < 2:
            fail.append(f"{n}: NO RECORD without both DNS views")
        if r["exposure"]["value"] == "EXTERNAL" and not any(e["source"] == "Defender EASM" for e in r["exposure"]["evidence"]):
            fail.append(f"{n}: EXTERNAL without Defender EASM evidence")
        if r["iis"]["value"] in ("YES", "NO") and not r["iis"].get("evidence"):
            fail.append(f"{n}: IIS {r['iis']['value']} without evidence")

    for f in ("inventory.csv", "inventory.md", "appendix.md", "dm.md"):
        if not os.path.isfile(os.path.join(p, f)):
            fail.append(f"{f} is missing (inventory_build.py, dm_build.py)")
    if os.path.isfile(os.path.join(p, "inventory.csv")):
        with open(os.path.join(p, "inventory.csv"), encoding="utf-8", newline="") as fh:
            rows = list(csv.DictReader(fh))
        if len(rows) != len(R) or [x["name"] for x in rows] != [r["name"] for r in R] or \
                [x["state"] for x in rows] != [r["state"]["value"] for r in R]:
            fail.append(f"inventory.csv has {len(rows)} rows, inventory.json {len(R)} names, or their names or states differ")
        if rows and any(x["built_by"] != f"/expose-it {V}" for x in rows):
            fail.append(f"inventory.csv was not built by /expose-it {V}")
    for f in ("inventory.md", "appendix.md", "dm.md"):
        fp = os.path.join(p, f)
        if os.path.isfile(fp) and f"**/expose-it {V}.**" not in open(fp, encoding="utf-8").read():
            fail.append(f"{f} does not carry the version line **/expose-it {V}.**")
    if os.path.isfile(os.path.join(p, "inventory.md")):
        md = open(os.path.join(p, "inventory.md"), encoding="utf-8").read()
        listed = len([ln for ln in md.splitlines() if ln.startswith("| ") and not ln.startswith(("| State", "| Name", "|---"))]) - 5
        want = sum(1 for r in R if r["state"]["value"] != "NO RECORD")
        if listed != want:
            fail.append(f"inventory.md lists {listed} names that resolve, inventory.json has {want}")

    tp = os.path.join(p, "technical.md")
    if not os.path.isfile(tp):
        fail.append("technical.md is missing")
    else:
        tech = open(tp, encoding="utf-8").read()
        for k, b in B.blocks(inv).items():
            if b not in tech:
                fail.append(f"technical.md: the generated table '{k}' is missing or differs from the data (blocks.py rewrites it)")
        for g in inv["gaps"]:
            if g["closes_it"] not in tech:
                fail.append(f"technical.md does not name what closes the gap '{g['source']}': {g['closes_it']}")
        for need in ("what is the problem", "where", "how we address it"):
            if not re.search(rf"^#+ .*{need}", tech, re.I | re.M):
                fail.append(f"technical.md has no heading for '{need}'")
    bp = os.path.join(p, "briefing.md")
    if not os.path.isfile(bp):
        fail.append("briefing.md is missing")
    else:
        brief = open(bp, encoding="utf-8").read()
        heads = [h.lower() for h in re.findall(r"^#+\s*(.+)$", brief, re.M)]
        for label, rx in SIX:
            if not any(re.search(rx, h) for h in heads):
                fail.append(f"briefing.md has no section for '{label}'")
        for f in ("technical.md", "appendix.md"):
            if f not in brief:
                fail.append(f"briefing.md does not name {f}")
        m = re.search(r"^#+\s*[^\n]*not claiming[^\n]*\n(.*?)(?=^#+\s|\Z)", brief, re.I | re.M | re.S)
        if not m or not re.search(r"not the same", m.group(1), re.I):
            fail.append("briefing.md's 'not claiming' section does not say that no evidence is not the same claim as 'it did not happen'")
    for f in ("briefing.md", "technical.md"):   # the templates' guidance is for the writer, never for the reader
        fp = os.path.join(p, f)
        if os.path.isfile(fp):
            left = [m for m in re.findall(r"<!--.*?-->", open(fp, encoding="utf-8").read(), re.S)
                    if not re.fullmatch(r"<!-- /?expose-it:\w+ -->", m)]
            if left:
                fail.append(f"{f} still holds {len(left)} template comment(s): replace each with the text it asks for")
            if re.search(r"<(Zone|version|date|N|what was asked)>", open(fp, encoding="utf-8").read()):
                fail.append(f"{f} still holds a template placeholder such as <Zone>")
    dp = os.path.join(p, "dm.md")
    if os.path.isfile(dp):
        dm = open(dp, encoding="utf-8").read()
        if re.search(r"^\|", dm, re.M):
            fail.append("dm.md has a table")
        if dm.replace(f"**/expose-it {V}.**", "").count("**"):
            fail.append("dm.md has bold text")
    if fail:
        print("EXPOSE-IT CHECK FAILED")
        for f in fail:
            print("  -", f)
        sys.exit(1)
    print(f"expose-it check passed: {len(R):,} verdicts on their evidence; inventory, appendix, technical tables and briefing sections agree")


if __name__ == "__main__":
    main()
