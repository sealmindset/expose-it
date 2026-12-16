#!/usr/bin/env python3
"""The names to look at: what was asked, expanded, plus what the zone already holds.

  python3 -I names.py expand <project> [--pad width|none|all] <spec> [<spec> ...]
  python3 -I names.py add-zone <project>

A spec is one of:
  bed1.comfort.com                      one name
  bed{1..999}.comfort.com               a numeric range (bash-style braces); the label part around the braces is kept
  bed{1..999}.{comfort,sleepnumber}.com a list in braces makes one spec per item, before ranges expand (bash-style):
                                        here bed{1..999}.comfort.com and bed{1..999}.sleepnumber.com
  @names.txt                            a file: one spec per line, '#' starts a comment
Specs may also be separated by commas or spaces inside one argument (a comma inside braces belongs to the list).

Padding (--pad, default width): bed1 and bed001 are different DNS names.
  width  every number unpadded AND zero-padded to the width of the range's upper bound:
         bed{1..999} -> bed1..bed999 plus bed001..bed099 = 1,098 names
  none   only as written ({001..999} stays padded, {1..999} stays unpadded)
  all    every width from unpadded to the upper bound's: bed{1..999} adds bed01..bed09 too = 1,107 names

add-zone merges the names the zone already holds, from the newest EASM zone listing (easm_read.py zone): every
EASM host asset in a pattern's domain whose first label is the prefix, then a number inside the asked range, then
anything (bed7.comfort.com, bed007.comfort.com, bed2p1.comfort.com for bed{1..999}), tagged "zone (Defender EASM)".
Zone names outside the asked range are counted and named in names.json ("zone_outside_range"), never added: the
range is what was asked. Names stay unique; every source that produced a name is kept.

Writes data/curated/names.json and prints how many names came from where. Refuses more than 20,000 names.
"""
import glob
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _expose as X  # noqa: E402

LIMIT = 20000
BRACE = re.compile(r"^(?P<pre>[^{}]*)\{(?P<lo>\d+)\.\.(?P<hi>\d+)\}(?P<post>[^{}]*)$")


def split_specs(text):
    """Split on commas and spaces outside braces: 'a.com, bed{1..3}.{x,y}.com' -> ['a.com', 'bed{1..3}.{x,y}.com']."""
    out, cur, depth = [], "", 0
    for ch in text:
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth < 0:
                sys.exit(f"expose-it: '{text.strip()}' closes a brace it never opened. Nothing was written.")
        if depth == 0 and (ch == "," or ch.isspace()):
            if cur:
                out.append(cur)
            cur = ""
        else:
            cur += ch
    if depth:
        sys.exit(f"expose-it: '{text.strip()}' opens a brace it never closes. Nothing was written.")
    if cur:
        out.append(cur)
    return out


LIST = re.compile(r"\{([^{}]*,[^{}]*)\}")   # {a,b,c}: a list; {1..9} (no comma) is a range and stays


def alternatives(spec):
    """Every list in braces expanded, left to right: bed{1..9}.{a,b}.com -> bed{1..9}.a.com, bed{1..9}.b.com."""
    m = LIST.search(spec)
    if not m:
        return [spec]
    items = m.group(1).split(",")
    if any(not i.strip() for i in items):
        sys.exit(f"expose-it: '{spec}' has an empty item in a list in braces. Nothing was written.")
    out = []
    for i in items:
        out += alternatives(spec[:m.start()] + i.strip() + spec[m.end():])
    return out


def specs_from(args):
    out = []
    for a in args:
        if a.startswith("@"):
            with open(a[1:], encoding="utf-8") as f:
                for line in f:
                    line = line.split("#", 1)[0].strip()
                    if line:
                        out += split_specs(line)
        else:
            out += split_specs(a)
    return out


def expand_one(spec, pad):
    """(names, pattern or None). A pattern: {prefix, suffix, domain, lo, hi, width}."""
    m = BRACE.match(spec.strip().lower())
    if not m:
        n = X.valid_name(spec)
        if not n:
            sys.exit(f"expose-it: '{spec}' is not a DNS name or a range like bed{{1..999}}.comfort.com. Nothing was written.")
        return [n], None
    pre, post = m.group("pre"), m.group("post")
    lo_s, hi_s = m.group("lo"), m.group("hi")
    lo, hi = int(lo_s), int(hi_s)
    if lo > hi:
        sys.exit(f"expose-it: '{spec}': the range runs backwards ({lo} > {hi}). Nothing was written.")
    if "." in pre:
        sys.exit(f"expose-it: '{spec}': the braces must be in the first label (bed{{1..9}}.comfort.com). Nothing was written.")
    width = max(len(hi_s), len(lo_s))
    written_padded = len(lo_s) > 1 and lo_s.startswith("0")
    names = []
    for i in range(lo, hi + 1):
        if pad == "none":
            forms = [str(i).zfill(width) if written_padded else str(i)]
        elif pad == "all":
            forms = [str(i).zfill(w) for w in range(1, width + 1)]
        else:
            forms = [str(i), str(i).zfill(width)]
        for f in dict.fromkeys(forms):
            n = X.valid_name(f"{pre}{f}{post}")
            if not n:
                sys.exit(f"expose-it: '{spec}' makes '{pre}{f}{post}', which is not a DNS name. Nothing was written.")
            names.append(n)
    label_suffix, _, domain = post.partition(".")
    return names, {"prefix": pre, "suffix": label_suffix, "domain": domain, "lo": lo, "hi": hi, "width": width}


def save(project, doc):
    if len(doc["names"]) > LIMIT:
        sys.exit(f"expose-it: {len(doc['names']):,} names is more than the {LIMIT:,} one run takes. Split the list. Nothing was written.")
    X.write_json(project, "data/curated/names.json", doc)
    by = {}
    for n in doc["names"]:
        for s in n["sources"]:
            by[s] = by.get(s, 0) + 1
    print(f"/expose-it {X.version()}: {len(doc['names']):,} names in data/curated/names.json ("
          + ", ".join(f"{v:,} from {k}" for k, v in by.items()) + ")")


def expand(project, argv):
    pad = "width"
    if argv[:1] == ["--pad"]:
        if len(argv) < 2 or argv[1] not in ("width", "none", "all"):
            sys.exit("expose-it: --pad takes width, none or all. Nothing was written.")
        pad, argv = argv[1], argv[2:]
    specs = specs_from(argv)
    if not specs:
        sys.exit("expose-it: no names given. Nothing was written.")
    seen, patterns = {}, []
    for s in [x for sp in specs for x in alternatives(sp)]:
        got, pat = expand_one(s, pad)
        src = "pattern" if pat else "list"
        if pat:
            patterns.append(pat)
        for n in got:
            seen.setdefault(n, [])
            if src not in seen[n]:
                seen[n].append(src)
    doc = {"asked": specs, "pad": pad, "patterns": patterns,
           "names": [{"name": n, "sources": s} for n, s in seen.items()],
           "made": X.now().isoformat(timespec="seconds")}
    save(project, doc)


def add_zone(project):
    doc = X.load_json(project, "data/curated/names.json")
    if not doc:
        sys.exit("expose-it: run names.py expand first. Nothing was written.")
    d = X.latest(project, "easm")
    files = sorted(glob.glob(os.path.join(d, "easm_zone_*.json"))) if d else []
    if not files:
        sys.exit("expose-it: no EASM zone listing (run easm_read.py zone first). Nothing was written.")
    have = {n["name"]: n for n in doc["names"]}
    added, outside = 0, set()
    for p in files:
        with open(p, encoding="utf-8") as f:
            rec = json.load(f)
        if rec.get("http_status") != 200:
            continue
        for raw in rec.get("result") or []:
            n = X.valid_name(raw)
            if not n:
                continue
            first, _, domain = n.partition(".")
            mine = [p_ for p_ in doc["patterns"] if domain == p_["domain"] and first.startswith(p_["prefix"])]
            if not mine:
                continue
            in_range = False
            for p_ in mine:
                m = re.match(r"(\d+)", first[len(p_["prefix"]):])
                if m and p_["lo"] <= int(m.group(1)) <= p_["hi"]:
                    in_range = True
            if not in_range:
                outside.add(n)
                continue
            if n in have:
                if "zone (Defender EASM)" not in have[n]["sources"]:
                    have[n]["sources"].append("zone (Defender EASM)")
            else:
                have[n] = {"name": n, "sources": ["zone (Defender EASM)"]}
                doc["names"].append(have[n])
                added += 1
    doc["zone_read"] = os.path.basename(d)
    doc["zone_outside_range"] = sorted(outside)
    save(project, doc)
    print(f"zone: {added:,} names the pattern did not make; {len(outside):,} zone names outside the asked range, not added")


def main():
    if len(sys.argv) < 3 or sys.argv[1] not in ("expand", "add-zone"):
        sys.exit(__doc__)
    if sys.argv[1] == "expand":
        expand(sys.argv[2], sys.argv[3:])
    else:
        add_zone(sys.argv[2])


if __name__ == "__main__":
    main()
