#!/usr/bin/env python3
"""No local references in any published document (references/report-standard.md, "No local references").

  python3 -I check_local.py <project>

The run keeps its reads in data/ and the project's git keeps that trail; no document a reader is given names them.
It refuses, in every published document of the project (briefing, technical companion, appendix, the incident-response
answers and brief, the messages for the CSIRT channel and CSIRT.md, the threat model's and the vendor assessment's
documents, the test plan, scope.md):

  - a path under the project (data/, scripts/, dist/) or an absolute local one (/Users/, /Volumes/, /home/, ~/)
  - the name of the evidence drive (THREATS_IT_EVIDENCE_DRIVE, default PRO-BLADE)
  - the name of any file in the project or in the skill (a saved read, an archived page, a script, a reference),
    other than the published documents themselves and openvex.json
  - the SHA-256 of any file in the project (a hash of the run's own copy points at the run's copy)
  - "a record of this run (not described)": where.py could not say where a reader looks; describe it in
    data/derived/places.json

An indicator's own hash or file name (from the threat) is not a file of the project and is not refused.
Exit 0 when clean, 1 with every hit listed (document, line, what was found).
"""
import glob, hashlib, os, re, sys

HERE = os.path.dirname(os.path.abspath(__file__))
SKILL = os.path.dirname(HERE)
DOCS = ("briefing", "technical", "appendix", "ir", "ir-brief", "threat-model", "threats-and-verdicts", "leverage-and-coverage",
        "what-the-model-revealed", "leverage-appendix", "tpra", "vendor-questions", "conditions", "test-plan", "dm", "CSIRT",
        "ndr", "ndr-brief", "scope")
PUBLISHED = {f"{d}.{x}" for d in DOCS for x in ("md", "pdf")} | {"openvex.json"}
UNDESCRIBED = "a record of this run (not described)"
PATH = re.compile(r"(?<![\w.-])(?:\./)?(?:data|scripts|dist)/[\w./*<>{}-]*|(?:/Users|/Volumes|/home|/private/tmp|/tmp)/[^\s`|)]*|~/[^\s`|)]*")
URL = re.compile(r"https?://[^\s)`|>\]]+")


def project_names(root):
    """Basenames of every file in the project and the skill, except the published documents and generic names."""
    names = set()
    for base in (root, SKILL):
        for p in glob.glob(os.path.join(base, "**", "*"), recursive=True):
            if os.path.isfile(p) and "/.git/" not in p:
                n = os.path.basename(p)
                if n not in PUBLISHED and "." in n and len(n) > 5 and not n.startswith("."):
                    names.add(n)
    return names


def project_hashes(root):
    out = set()
    for p in glob.glob(os.path.join(root, "data", "**", "*"), recursive=True):
        if os.path.isfile(p):
            h = hashlib.sha256()
            with open(p, "rb") as f:
                for chunk in iter(lambda: f.read(1 << 20), b""):
                    h.update(chunk)
            out.add(h.hexdigest())
    return out


def hits(text, names, hashes, drive):
    """[(line number, what)] for one document's text."""
    out = []
    name_re = re.compile(r"(?<![\w.-])(" + "|".join(re.escape(n) for n in sorted(names, key=len, reverse=True)) + r")(?![\w-])") if names else None
    for n, line in enumerate(text.splitlines(), 1):
        bare = URL.sub(" ", line)
        for m in PATH.finditer(bare):
            out.append((n, f"local path {m.group(0)[:60]!r}"))
        if drive and drive.lower() in line.lower():
            out.append((n, f"the evidence drive {drive!r}"))
        if name_re:
            for m in name_re.finditer(bare):
                out.append((n, f"a file of the run or the skill {m.group(1)!r}"))
        for h in re.findall(r"\b[0-9a-fA-F]{64}\b", line):
            if h.lower() in hashes:
                out.append((n, f"the SHA-256 of a project file {h[:12]}…"))
        if UNDESCRIBED in line:
            out.append((n, "a pointer where.py could not describe: add it to data/derived/places.json"))
    return out


def check(root, docs=None):
    """{document: [(line, what)]} for the published documents that exist (or the ones given)."""
    names, hashes = project_names(root), project_hashes(root)
    drive = os.environ.get("THREATS_IT_EVIDENCE_DRIVE", "PRO-BLADE")
    found = {}
    for d in docs or [f"{x}.md" for x in DOCS]:
        p = os.path.join(root, d)
        if os.path.isfile(p):
            h = hits(open(p, encoding="utf-8").read(), names, hashes, drive)
            if h:
                found[d] = h
    return found


def main():
    if len(sys.argv) != 2:
        sys.exit("usage: check_local.py <project>")
    found = check(sys.argv[1])
    if not found:
        print("local references: none in any published document")
        return
    print("LOCAL REFERENCES FOUND: a published document points at the run's own files, folders or drive")
    for d, h in found.items():
        print(f"  {d}: {len(h)}")
        for n, what in h[:40]:
            print(f"    line {n}: {what}")
        if len(h) > 40:
            print(f"    ... and {len(h) - 40} more")
    sys.exit(1)


if __name__ == "__main__":
    main()
