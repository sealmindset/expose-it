#!/usr/bin/env python3
"""No local references in any published expose-it document. Runs threats-it's check_local.py (vendored unchanged) on
expose-it's documents.

  python3 -I check_docs.py <project>

Published: briefing, technical, appendix, inventory, dm (.md and .pdf) and inventory.csv. None of them may name a
folder or file of the run, the evidence drive, or the SHA-256 of a project file: a reader is told where to look in
our own systems (the console, the workspace, the query), never where the run keeps its copy.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import check_local as L  # noqa: E402

DOCS = ("briefing", "technical", "appendix", "inventory", "dm")
L.PUBLISHED |= {f"{d}.{x}" for d in DOCS for x in ("md", "pdf")} | {"inventory.csv"}


def main():
    if len(sys.argv) != 2:
        sys.exit("usage: check_docs.py <project>")
    found = L.check(sys.argv[1], [f"{d}.md" for d in DOCS])
    if not found:
        print("local references: none in any published document")
        return
    print("LOCAL REFERENCES FOUND: a published document points at the run's own files, folders or drive")
    for d, h in found.items():
        print(f"  {d}: {len(h)}")
        for n, what in h[:40]:
            print(f"    line {n}: {what}")
    sys.exit(1)


if __name__ == "__main__":
    main()
