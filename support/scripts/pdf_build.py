#!/usr/bin/env python3
"""Markdown to PDF: portrait where a table fits, landscape where it does not.

  <python with weasyprint> -E -P pdf_build.py <doc.md> <out.pdf> [--css scripts/pdf.css ...] [--title T]

Run from the project folder (the css paths are relative to it). build.sh runs it with the Python named on the first
line of the weasyprint command, which can import the weasyprint module.

1. pandoc writes HTML, numbering every table (landscape.lua, next to this script).
2. WeasyPrint lays it out once with word-level wrapping in tables (no breaks inside words). Every table wider than
   the portrait text area goes to a landscape page, with the heading and lead-in before it.
3. A table still wider than a Letter landscape page goes to an 11x17 landscape page (17 inches wide) instead.
4. A table still wider than that is marked "tight": a smaller font (7.8pt), and it may break inside long words (ids,
   URLs) where it still does not fit.
5. The final layout is checked: if any table is still wider than its page, nothing is written and the exit is 1.

Prints one line: the tables, how many went landscape (how many of those to 11x17, how many tight), the pages, and
which are Letter landscape and which 11x17. With no weasyprint module in this Python, or with THREATS_IT_PDF=portrait (the tests that replace pandoc
with a stub set it), it uses pandoc's own weasyprint engine instead, portrait only, and says so on that line.
"""
import argparse, os, subprocess, sys, tempfile

try:
    from weasyprint import CSS, HTML
    from weasyprint.formatting_structure import boxes
except ImportError:
    CSS = HTML = boxes = None

HERE = os.path.dirname(os.path.abspath(__file__))
LUA = os.path.join(HERE, "landscape.lua")
# raw_tex off: with it on, pandoc reads a backslash word as a LaTeX command and drops it, so a Windows path such as
# C:\inetpub\wwwroot\web.config lost "\inetpub" and "\wwwroot" in the PDF (seen 2026-12-10). The PDF is built from HTML,
# where raw LaTeX never printed anyway, so nothing else changes.
FROM = "markdown-raw_tex+pipe_tables+yaml_metadata_block"
# Measuring: break between words only, so a table "fits" only when no word or id has to be cut to fit it.
MEASURE = "th, td, th *, td * { overflow-wrap: normal !important; word-break: normal !important; }"
# Put in the document itself (pandoc --include-in-header), after pdf.css: a stylesheet passed to WeasyPrint's render()
# is a user stylesheet, and the author's "@page { size: Letter }" would win over it. Every top-level block is on a
# named portrait page, so the page turns back to portrait after a landscape table. The wrapper is a div, or a section
# when it starts with the table's heading.
PAGES = """<style>
@page portrait { }
@page landscape { size: Letter landscape; margin: 0.6in 0.6in; }
@page ledger { size: 17in 11in; margin: 0.6in 0.6in; }
body > * { page: portrait; }
body > .landscape, .landscape { page: landscape; }
body > .ledger, .ledger { page: ledger; }
table.tight { font-size: 7.8pt; }
table.tight th, table.tight td, table.tight th *, table.tight td * { overflow-wrap: anywhere; }
</style>
"""
SLACK = 0.5   # CSS px a table may exceed the text area by (rounding)
LEDGER_PX = 1200   # a page wider than this (CSS px) is 11x17 landscape (1632); Letter landscape is 1056


def skill_version():
    """The /threats-it version running: VERSION in the support folder once installed, at the repo root in a clone."""
    here = os.path.dirname(os.path.abspath(__file__))
    for p in (os.path.join(here, "..", "VERSION"), os.path.join(here, "..", "..", "VERSION")):
        if os.path.isfile(p):
            return open(p, encoding="utf-8").read().strip()
    return "version unknown"


def size_of(pb_or_page):
    w, h = pb_or_page.width, pb_or_page.height
    return "portrait" if w <= h else "11x17" if w > LEDGER_PX else "landscape"


def html_of(md, css, title, wanted=(), ledger=(), tight=()):
    j = lambda xs: ",".join(map(str, sorted(xs)))
    env = dict(os.environ, LANDSCAPE=j(wanted), LEDGER=j(ledger), LANDSCAPE_TIGHT=j(tight))
    fd, out = tempfile.mkstemp(suffix=".html")
    os.close(fd)
    fd, head = tempfile.mkstemp(suffix=".html")
    with os.fdopen(fd, "w") as f:
        f.write(PAGES)
    cmd = ["pandoc", md, "--from", FROM, "--standalone", "--to", "html5", "--metadata", f"pagetitle={title}",
           "--lua-filter", LUA, "--include-in-header", head, "-o", out] + [a for c in css for a in ("--css", c)]
    try:
        subprocess.run(cmd, check=True, env=env)
        if not os.path.getsize(out):   # pandoc said it succeeded but wrote nothing: a failure, not a blank page
            raise subprocess.CalledProcessError(0, cmd[0])
    except BaseException:
        os.remove(out)
        raise
    finally:
        os.remove(head)
    return out


def tables(doc):
    """(table number, box, page box) for every laid-out piece of a numbered table."""
    for page in doc.pages:
        pb = page._page_box
        for b in pb.descendants():
            if isinstance(b, boxes.TableBox) and b.element is not None and b.element.get("data-t"):
                yield int(b.element.get("data-t")), b, pb


def too_wide(doc):
    """{table number: (overflow in px, page orientation)} for every table wider than its page's text area."""
    over = {}
    for n, b, pb in tables(doc):
        x = b.border_box_x() + b.border_width() - (pb.content_box_x() + pb.width)
        if x > SLACK:
            over[n] = (max(x, over.get(n, (0,))[0]), size_of(pb))
    return over


def render(html, measure):
    return HTML(filename=html, base_url=os.getcwd()).render(stylesheets=[CSS(string=MEASURE)] if measure else [])


def spans(ns):
    """[2, 3, 4, 9] -> "2-4, 9"."""
    out, i = [], 0
    while i < len(ns):
        j = i
        while j + 1 < len(ns) and ns[j + 1] == ns[j] + 1:
            j += 1
        out.append(str(ns[i]) if i == j else f"{ns[i]}-{ns[j]}")
        i = j + 1
    return ", ".join(out)


def portrait_only(a, title):
    """No weasyprint module in this Python: pandoc's own weasyprint engine, as before this script existed."""
    cmd = ["pandoc", a.md, "--from", FROM, "--standalone", "--metadata", f"pagetitle={title}",
           "--pdf-engine=weasyprint", "-o", a.pdf] + [x for c in a.css for x in ("--css", c)]
    rc = subprocess.run(cmd).returncode
    if rc == 0:
        why = "THREATS_IT_PDF=portrait" if HTML is not None else "this Python has no weasyprint module"
        print(f"built {a.pdf} (portrait only: {why}, so no table was moved to a landscape page; a wide table may be "
              "cut off)")
    return rc


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("md")
    ap.add_argument("pdf")
    ap.add_argument("--css", action="append", default=[])
    ap.add_argument("--title", default=None)
    a = ap.parse_args()
    title = a.title or os.path.splitext(os.path.basename(a.md))[0]
    if HTML is None or os.environ.get("THREATS_IT_PDF") == "portrait":
        return portrait_only(a, title)
    tmp = []
    try:
        h = html_of(a.md, a.css, title); tmp.append(h)
        first = render(h, True)
        total = {n for n, _, _ in tables(first)}
        wide = set(too_wide(first))
        ledger, tight = set(), set()
        if wide:   # Letter landscape; then 11x17 for what still does not fit; then tight for what does not fit that
            h = html_of(a.md, a.css, title, wide); tmp.append(h)
            ledger = set(too_wide(render(h, True)))
            if ledger:
                h = html_of(a.md, a.css, title, wide, ledger); tmp.append(h)
                tight = set(too_wide(render(h, True)))
                if tight:
                    h = html_of(a.md, a.css, title, wide, ledger, tight); tmp.append(h)
        final = render(h, False)
        bad = too_wide(final)
        if bad:
            for n, (x, o) in sorted(bad.items()):
                print(f"FAILED: {a.pdf}: table {n} is {x:.0f}px wider than its {o} page", file=sys.stderr)
            return 1
        final.metadata.generator = f"threats-it {skill_version()}"   # the PDF's Creator: the version that built it
        final.write_pdf(a.pdf)
        land = [i + 1 for i, p in enumerate(final.pages) if size_of(p) == "landscape"]
        big = [i + 1 for i, p in enumerate(final.pages) if size_of(p) == "11x17"]
        print(f"built {a.pdf}: {len(total)} tables, {len(wide)} on landscape pages"
              + (f", {len(ledger)} of them 11x17" if ledger else "")
              + (f" ({len(tight)} in a smaller font, breaking inside long words where needed)" if tight else "")
              + f"; {len(final.pages)} pages" + (f", landscape: {spans(land)}" if land else "")
              + (f", 11x17: {spans(big)}" if big else ""))
        return 0
    except subprocess.CalledProcessError as e:
        print(f"FAILED: {a.pdf}: " + (f"pandoc exited {e.returncode}" if e.returncode else "pandoc wrote no HTML"), file=sys.stderr)
        return e.returncode or 1
    finally:
        for t in tmp:
            os.remove(t)


if __name__ == "__main__":
    sys.exit(main())
