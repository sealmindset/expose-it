#!/bin/sh
# Rebuild everything a reader gets from the saved reads. Markdown is the source of truth; dist/ holds build products.
#   saved reads -> inventory.json + headline.json -> inventory, appendix, technical.md tables, CSIRT drafts -> checks -> PDFs
# The reads themselves are taken separately (online, read-only) with the expose-it scripts; nothing here goes online.
set -eu
cd "$(dirname "$0")/.."
SKILL="${EXPOSE_IT:-$HOME/.claude/expose-it-support}"
# The version that builds it, first (VERSION in the support folder once installed, at the repo root in a clone)
echo "/expose-it $(cat "$SKILL/VERSION" 2>/dev/null || cat "$SKILL/../VERSION" 2>/dev/null || echo 'version unknown'): building $(basename "$PWD")"
# Whatever step fails below, no PDF or CSV from an earlier build may be left looking like this build's result.
rm -f dist/briefing.pdf dist/technical.pdf dist/appendix.pdf dist/inventory.pdf dist/dm.pdf dist/inventory.csv

python3 -I "$SKILL/scripts/classify.py" .          # one verdict per name, from the saved reads only
python3 -I "$SKILL/scripts/inventory_build.py" .   # inventory.csv, inventory.md, appendix.md, technical.md's generated tables
python3 -I "$SKILL/scripts/dm_build.py" .          # dm.md: drafts for the CSIRT channel, never sent
python3 -I "$SKILL/scripts/check_pair.py" briefing.md technical.md data/derived/headline.json   # one set of figures
python3 -I "$SKILL/scripts/check_expose.py" .      # every verdict on its evidence; every document agrees with the data
python3 -I "$SKILL/scripts/check_docs.py" .        # no published document names a file, folder or drive of this run
python3 -I "$SKILL/scripts/cleartext.py" check .   # no saved read or document holds a credential value

mkdir -p dist
cp inventory.csv dist/inventory.csv
if [ "${EXPOSE_IT_PDF:-}" = "skip" ]; then   # the tests: no PDF tools needed
  echo "PDFs skipped (EXPOSE_IT_PDF=skip)"
  exit 0
fi
# Portrait where a table fits, landscape where it does not. Runs under the Python named on the weasyprint command's
# first line, which has the weasyprint module; without one it builds portrait only and says so.
WP_PY=$(sed -n '1s/^#! *//p' "$(command -v weasyprint 2>/dev/null || echo /dev/null)")
[ -n "$WP_PY" ] && "$WP_PY" -E -P -c 'import weasyprint' 2>/dev/null || WP_PY=python3
for doc in briefing technical appendix inventory dm; do
  [ -f "$doc.md" ] || continue
  log=$(mktemp)
  if ! "$WP_PY" -E -P "$SKILL/scripts/pdf_build.py" "$doc.md" "dist/$doc.pdf" --css scripts/pdf.css 2>"$log" ||
    [ ! -s "dist/$doc.pdf" ]; then
    grep -v '^WARNING' "$log" >&2 || true
    rm -f "$log" "dist/$doc.pdf"
    echo "FAILED: dist/$doc.pdf was not built" >&2
    exit 1
  fi
  grep -v '^WARNING' "$log" || true
  rm -f "$log"
done
