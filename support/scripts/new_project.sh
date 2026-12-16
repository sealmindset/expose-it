#!/bin/sh
# Make a new /expose-it project folder and print its path.
#
#   sh new_project.sh <slug>
#
# Folder: ${EXPOSE_IT_HOME:-$HOME/Documents/expose-it}/<YYYY-MM-DD>-<slug>/, a local git repository (no remote) that keeps
# the run's audit trail: names.txt, data/ (curated, raw reads, derived), scripts/build.sh and scripts/pdf.css, and the
# briefing.md and technical.md templates. An existing folder is never reused or overwritten.
set -eu
[ $# -eq 1 ] || { echo "usage: new_project.sh <slug>" >&2; exit 1; }
slug=$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]' | tr -cs 'a-z0-9' '-' | sed 's/^-//; s/-$//')
[ -n "$slug" ] || { echo "expose-it: the slug has no letters or digits" >&2; exit 1; }
SKILL="$(cd "$(dirname "$0")/.." && pwd)"
home="${EXPOSE_IT_HOME:-$HOME/Documents/expose-it}"
dir="$home/$(date +%Y-%m-%d)-$slug"
[ ! -e "$dir" ] || { echo "expose-it: $dir already exists; nothing was changed. Pick another slug." >&2; exit 1; }
mkdir -p "$dir/data/curated" "$dir/data/raw" "$dir/data/derived" "$dir/scripts" "$dir/dist"
cp "$SKILL/templates/build.sh" "$dir/scripts/build.sh"
cp "$SKILL/templates/pdf.css" "$dir/scripts/pdf.css"
cp "$SKILL/templates/briefing.md" "$dir/briefing.md"
cp "$SKILL/templates/technical.md" "$dir/technical.md"
chmod +x "$dir/scripts/build.sh"
printf '__pycache__/\n*.pyc\n.DS_Store\n' > "$dir/.gitignore"
git -C "$dir" init -q 2>/dev/null || true
echo "$dir"
