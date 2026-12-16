#!/usr/bin/env bash
# install.sh -- install or update /expose-it in Claude Code (macOS, Linux), from this clone
#
#   bash install.sh               install, saying the version before -> after
#   bash install.sh --overwrite   also replace installed files someone changed after installing
#   bash install.sh --check       change nothing: exit 0 every installed file matches, 2 an update is there,
#                                 1 the check could not be made (never "up to date" when it cannot tell)
#
# Installs ~/.claude/commands/expose-it.md and ~/.claude/expose-it-support/ (scripts, references, templates, VERSION).
# Your settings in ~/.claude/expose-it/ are never read, written, moved or removed here.
set -euo pipefail

CLAUDE="$HOME/.claude"
CMD="$CLAUDE/commands/expose-it.md"
SUP="$CLAUDE/expose-it-support"
REC="$SUP/INSTALLED"

for a in "$@"; do
  case "$a" in --overwrite|--check) ;; *) echo "expose-it: unknown argument '$a' (known: --overwrite, --check). Nothing was changed." >&2; exit 1 ;; esac
done
overwrite=0; [ "${1:-}" = "--overwrite" ] && overwrite=1
check_only=0; [ "${1:-}" = "--check" ] && check_only=1

die() { echo "expose-it: $*" >&2; exit 1; }
sha() { if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | cut -d' ' -f1; else shasum -a 256 "$1" | cut -d' ' -f1; fi; }

src="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
[ -f "$src/commands/expose-it.md" ] && [ -d "$src/support/scripts" ] && [ -f "$src/VERSION" ] \
  || die "run this from a clone of expose-it (commands/, support/ and VERSION beside install.sh). Nothing was changed."
ver="$(tr -d '[:space:]' < "$src/VERSION")"
have="none"; [ -f "$SUP/VERSION" ] && have="$(tr -d '[:space:]' < "$SUP/VERSION")"

files() { find "$src/support" -type f ! -name '*.pyc' ! -name .DS_Store ! -path '*/__pycache__/*' | LC_ALL=C sort; }

if [ "$check_only" -eq 1 ]; then
  differ=()
  cmp -s "$src/commands/expose-it.md" "$CMD" 2>/dev/null || differ+=("commands/expose-it.md")
  cmp -s "$src/VERSION" "$SUP/VERSION" 2>/dev/null || differ+=("expose-it-support/VERSION")
  while IFS= read -r f; do
    rel="${f#"$src/support"/}"
    cmp -s "$f" "$SUP/$rel" 2>/dev/null || differ+=("expose-it-support/$rel")
  done < <(files)
  if [ "${#differ[@]}" -eq 0 ]; then
    echo "/expose-it $have is up to date: every installed file matches the clone."
    exit 0
  fi
  echo "Update available: installed $have, clone $ver. ${#differ[@]} installed files are missing or differ:"
  printf '  %s\n' "${differ[@]}"
  if [ "$have" != "none" ] && [ "$have" != "$ver" ]; then
    echo "What is new since $have:"
    awk -v have="$have" '/^## / { if ($2 == have) exit; on = 1 } on' "$src/CHANGELOG.md"
  fi
  exit 2
fi

# Refuse to overwrite an installed file someone changed after installing (unless --overwrite)
recorded() { [ -f "$REC" ] && awk -v p="$1" '$2 == p { print $1 }' "$REC"; }
changed=()
check() {   # $1 installed file, $2 path relative to ~/.claude, $3 the file it would become
  if [ -L "$1" ]; then changed+=("$1 (a link)"); return; fi
  [ -f "$1" ] || return 0
  local h; h="$(sha "$1")"
  [ -f "$3" ] && [ "$h" = "$(sha "$3")" ] && return 0
  [ "$(recorded "$2" | grep -cx "$h" || true)" -gt 0 ] && return 0
  changed+=("$1")
}
check "$CMD" "commands/expose-it.md" "$src/commands/expose-it.md"
if [ -d "$SUP" ] && [ ! -L "$SUP" ]; then
  while IFS= read -r f; do
    rel="${f#"$SUP"/}"
    [ "$rel" = "INSTALLED" ] && continue
    case "/$rel" in */__pycache__/*|*.pyc|*/.DS_Store) continue ;; esac
    if [ "$rel" = "VERSION" ]; then from="$src/VERSION"; else from="$src/support/$rel"; fi
    check "$f" "expose-it-support/$rel" "$from"
  done < <(find "$SUP" \( -type f -o -type l \) | LC_ALL=C sort)
fi
if [ "${#changed[@]}" -gt 0 ] && [ "$overwrite" -eq 0 ]; then
  echo "expose-it: not installed, because these files were changed or added after it was installed:" >&2
  printf '  %s\n' "${changed[@]}" >&2
  echo "Nothing was changed. Copy them somewhere if you want to keep them, then run: bash install.sh --overwrite" >&2
  exit 1
fi

unreleased=""
if command -v git >/dev/null 2>&1 && git -C "$src" rev-parse --is-inside-work-tree >/dev/null 2>&1 \
  && [ -n "$(git -C "$src" status --porcelain -- VERSION commands support 2>/dev/null)" ]; then
  unreleased=" This clone has uncommitted changes: it is work in progress under the number $ver, not the $ver release."
fi

mkdir -p "$CLAUDE/commands"
new="$SUP.new.$$"
trap 'rm -rf "$new" "$CMD.new.$$"' EXIT
rm -rf "$new"
cp -R "$src/support" "$new"
cp "$src/VERSION" "$new/VERSION"
find "$new" -name __pycache__ -type d -prune -exec rm -rf {} +
find "$new" \( -name '*.pyc' -o -name .DS_Store \) -type f -exec rm -f {} +
cp "$src/commands/expose-it.md" "$CMD.new.$$"
{
  printf '%s  commands/expose-it.md\n' "$(sha "$CMD.new.$$")"
  while IFS= read -r f; do printf '%s  expose-it-support/%s\n' "$(sha "$f")" "${f#"$new"/}"; done < <(find "$new" -type f | LC_ALL=C sort)
} > "$new/INSTALLED.tmp"
mv "$new/INSTALLED.tmp" "$new/INSTALLED"
rm -rf "$SUP"
mv "$new" "$SUP"
mv "$CMD.new.$$" "$CMD"
echo "Installed /expose-it $have -> $ver: ~/.claude/commands/expose-it.md and ~/.claude/expose-it-support/ (your settings in ~/.claude/expose-it/ were not touched); restart Claude Code to use it.$unreleased"
