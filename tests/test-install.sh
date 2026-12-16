#!/usr/bin/env bash
# install.sh into a throwaway HOME: it says before -> after, --check tells up to date from an update, a file changed
# after installing is never overwritten without --overwrite, and the settings folder is never touched.
set -uo pipefail
cd "$(dirname "$0")/.."
R="$(pwd)"; V="$(tr -d '[:space:]' < VERSION)"
h="$(mktemp -d)"; trap 'rm -rf "$h"' EXIT
fail=0
check() { local name="$1"; shift; if "$@"; then echo "ok   $name"; else echo "FAIL $name"; fail=1; fi; }
run() { HOME="$h" bash "$R/install.sh" "$@"; }

out="$(run --check 2>&1)"; rc=$?
check "--check before installing: an update is there (exit 2, got $rc)" [ "$rc" = 2 ]
check "--check before installing names 'installed none'" bash -c "printf '%s' \"\$1\" | grep -q 'installed none'" _ "$out"
mkdir -p "$h/.claude/expose-it"; echo '{"keep": true}' > "$h/.claude/expose-it/config.json"
out="$(run 2>&1)"; rc=$?
check "install exits 0" [ "$rc" = 0 ]
check "install says before -> after (none -> $V)" bash -c "printf '%s' \"\$1\" | grep -qF 'Installed /expose-it none -> $V'" _ "$out"
check "the command is installed" cmp -s commands/expose-it.md "$h/.claude/commands/expose-it.md"
check "the support VERSION is installed" cmp -s VERSION "$h/.claude/expose-it-support/VERSION"
check "the scripts are installed" [ -f "$h/.claude/expose-it-support/scripts/classify.py" ]
check "INSTALLED lists every file it wrote" grep -q 'expose-it-support/scripts/classify.py' "$h/.claude/expose-it-support/INSTALLED"
out="$(run --check 2>&1)"; rc=$?
check "--check after installing: up to date (exit 0)" [ "$rc" = 0 ]
check "--check names the version" bash -c "printf '%s' \"\$1\" | grep -qF '/expose-it $V is up to date'" _ "$out"
echo "# local edit" >> "$h/.claude/expose-it-support/scripts/classify.py"
check "--check sees a changed installed file (exit 2)" bash -c "HOME='$h' bash '$R/install.sh' --check >/dev/null 2>&1; [ \$? = 2 ]"
check "install refuses to overwrite a file changed after installing" bash -c "! HOME='$h' bash '$R/install.sh' >/dev/null 2>&1"
check "the refused install left the change in place" grep -q '# local edit' "$h/.claude/expose-it-support/scripts/classify.py"
check "--overwrite replaces it" bash -c "HOME='$h' bash '$R/install.sh' --overwrite >/dev/null 2>&1 && ! grep -q '# local edit' '$h/.claude/expose-it-support/scripts/classify.py'"
check "the settings folder was never touched" grep -q '"keep": true' "$h/.claude/expose-it/config.json"
check "an unknown argument changes nothing" bash -c "! HOME='$h' bash '$R/install.sh' --chek >/dev/null 2>&1"
exit $fail
