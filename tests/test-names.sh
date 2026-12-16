#!/usr/bin/env bash
# names.py: bed1 and bed001 are different names; ranges expand as asked; bad input writes nothing; the zone's names
# join only inside the asked range.
set -uo pipefail
cd "$(dirname "$0")/.."
S=support/scripts
t="$(mktemp -d)"; trap 'rm -rf "$t"' EXIT
fail=0
check() { local name="$1"; shift; if "$@"; then echo "ok   $name"; else echo "FAIL $name"; fail=1; fi; }
count() { python3 -I -c "import json,sys; print(len(json.load(open(sys.argv[1]+'/data/curated/names.json'))['names']))" "$1"; }
has() { python3 -I -c "import json,sys; n={x['name'] for x in json.load(open(sys.argv[1]+'/data/curated/names.json'))['names']}; sys.exit(0 if sys.argv[2] in n else 1)" "$1" "$2"; }

python3 -I $S/names.py expand "$t/a" 'bed{1..999}.comfort.com' >/dev/null
check "bed{1..999} makes 1,098 names (unpadded + 3-digit)" [ "$(count "$t/a")" = 1098 ]
check "bed1 and bed001 are both there" bash -c "$(declare -f has); has '$t/a' bed1.comfort.com && has '$t/a' bed001.comfort.com"
check "bed100 is there once (padding changes nothing above 99)" bash -c "$(declare -f has); has '$t/a' bed100.comfort.com"
python3 -I $S/names.py expand "$t/b" --pad all 'bed{1..999}.comfort.com' >/dev/null
check "--pad all makes 1,107 names" [ "$(count "$t/b")" = 1107 ]
python3 -I $S/names.py expand "$t/c" --pad none 'bed{001..999}.comfort.com' extra.comfort.com >/dev/null
check "--pad none with {001..999} plus one name makes 1,000" [ "$(count "$t/c")" = 1000 ]
printf 'a.example.com\n# a comment\nb.example.com, c.example.com\n' > "$t/list.txt"
python3 -I $S/names.py expand "$t/d" "@$t/list.txt" >/dev/null
check "a file of names, with a comment and commas, makes 3" [ "$(count "$t/d")" = 3 ]
check "a bad name is refused" bash -c "! python3 -I $S/names.py expand '$t/e' 'bad_name.com' 2>/dev/null"
check "a refused run writes nothing" [ ! -f "$t/e/data/curated/names.json" ]
check "a backwards range is refused" bash -c "! python3 -I $S/names.py expand '$t/f' 'bed{9..1}.x.com' 2>/dev/null"

# zone names: inside the range join (tagged), outside are counted, other domains are ignored
python3 -I $S/names.py expand "$t/z" 'bed{1..20}.comfort.com' >/dev/null
mkdir -p "$t/z/data/raw/easm-20990101T000000Z"
cat > "$t/z/data/raw/easm-20990101T000000Z/easm_zone_bed.json" <<'EOF'
{"name": "easm_zone_bed", "kind": "easm", "request": {}, "run_at": "", "http_status": 200,
 "result": ["bed7.comfort.com", "bed2p1.comfort.com", "bed250.comfort.com", "bed3.sleepnumber.com", "bed05.comfort.com"]}
EOF
python3 -I $S/names.py add-zone "$t/z" >/dev/null
check "zone: bed2p1 (inside the range) joins" bash -c "$(declare -f has); has '$t/z' bed2p1.comfort.com"
check "zone: bed05 (2-digit padding, inside) joins" bash -c "$(declare -f has); has '$t/z' bed05.comfort.com"
check "zone: bed250 (outside the range) does not" bash -c "$(declare -f has); ! has '$t/z' bed250.comfort.com"
check "zone: another domain does not" bash -c "$(declare -f has); ! has '$t/z' bed3.sleepnumber.com"
check "zone: names outside the range are recorded" \
  python3 -I -c "import json,sys; d=json.load(open(sys.argv[1]+'/data/curated/names.json')); sys.exit(0 if d['zone_outside_range']==['bed250.comfort.com'] else 1)" "$t/z"
check "zone: a pattern name the zone also holds keeps both sources" \
  python3 -I -c "import json,sys; d={x['name']:x for x in json.load(open(sys.argv[1]+'/data/curated/names.json'))['names']}; sys.exit(0 if d['bed7.comfort.com']['sources']==['pattern','zone (Defender EASM)'] else 1)" "$t/z"
# several domains: a list in braces makes one spec per item; commas inside braces belong to the list
python3 -I $S/names.py expand "$t/m" 'bed{1..999}.{comfort,selectcomfort,sleepnumber}.com' >/dev/null
check "bed{1..999}.{comfort,selectcomfort,sleepnumber}.com makes 3 x 1,098 = 3,294 names" [ "$(count "$t/m")" = 3294 ]
check "each domain gets its own pattern" \
  python3 -I -c "import json,sys; d=json.load(open(sys.argv[1]+'/data/curated/names.json')); sys.exit(0 if [p['domain'] for p in d['patterns']]==['comfort.com','selectcomfort.com','sleepnumber.com'] else 1)" "$t/m"
check "bed42.sleepnumber.com and bed001.selectcomfort.com are there" \
  bash -c "$(declare -f has); has '$t/m' bed42.sleepnumber.com && has '$t/m' bed001.selectcomfort.com"
python3 -I $S/names.py expand "$t/m2" 'x.example.com, bed{1..3}.{a,b}.example.com y.example.com' >/dev/null
check "commas outside braces still split; inside they make a list (1 + 6 + 1 = 8)" [ "$(count "$t/m2")" = 8 ]
check "the asked specs are kept as written" \
  python3 -I -c "import json,sys; d=json.load(open(sys.argv[1]+'/data/curated/names.json')); sys.exit(0 if d['asked']==['x.example.com','bed{1..3}.{a,b}.example.com','y.example.com'] else 1)" "$t/m2"
printf 'bed{1..2}.{a,b}.example.com # two domains\n' > "$t/m3.txt"
python3 -I $S/names.py expand "$t/m3" "@$t/m3.txt" >/dev/null
check "a list in braces works in a file too (4)" [ "$(count "$t/m3")" = 4 ]
check "an unclosed brace is refused" bash -c "! python3 -I $S/names.py expand '$t/m4' 'bed{1..3}.{a,b.example.com' 2>/dev/null"
check "an empty item in a list is refused" bash -c "! python3 -I $S/names.py expand '$t/m5' 'bed{1..3}.{a,}.example.com' 2>/dev/null"
check "a refused list writes nothing" [ ! -f "$t/m5/data/curated/names.json" ]
python3 -I $S/names.py expand "$t/zm" 'bed{1..20}.{comfort,sleepnumber}.com' >/dev/null
mkdir -p "$t/zm/data/raw/easm-20990101T000000Z"
cp "$t/z/data/raw/easm-20990101T000000Z/easm_zone_bed.json" "$t/zm/data/raw/easm-20990101T000000Z/"
python3 -I $S/names.py add-zone "$t/zm" >/dev/null
check "zone: with sleepnumber.com asked too, bed3.sleepnumber.com is in (pattern + zone)" \
  python3 -I -c "import json,sys; d={x['name']:x for x in json.load(open(sys.argv[1]+'/data/curated/names.json'))['names']}; sys.exit(0 if d['bed3.sleepnumber.com']['sources']==['pattern','zone (Defender EASM)'] else 1)" "$t/zm"
exit $fail
