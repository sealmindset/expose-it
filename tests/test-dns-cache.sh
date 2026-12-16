#!/usr/bin/env bash
# The local DNS cache (name -> addresses): an answered lookup is kept and reused while younger than the max age, a
# lookup that got no answer is never kept, --fresh reuses nothing, and the cache survives a save and a load. No network.
set -uo pipefail
cd "$(dirname "$0")/.."
t="$(mktemp -d)"; trap 'rm -rf "$t"' EXIT
export EXPOSE_IT_CACHE="$t/cache/dns.json" EXPOSE_IT_CONFIG="$t/cfg.json"
echo '{}' > "$t/cfg.json"
python3 -I - "$PWD/support/scripts" <<'PY'
import datetime, sys
sys.path.insert(0, sys.argv[1])
import dns_read as D

fail = 0
def check(name, cond):
    global fail
    print(("ok   " if cond else "FAIL ") + name)
    fail |= not cond

now = datetime.datetime(2026, 12, 16, 12, 0, tzinfo=datetime.timezone.utc)
bucket = {}
hits, misses = D.cache_split(["a.example.com", "b.example.com"], bucket, 24, now)
check("an empty cache reuses nothing", hits == {} and misses == ["a.example.com", "b.example.com"])

D.cache_store(bucket, {"a.example.com": {"answered": True, "status": "NOERROR", "a": ["203.0.113.1"], "aaaa": [], "cname": []},
                       "b.example.com": {"answered": True, "status": "NXDOMAIN", "a": [], "aaaa": [], "cname": []},
                       "c.example.com": {"answered": False, "error": "timeout"}}, now)
check("answered lookups are kept, NXDOMAIN included", set(bucket) == {"a.example.com", "b.example.com"})
check("a lookup that got no answer is never kept", "c.example.com" not in bucket)

later = now + datetime.timedelta(hours=2)
hits, misses = D.cache_split(["a.example.com", "b.example.com", "c.example.com"], bucket, 24, later)
check("a young entry is reused, with when it was read", hits.get("a.example.com", {}).get("a") == ["203.0.113.1"]
      and hits["a.example.com"].get("cached_at") == now.isoformat(timespec="seconds"))
check("a name never answered is asked", misses == ["c.example.com"])

hits, misses = D.cache_split(["a.example.com"], bucket, 24, now + datetime.timedelta(hours=25))
check("an entry older than the max age is asked again", hits == {} and misses == ["a.example.com"])

hits, misses = D.cache_split(["a.example.com"], bucket, 24, later, fresh=True)
check("--fresh reuses nothing", hits == {} and misses == ["a.example.com"])

D.cache_store(bucket, {"a.example.com": dict(bucket["a.example.com"]["record"], cached_at=now.isoformat())}, later)
check("a reused record keeps its original read time", bucket["a.example.com"]["at"] == now.isoformat(timespec="seconds"))

D.cache_save({"public": bucket})
check("the cache survives a save and a load", D.cache_load().get("public", {}).get("b.example.com", {}).get("record", {}).get("status") == "NXDOMAIN")
check("a missing or broken cache loads as empty", D.cache_load("/nonexistent/dns.json") == {})
sys.exit(fail)
PY
