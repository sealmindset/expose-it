#!/usr/bin/env python3
"""Clear-text credentials, in every run that reads configuration or logs (references/clear-text.md).

  python3 -I cleartext.py ledger <project>   the clear-text set, into data/derived/scope.json, from the run's reads
  python3 -I cleartext.py report <project>   its section in technical.md, its line in briefing.md, its places in appendix.md
  python3 -I cleartext.py check <project>    fail when a saved read, a derived file or a published document holds a value
  python3 -I cleartext.py scrub <project>    classify and redact, in place, reads saved before the rule (1.21.0)

The rule (owner, 2026-12-11): "A credential readable in clear text is a CRITICAL finding whether or not the threat
being hunted calls it out. It is reported as its own finding, never folded into the threat's exposure counts, and
never called critical without proof."

_common.save() runs Scan on every read before it reaches the disk: each value is classified in memory, a credential is
replaced by a marker that keeps its rule, length and entropy band, and what was found is written beside the read
(clear-text/<name>.clear-text.json): object id, element path, rule, length and entropy band. Never the value, a
prefix, a suffix or a hash of it, and nothing of it is printed. Nothing found is used, tested or validated: this module
opens no connection, and reads no log for header values (logging is settled from the logging configuration).
"""
import base64
import collections
import datetime as dt
import glob
import json
import math
import os
import re
import subprocess
import sys

# Pattern rules: a pattern matched at a place the run read. A CONFIRMED finding needs one of these.
PATTERN_RULES = ("pem", "jwt", "key-prefix", "connection-string", "sas", "basic", "bearer", "high-entropy", "logged-header")
# Never critical on their own: the owner confirms (never by trying the value)
OWNER_RULES = ("name-hint", "logged-body", "logged-response-header")
LOGGING = ("logged-header", "logged-body", "logged-response-header")  # a setting set to send values to a log: no value here
RULES = PATTERN_RULES + OWNER_RULES
BANDS = ("low", "medium", "high")
WHAT = {"pem": "a private key block", "jwt": "a signed token (JWT)", "key-prefix": "a key with a known issuer prefix",
        "connection-string": "a key or password in a connection string", "sas": "a shared access signature (sig=)",
        "basic": "a Basic authorization literal", "bearer": "a Bearer token literal",
        "high-entropy": "a high-entropy key (base64 or hex, 32+ characters) in a credential setting",
        "logged-header": "a credential-bearing header logged, unmasked", "name-hint": "a value under a credential name only",
        "logged-body": "request or response bodies logged",
        "logged-response-header": "a response header named for a credential, logged unmasked"}
MARK = "[clear-text: {rule}, {n} chars, {band} entropy; not saved]"
PREFIX_MARK = "[prefix of a credential: not saved]"
MARK_RX = re.compile(r"\[clear-text: [a-z-]+, \d+ chars, [a-z]+ entropy; not saved\]|\[prefix of a credential: not saved\]")
# Reads of configuration; everything else (log tables, network detections) is a log, where only strong patterns count
CONFIG_KINDS = {"arm", "graph", "resource_graph", "auditgithub", "probe", "config", "rest"}
SOURCE = {"arm": "Azure Resource Manager", "graph": "Microsoft Graph", "resource_graph": "Azure Resource Graph",
          "log_analytics": "Log Analytics", "auditgithub": "the code-scanning findings service", "probe": "an access probe",
          "derived": "network detection records", "config": "a configuration read", "rest": "a REST read"}
DAYS = 7

PREFIXES = (r"AKIA[0-9A-Z]{16}", r"ASIA[0-9A-Z]{16}", r"gh[pousr]_[A-Za-z0-9]{36,}", r"github_pat_[A-Za-z0-9_]{60,}",
            r"glpat-[A-Za-z0-9_-]{20,}", r"xox[abposr]-[A-Za-z0-9-]{10,}", r"sk_live_[A-Za-z0-9]{20,}",
            r"rk_live_[A-Za-z0-9]{20,}", r"AIza[0-9A-Za-z_-]{35}", r"sk-ant-[A-Za-z0-9_-]{20,}",
            r"sk-(?:proj-)?[A-Za-z0-9_-]{32,}", r"SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}", r"npm_[A-Za-z0-9]{36}",
            r"pypi-[A-Za-z0-9_-]{50,}", r"dop_v1_[a-f0-9]{64}", r"shpat_[a-fA-F0-9]{32}", r"hf_[A-Za-z0-9]{30,}")
STRONG = (
    ("pem", re.compile(r"(-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----.*?(?:-----END (?:[A-Z0-9]+ )*PRIVATE KEY-----|\Z))", re.S)),
    ("jwt", re.compile(r"(?<![\w-])(eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{16,})")),
    ("key-prefix", re.compile(r"(?<![A-Za-z0-9])(" + "|".join(PREFIXES) + r")(?![A-Za-z0-9])")),
    ("connection-string", re.compile(r"(?i)(?<![\w])(?:AccountKey|SharedAccessKey|Password|Pwd|client_secret)\s*=\s*"
                                     r"(\"[^\"]*\"|'[^']*'|[^;&\s\"'<>]+)")),
    ("sas", re.compile(r"(?i)(?:[?&;\s]|^)sig=([A-Za-z0-9%+/=_-]{16,})")),
    ("basic", re.compile(r"(?i)\bBasic\s+([A-Za-z0-9+/]{8,}={0,2})(?![A-Za-z0-9+/=])")),
    ("bearer", re.compile(r"(?i)\bBearer\s+([A-Za-z0-9._~+/-]{20,}=*)(?![A-Za-z0-9._~+/=-])")),
)
# A reference to a vault or a secret store, or an expression that reads one, is not clear text
REF = re.compile(r"^\s*(?:\{\{|@Microsoft\.KeyVault\(|\$\(|\$\{|#\{|%\w+%|@\(|@\{|\[(?:parameters|variables|reference|"
                 r"listKeys|listSecrets)\(|\{\d*\}\s*$|\{[A-Za-z_][\w.-]*\}\s*$)", re.I)
PLACEHOLDER = re.compile(r"^\s*(?:<[^>]*>|\*+|[xX]{3,}|\.{3,}|-+|_+)\s*$|EXAMPLE|[Ee]xample|[Pp]laceholder|PLACEHOLDER|"
                         r"[Rr]edacted|REDACTED|^\s*your[-_ ]")
GUID = re.compile(r"^\{?[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\}?$")
BOOLS = {"true", "false", "null", "none", "enabled", "disabled", "yes", "no", "on", "off"}
TOKEN = re.compile(r"(?<![A-Za-z0-9+/=_-])([A-Za-z0-9+/_-]{32,}={0,2})(?![A-Za-z0-9+/=_-])")
HEX = re.compile(r"^[0-9a-fA-F]+$")
# Names, normalised (lower case, letters and digits only), by their last word: a credential's name
STRONG_HINT = ("password", "passwd", "pwd", "passphrase", "secret", "apikey", "accesskey", "secretkey", "privatekey",
               "signingkey", "sharedaccesskey", "accountkey", "subscriptionkey", "masterkey", "functionkey", "functionskey",
               "hostkey", "connectionstring", "connstr", "credential", "credentials", "token", "authorization")
WEAK_HINT = ("key", "auth", "sig", "signature", "sas")
NOT_HINT = re.compile(r"public|cert|thumbprint|keyvault|identifier|partition|routing|sortkey|foreign|lookup|cache|idempot|"
                      r"dedup|rowkey|keyboard|hotkey|keyname|keytype|keyid|keysource|keyusage|keysize|tokenurl|tokentype|"
                      r"tokenendpoint|counterkey")
NO_ENTROPY = re.compile(r"hash|sha\d*|md5|thumbprint|etag|checksum|digest|fingerprint|version|nonce|serial|cert|"
                        r"(?:^|[^k])id$|ids$|correlation|trace|request")
NAMEISH = ("name", "displayName", "Name", "key", "Key", "variable", "header", "parameter")
VALUEISH = ("value", "Value")
SLOT_ANCESTORS = {"credentials", "credential", "secrets", "secret", "auth", "authentication", "authorization"}
CRED_HEADER = re.compile(r"(?:authorization|apikey|subscriptionkey|functionskey|authtoken|accesstoken|token|cookie)$")
BEGIN, END = "<!-- clear-text:begin -->", "<!-- clear-text:end -->"


def norm(name):
    return re.sub(r"[^a-z0-9]", "", str(name or "").lower())


def hint_of(name):
    """'strong', 'weak' or None: whether a name says the value under it is a credential."""
    n = norm(name)
    if not n or NOT_HINT.search(n):
        return None
    if n.endswith(STRONG_HINT):
        return "strong"
    if n.endswith(WEAK_HINT):
        return "weak"
    return None


def entropy(s):
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in collections.Counter(s).values()) if n else 0.0


def band(s):
    e = entropy(s)
    return "high" if e >= 4.0 else "medium" if e >= 3.0 else "low"


def urlish(s):
    """A URL or a path, never a key that opens with a slash: base64's alphabet has '/', so one token of 32 or more
    characters is a key's shape, not a path's."""
    t = s.strip()
    if re.match(r"[a-z][a-z0-9+.-]*://", t, re.I) or "/subscriptions/" in t.lower():
        return True
    return t.startswith("/") and not TOKEN.fullmatch(t)


SCHEMED = re.compile(r"(?i)^(?:basic|bearer|sharedaccesssignature|ssws|token|apikey|key|digest|negotiate|ntlm)\s+(.*)$", re.S)


def literal(c):
    """A credential's text that is a value of its own: not a reference, a placeholder or one of our markers. A scheme
    word before a reference (`Bearer {{token}}`, `Basic @(...)`), or references joined by punctuation
    (`{{user}}:{{password}}`), are references too."""
    c = c.strip()
    m = SCHEMED.match(c)
    if m and REF.match(m.group(1)):
        return False
    if REF_SPAN.search(c) and re.fullmatch(r"[\s:;,=/-]*", REF_SPAN.sub("", c)):
        return False
    return (bool(c) and not REF.match(c) and not PLACEHOLDER.search(c) and not MARK_RX.search(c)
            and not c.startswith(("[clear-text", "[prefix of a credential")))


def public_der(tok):
    """A base64 token that is a public certificate or a public key (DER), not a credential. Decoded in memory to tell
    it from a private key (PKCS#1, PKCS#8, PKCS#12 and EC keys open with a version number; an encrypted private key's
    second element is an octet string), never kept."""
    try:
        raw = base64.b64decode(tok + "=" * (-len(tok) % 4), validate=True)
    except ValueError:
        return False

    def tlv(i):
        if i + 2 > len(raw):
            return None
        tag, n, i = raw[i], raw[i + 1], i + 2
        if n & 0x80:
            k = n & 0x7F
            if not 0 < k <= 4 or i + k > len(raw):
                return None
            n, i = int.from_bytes(raw[i:i + k], "big"), i + k
        return (tag, i, i + n) if i + n <= len(raw) else None

    outer = tlv(0)
    if not outer or outer[0] != 0x30 or outer[2] != len(raw):
        return False
    first = tlv(outer[1])
    second = first and first[0] == 0x30 and tlv(first[2])
    # a certificate: SEQUENCE {tbsCertificate, signatureAlgorithm, signature}; a public key: SEQUENCE {algorithm, BIT STRING}
    return bool(second) and second[0] in (0x30, 0x03)


def basic_pair(tok):
    """A Basic literal decodes to user:password (decoded in memory, to tell it from a word; never kept)."""
    try:
        raw = base64.b64decode(tok + "=" * (-len(tok) % 4), validate=True)
    except ValueError:
        return False
    return b":" in raw


def strong(s):
    """[(rule, start, end)]: each strong pattern in the text, the span the credential itself takes."""
    hits = []
    for rule, rx in STRONG:
        for m in rx.finditer(s):
            a, b = m.span(1)
            c = m.group(1)
            if c[:1] in "\"'" and len(c) >= 2 and c[-1:] == c[:1]:
                a, b, c = a + 1, b - 1, c[1:-1]
            if b <= a or not literal(c) or any(x < b and a < y for _, x, y in hits):
                continue
            if rule == "basic" and not basic_pair(c):
                continue
            # a connection string's value is one word: whitespace or a call (`password = extract(...)` in a query, a
            # script's `Password = Get-Secret(...)`) is code that names a password, not one
            if rule == "connection-string" and (re.search(r"[\s()]", c) or s[b:b + 1] == "("):
                continue
            hits.append((rule, a, b))
    return hits


REF_SPAN = re.compile(r"\{\{[^{}]*\}\}|@Microsoft\.KeyVault\([^)]*\)", re.I)


def high_entropy(s):
    """[(start, end)]: base64 or hex tokens of 32+ characters with the spread of a key, not of a word or a path, and
    never inside a reference (`{{Logger-Credentials--<24 hex>}}` names a named value; it is not one)."""
    out = []
    refs = [m.span() for m in REF_SPAN.finditer(s)]
    for m in TOKEN.finditer(s):
        if any(a <= m.start(1) and m.end(1) <= b for a, b in refs):
            continue
        t = m.group(1)
        if MARK_RX.search(s[max(0, m.start() - 20):m.end() + 20]):
            continue
        if public_der(t):
            continue  # a public certificate or public key is published by design
        if HEX.match(t):
            ok = any(c.isdigit() for c in t) and any(c.isalpha() for c in t) and entropy(t) >= 3.0
        elif ("/" in t or "+" in t) and ("-" in t or "_" in t):
            ok = False  # two alphabets: a path or a name, not one key
        else:
            # a digit as well as both cases: a long camelCase name has none. A random key with no digit (about one in
            # 250 of 32 characters, one in 1,700 of 44) is not found by its shape (references/clear-text.md)
            ok = (any(c.isdigit() for c in t) and any(c.isupper() for c in t) and any(c.islower() for c in t)
                  and entropy(t) >= 4.0)
        if ok:
            out.append(m.span(1))
    return out


QPARAM = re.compile(r"[?&;]([A-Za-z][\w.-]*)=([^&;#\s\"'<>]+)")
URL_KEYS = {"code", "key", "apikey", "token", "accesstoken", "authtoken", "subscriptionkey", "clientsecret", "secret",
            "password", "pwd"}


def query_keys(s):
    """[(start, end)]: a key in a URL's query string (`?code=`, `&key=`, `?access_token=`). The parameter's name is the
    place; the value must still have a key's shape. `sig=` is the sas rule's."""
    out = []
    for m in QPARAM.finditer(s):
        n = norm(m.group(1))
        if n == "sig" or not (n in URL_KEYS or hint_of(m.group(1)) == "strong"):
            continue
        out += [(a + m.start(2), b + m.start(2)) for a, b in high_entropy(m.group(2))]
    return out


def hinted(v, strength):
    """A value under a credential's name that may itself be one: the owner confirms it, never we."""
    s = v.strip()
    if not literal(s) or s.lower() in BOOLS or urlish(s) or GUID.match(s) or public_der(s):
        return False
    if strength == "strong":
        return True
    if len(s) < 8 or re.search(r"\s", s) or re.match(r"^[\d.:-]+$", s) or re.match(r"^\d{4}-\d{2}-\d{2}", s):
        return False
    return sum(bool(re.search(p, s)) for p in (r"[a-z]", r"[A-Z]", r"\d", r"[^\w.\-]")) >= 2


def path_str(path):
    out = ""
    for p in path:
        out += f"[{p}]" if isinstance(p, int) else (("." if out else "") + str(p))
    return out


class Scan:
    """Classify every value of a read in memory, and return it with each credential replaced. self.found holds,
    per credential: object id, element path, rule, length and entropy band; never the value."""

    def __init__(self, mode="config"):
        self.mode, self.found, self.objects, self.values = mode, [], set(), 0

    def run(self, x, root=None, prefix=()):
        self.objects.add(root)
        return self.walk(x, list(prefix), None, root, ())

    def walk(self, x, path, key, oid, anc, pair=None):
        if isinstance(x, dict):
            own = x.get("id") if isinstance(x.get("id"), str) and x.get("id") else None
            if own and own != oid:
                oid, path = own, []
                self.objects.add(oid)
            name = next((x[k] for k in NAMEISH if isinstance(x.get(k), str)), None) if any(k in x for k in VALUEISH) else None
            out = {}
            for k, v in x.items():
                sub = path + [k]
                if k == "hint" and "passwordCredentials" in anc and isinstance(v, str) and v:
                    out[k] = PREFIX_MARK  # the first characters of a secret: a prefix is never kept
                elif k in VALUEISH and name is not None:
                    out[k] = self.walk(v, sub, k, oid, anc + (k,), pair=name)
                else:
                    out[k] = self.walk(v, sub, k, oid, anc + (k,))
            if self.mode == "config":
                self.authorization(x, out, path, oid)
                self.logging(x, path, oid, key)
            return out
        if isinstance(x, list):
            return [self.walk(v, path + [i], key, oid, anc, pair) for i, v in enumerate(x)]
        if isinstance(x, str):
            return self.leaf(x, path, key, oid, anc, pair)
        return x

    def slot(self, key, anc, pair):
        """(hint strength or None, whether the value sits where credentials are kept)."""
        h = hint_of(key) if key is not None and not isinstance(key, int) else None
        if pair is not None:
            h = h or hint_of(pair)
        if not h and any(norm(a) in SLOT_ANCESTORS for a in anc[:-1]):
            h = "weak"  # under credentials: a long, mixed value is held for the owner; a scheme or a name is not
        return h, bool(h) or pair is not None

    def leaf(self, s, path, key, oid, anc, pair):
        self.values += 1
        if self.mode == "config" and re.match(r"\s*<[A-Za-z!?]", s) and re.search(r"</?[A-Za-z][\w-]*[\s/>]", s):
            return self.xml(s, path, oid)
        hits = [(r, a, b, None) for r, a, b in strong(s)]
        if self.mode == "config":
            h, slot = self.slot(key, anc, pair)
            skip = bool(key) and bool(NO_ENTROPY.search(norm(key)))
            if slot and not skip and not urlish(s):
                hits += [("high-entropy", a, b, None) for a, b in high_entropy(s)
                         if not any(a < y and x < b for _, x, y, _ in hits)]
            hits += [("high-entropy", a, b, None) for a, b in query_keys(s) if not any(a < y and x < b for _, x, y, _ in hits)]
            if not hits and h and not skip and hinted(s, h):
                hits = [("name-hint", 0, len(s), None)]
        return self.redact(s, hits, path, oid)

    def value_hits(self, text, off, xp, h):
        """The hits in one value of a policy document that sits where a credential is kept."""
        hits = [(r, a + off, b + off, xp) for r, a, b in strong(text)]
        if not urlish(text):
            hits += [("high-entropy", a + off, b + off, xp) for a, b in high_entropy(text)
                     if not any(a + off < y and x < b + off for _, x, y, _ in hits)]
        if not hits and h and hinted(text, h):
            lead = len(text) - len(text.lstrip())
            hits = [("name-hint", off + lead, off + len(text.rstrip()), xp)]
        return hits

    def xml(self, s, path, oid):
        """A policy document (APIM rawxml and the like), read as text: never parsed, so nothing in it is resolved."""
        hits, nth = [], collections.Counter()
        comments = [(m.start(), m.end()) for m in re.finditer(r"<!--.*?-->", s, re.S)]

        def cm(a, xp):
            """An element written inside an XML comment is named as in that comment: the owner finds it there."""
            for k, (x, y) in enumerate(comments, 1):
                if x <= a < y:
                    return (f"comment[{k}]" + (" before <policies>" if "<policies" in s[y:] and "<policies" not in s[:x]
                                               else "")) + (f" > {xp}" if xp else "")
            return xp

        def free(a, b):
            return not any(a < y and x < b for _, x, y, _ in hits)
        for m in re.finditer(r"<(set-header|set-query-parameter)\b([^>]*)>(.*?)</\1\s*>", s, re.S):
            nm = re.search(r"\bname\s*=\s*\"([^\"]*)\"", m.group(2))
            nm = nm.group(1) if nm else ""
            h = hint_of(nm) or ("strong" if CRED_HEADER.search(norm(nm)) else None)
            for j, v in enumerate(re.finditer(r"<value>(.*?)</value>", m.group(3), re.S), 1):
                hits += [x for x in self.value_hits(v.group(1), m.start(3) + v.start(1),
                                                    cm(m.start(), f"{m.group(1)}[@name='{nm}']/value[{j}]"), h)
                         if free(x[1], x[2])]
        for m in re.finditer(r"<([A-Za-z][\w-]*)\b([^<>]*?)/?>", s):
            tag = m.group(1)
            nth[tag] += 1
            for am in re.finditer(r"([\w-]+)\s*=\s*\"([^\"]*)\"", m.group(2)):
                an = am.group(1)
                h = hint_of(an) or ("strong" if an == "body" and tag == "authentication-certificate" else None)
                if tag.startswith("cache-") and an == "key":
                    h = None  # a cache entry's key is its name
                if h:
                    got = self.value_hits(am.group(2), m.start(2) + am.start(2), cm(m.start(), f"{tag}[{nth[tag]}]/@{an}"), h)
                    if tag == "authentication-basic" and an == "password":  # a Basic credential, by the policy's own definition
                        got = [("basic" if r == "name-hint" else r, a, b, xp) for r, a, b, xp in got]
                    hits += [x for x in got if free(x[1], x[2])]
        kth = collections.Counter()
        for m in re.finditer(r"<(key|password|secret|token|client-secret)\b[^>]*>(.*?)</\1\s*>", s, re.S):
            kth[m.group(1)] += 1
            hits += [x for x in self.value_hits(m.group(2), m.start(2), cm(m.start(), f"{m.group(1)}[{kth[m.group(1)]}]"), "strong")
                     if free(x[1], x[2])]
        def where(a):
            """The element a match sits in, named as an owner finds it: a comment is a comment, and a <value> is named
            with the element that holds it (check-header[@name='X']/value), never by the tags written inside a comment."""
            if cm(a, "") != "":
                return cm(a, "")
            pre = re.sub(r"<!--.*?-->", lambda m: " " * len(m.group()), s[:a], flags=re.S)
            tags = re.findall(r"<([A-Za-z][\w-]*)", pre)
            if not tags:
                return "text"
            if tags[-1] == "value":
                own = list(re.finditer(r"<([A-Za-z][\w-]*)\b[^<>]*\bname\s*=\s*\"([^\"]*)\"", pre))
                if own:
                    return f"{own[-1].group(1)}[@name='{own[-1].group(2)}']/value"
            return f"{tags[-1]}[{tags.count(tags[-1])}]"
        for r, a, b in strong(s) + [("high-entropy", a, b) for a, b in query_keys(s)]:
            if free(a, b):
                hits.append((r, a, b, where(a)))
        return self.redact(s, hits, path, oid)

    def redact(self, s, hits, path, oid):
        if not hits:
            return s
        base = path_str(path)
        hits = sorted(hits, key=lambda h: h[1])
        many = collections.Counter((r, xp) for r, _, _, xp in hits)
        seen = collections.Counter()
        for r, a, b, xp in hits:
            seen[r, xp] += 1
            p = base + (f" > {xp}" if xp else "") + (f" ({seen[r, xp]} of {many[r, xp]})" if many[r, xp] > 1 else "")
            self.found.append({"object": oid, "path": p, "rule": r, "length": b - a, "entropy_band": band(s[a:b])})
        for r, a, b, xp in sorted(hits, key=lambda h: -h[1]):
            s = s[:a] + MARK.format(rule=r, n=b - a, band=band(s[a:b])) + s[b:]
        return s

    def authorization(self, x, out, path, oid):
        """{scheme: Basic|Bearer, parameter: <literal>}: the parameter is the credential (an API Management backend)."""
        sch, par = x.get("scheme"), x.get("parameter")
        if not (isinstance(sch, str) and isinstance(par, str)) or sch.lower() not in ("basic", "bearer") or not literal(par):
            return
        tok = par.strip()
        rule = ("basic" if sch.lower() == "basic" and basic_pair(tok) else
                "bearer" if sch.lower() == "bearer" and len(tok) >= 20 else None)
        if not rule or not isinstance(out.get("parameter"), str):
            return
        where = path_str(path + ["parameter"])
        prior = [f for f in self.found if f["object"] == oid and f["path"] == where]
        if prior:  # already replaced under its name or its spread: the scheme makes it the pattern it is
            for f in prior:
                f["rule"] = rule
            out["parameter"] = MARK.format(rule=rule, n=prior[0]["length"], band=prior[0]["entropy_band"])
            return
        self.found.append({"object": oid, "path": where, "rule": rule, "length": len(tok), "entropy_band": band(tok)})
        out["parameter"] = MARK.format(rule=rule, n=len(tok), band=band(tok))

    def logging(self, x, path, oid, key):
        """A logging setting (an API Management diagnostic: frontend and backend, request and response) that writes a
        credential-bearing header unmasked, or bodies, to its store. Settled from the setting: no log is read. One place
        per direction, since a direction's header list is one setting: a request's credential headers are logged-header;
        a response carries a credential only in Set-Cookie, so another credential-named response header is
        logged-response-header, for its owner to confirm."""
        if key not in ("request", "response"):
            return
        heads = x.get("headers") if isinstance(x.get("headers"), list) else []
        dm = x.get("dataMasking") if isinstance(x.get("dataMasking"), dict) else {}
        masked = {norm(m.get("value")) for m in dm.get("headers") or []
                  if isinstance(m, dict) and str(m.get("mode", "")).lower() in ("hide", "mask")}
        cred = sorted({h for h in heads if isinstance(h, str) and CRED_HEADER.search(norm(h)) and norm(h) not in masked},
                      key=str.lower)
        sure = cred if key == "request" else [h for h in cred if norm(h) == "setcookie"]
        for rule, hs in (("logged-header", sure), ("logged-response-header", [h for h in cred if h not in sure])):
            if hs:
                self.found.append({"object": oid, "path": path_str(path + ["headers"]) + f" ({', '.join(hs)})",
                                   "rule": rule, "length": None, "entropy_band": None})
        body = x.get("body") if isinstance(x.get("body"), dict) else {}
        if isinstance(body.get("bytes"), int) and not isinstance(body["bytes"], bool) and body["bytes"] > 0:
            self.found.append({"object": oid, "path": path_str(path + ["body", "bytes"]) + f" ({body['bytes']} bytes)",
                               "rule": "logged-body", "length": None, "entropy_band": None})

    def sidecar(self, outdir, name, kind, run_at, status, keep=None):
        """What was found, beside the read: never a value. keep: an earlier record of the same read, whose findings
        stand (a read scrubbed again has only its markers left to find)."""
        d = os.path.join(outdir, "clear-text")
        os.makedirs(d, exist_ok=True)
        found = list((keep or {}).get("found") or [])
        have = {(f.get("object"), f.get("path"), f.get("rule")) for f in found}
        found += [f for f in self.found if (f["object"], f["path"], f["rule"]) not in have]
        objects = set((keep or {}).get("objects") or []) | {str(o) for o in self.objects if o}
        rec = {"read": f"{name}.json", "kind": kind, "mode": self.mode, "read_at": (keep or {}).get("read_at") or run_at,
               "http_status": status, "values": max(self.values, int((keep or {}).get("values") or 0)),
               "objects": sorted(objects), "found": found}
        with open(os.path.join(d, f"{name}.clear-text.json"), "w", encoding="utf-8") as f:
            json.dump(rec, f, indent=1, ensure_ascii=False)


def mode_of(kind):
    """'config' or 'log', from the kind a read was saved under, as scripts write it: "resource graph" and
    "resource_graph" are one kind, and "arm (reduced: ...)" is an ARM read."""
    k = re.sub(r"\s*\(.*$", "", str(kind or "")).strip().lower().replace(" ", "_")
    return "config" if k in CONFIG_KINDS else "log"


def scan_read(rec):
    """(redacted record, Scan) for a saved read: its result and its request."""
    sc = Scan(mode_of(rec.get("kind")))
    root = rec.get("name")
    out = dict(rec)
    out["result"] = sc.run(rec.get("result"), root=root)
    out["request"] = sc.run(rec.get("request"), root=root, prefix=("request",))
    return out, sc


# ---- the ledger: the clear-text set, from the run's reads ------------------------------------------------------

def ts(s):
    try:
        t = dt.datetime.fromisoformat(str(s).replace("Z", "+00:00"))
    except ValueError:
        return None
    return t if t.tzinfo else t.replace(tzinfo=dt.timezone.utc)


def iso(t):
    return t.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def place_of(obj, source):
    """What kind of thing the object is, with no name in it: the resource type chain of an Azure id."""
    o = str(obj or "")
    provs = re.findall(r"/providers/([^/]+)/", o, re.I)
    m = re.search(r"/providers/[^/]+/([^?#]*)$", o, re.I)
    if not provs or not m:
        return source + " object"
    return f"{provs[-1]}/" + "/".join(m.group(1).split("/")[0::2])


def sidecars(project):
    return sorted(glob.glob(os.path.join(project, "data", "raw", "**", "clear-text", "*.clear-text.json"), recursive=True))


def gather(project):
    """(items, coverage, faults): one item per object, place and rule, from every record beside a saved read."""
    found, covered, cov, bad, times = {}, collections.defaultdict(list), collections.Counter(), [], []
    for p in sidecars(project):
        try:
            sc = json.load(open(p, encoding="utf-8"))
        except (OSError, ValueError):
            bad.append(f"{os.path.relpath(p, project)}: not readable")
            continue
        read = os.path.relpath(os.path.join(os.path.dirname(os.path.dirname(p)), sc.get("read", "")), project)
        at = ts(sc.get("read_at"))
        if not at or not os.path.isfile(os.path.join(project, read)):
            bad.append(f"{os.path.relpath(p, project)}: no read time, or its read {read} is not on disk")
            continue
        if str(sc.get("http_status")) != "200":
            continue  # a read that did not answer classified nothing: it is in the run's failed queries
        times.append(at)
        cov["reads"] += 1
        cov[sc.get("mode", "config") + "_reads"] += 1
        cov["values"] += int(sc.get("values") or 0)
        src = SOURCE.get(sc.get("kind"), f"{sc.get('kind')} read")
        for o in sc.get("objects") or []:
            covered[o].append((at, read, src))
        for f in sc.get("found") or []:
            obj = f.get("object") or sc.get("read")
            found.setdefault((obj, f.get("path"), f.get("rule")), []).append((at, read, src, f))
    items = []
    for n, (k, hits) in enumerate(sorted(found.items(), key=lambda kv: tuple(str(x) for x in kv[0])), 1):
        obj, path, rule = k
        at, read, src, f = max(hits, key=lambda h: h[0])
        last = max(covered.get(obj) or [(at, read, src)], key=lambda c: c[0])
        state = "present" if last[0] <= at else "removed"
        pres = (at, read, src) if state == "present" else last
        items.append({"id": f"{obj}|{path}|{rule}", "label": f"CT-{n:03d}", "kind": "clear-text", "sets": ["clear-text"],
                      "object": obj, "path": path, "place": place_of(obj, src), "rule": rule, "length": f.get("length"),
                      "entropy_band": f.get("entropy_band"),
                      "location": {"source": src, "read": read, "read_at": iso(at), "matched": rule},
                      "present": {"source": pres[2], "read": pres[1], "read_at": iso(pres[0]), "state": state}})
    cov["found"] = len(items)
    cov["by_rule"] = dict(collections.Counter(i["rule"] for i in items))
    if times:
        cov["from"], cov["to"] = iso(min(times)), iso(max(times))
    return items, dict(cov), bad


def ledger(project):
    der = os.path.join(project, "data", "derived")
    sp = os.path.join(der, "scope.json")
    items, cov, bad = gather(project)
    # The organisation's own security testing stays excluded, as before (references/tenant-assessment.md): an item the
    # analyst matched to an identifier the profile records for the tool is kept, NOT IN SCOPE, and counted
    ex = os.path.join(project, "data", "curated", "clear-text-own-tooling.json")
    try:
        own = json.load(open(ex, encoding="utf-8")).get("exclude") or [] if os.path.isfile(ex) else []
    except (OSError, ValueError, AttributeError):
        own, bad = [], bad + ["data/curated/clear-text-own-tooling.json: not readable"]
    for e in own:
        if not (isinstance(e, dict) and e.get("object") and e.get("tool") and e.get("match")):
            bad.append("data/curated/clear-text-own-tooling.json: each exclusion needs object, tool and match (the "
                       "identifier the profile records for the tool)")
            continue
        for i in items:
            if i["object"] == e["object"] and e.get("path") in (None, i["path"]):
                i["own_tooling"] = {"tool": e["tool"], "match": e["match"]}
    if bad:
        print("cleartext ledger: FAILED (references/clear-text.md)\n  " + "\n  ".join(bad))
        return 1
    L = json.load(open(sp, encoding="utf-8")) if os.path.isfile(sp) else None
    if L is None and not cov.get("reads"):
        print("cleartext ledger: no read of this run was classified (no clear-text record beside any saved read)")
        return 0
    if L is None or (L.get("written_by") == "cleartext.py" and cov.get("reads")):
        # no assess script keeps this ledger: its read time is the newest read's, its window the run's reads
        L = dict(L or {"last_seen_days": DAYS, "threat": {}, "sets": {}, "items": []},
                 as_of=cov["to"], window=[cov["from"], cov["to"]], written_by="cleartext.py")
    L["items"] = [i for i in L.get("items") or [] if i.get("kind") != "clear-text"]
    L.setdefault("sets", {}).pop("clear-text", None)
    late = [i for i in items if ts(i["location"]["read_at"]) > ts(L["as_of"])]
    if late:
        print(f"cleartext ledger: FAILED: {len(late)} places were read after the ledger's read time (as_of {L['as_of']}), "
              f"the latest at {max(i['location']['read_at'] for i in late)}. The assess script writes as_of: run it after "
              "the reads, so the run's read time covers them")
        return 1
    if cov.get("reads"):
        L["sets"]["clear-text"] = "credentials readable in clear text, found while hunting"  # scope.md prints it
        L["items"] += items
    os.makedirs(der, exist_ok=True)
    with open(sp, "w", encoding="utf-8") as f:
        json.dump(L, f, indent=1, ensure_ascii=False)
    with open(os.path.join(der, "clear-text.json"), "w", encoding="utf-8") as f:
        json.dump(cov, f, indent=1)
    print(f"cleartext ledger: {cov.get('reads', 0)} reads classified ({cov.get('values', 0)} values); "
          f"{len(items)} places found, into the clear-text set")
    return 0


# ---- the report: technical.md, briefing.md, appendix.md -----------------------------------------------------------

ORDER = ("CONFIRMED", "LISTED, NOT CONFIRMED", "NOT IN SCOPE", "NOT ASSESSED")
SEVERITY = {"CONFIRMED": "CRITICAL", "LISTED, NOT CONFIRMED": "not confirmed", "NOT IN SCOPE": "not in scope",
            "NOT ASSESSED": "needs owner confirmation"}


def rows_of(project):
    der = os.path.join(project, "data", "derived")
    try:
        C = json.load(open(os.path.join(der, "scope-classified.json"), encoding="utf-8"))
        L = json.load(open(os.path.join(der, "scope.json"), encoding="utf-8"))
    except (OSError, ValueError):
        C, L = {}, {}
    items = {i["id"]: i for i in L.get("items") or [] if i.get("kind") == "clear-text"}
    rows = [r for r in C.get("items") or [] if r.get("kind") == "clear-text"]
    try:
        cov = json.load(open(os.path.join(der, "clear-text.json"), encoding="utf-8"))
    except (OSError, ValueError):
        cov = {}
    return rows, items, cov


def cell(x):
    return str("" if x is None else x).replace("|", "/").replace("\n", " ")


def technical(rows, items, cov):
    n = collections.Counter(r["class"] for r in rows)
    out = ["## Clear-text credentials found while hunting", "",
           "A credential readable in clear text is a CRITICAL finding whether or not the threat being hunted calls it out. "
           "It is reported here as its own finding, never folded into the threat's exposure counts, and never called "
           "critical without proof: a pattern rule matched at a place this run read, and a read within "
           f"{DAYS} days still shows it there. A name hint alone needs owner confirmation. Nothing found was used, tested "
           "or validated: whether a credential still works was not tested.", ""]
    if not cov.get("reads"):
        return "\n".join(out + ["This run saved no configuration or log read, so nothing was classified: clear-text "
                                "credentials are not assessed in this run."])
    out += [f"This run classified {cov.get('values', 0)} values in memory, in {cov.get('reads', 0)} saved reads "
            f"({cov.get('config_reads', 0)} of configuration, {cov.get('log_reads', 0)} of logs), from "
            f"{cov.get('from', '')[:10]} to {cov.get('to', '')[:10]}. No value was saved, printed, hashed or kept in part: "
            "each one found was replaced before its read reached the disk.", "",
            f"Credentials readable in clear text: {n['CONFIRMED']} CONFIRMED. Of the other items found, "
            f"{n['LISTED, NOT CONFIRMED']} are listed, not confirmed, {n['NOT IN SCOPE']} are not in scope and "
            f"{n['NOT ASSESSED']} are not assessed (they need owner confirmation).", ""]
    ci = [items.get(r["id"], {}) for r in rows if r["class"] == "CONFIRMED"]
    if ci:
        lg = sum(1 for i in ci if i.get("rule") in LOGGING)
        out += [f"Of the {len(ci)} CONFIRMED, {len(ci) - lg} are stored values and {lg} are logging settings (a setting "
                "set to send a credential-bearing header to a log holds no value itself, and sends one only when a call "
                "carries it; no log was read, so whether one was written is not known). They sit at "
                f"{len({(i.get('object'), i.get('path')) for i in ci})} places: one element of one object is a place, and "
                "each rule matched there is an item.", ""]
    if not rows:
        return "\n".join(out + ["None was found in what this run read. That is not the same as none existing: only what "
                                "this run read was classified."])
    out += ["| Label | Severity | Place | Element | Rule | Length | Entropy | Found | Still there | Class |",
            "|---|---|---|---|---|---|---|---|---|---|"]
    for cls in ORDER:
        for r in sorted((r for r in rows if r["class"] == cls), key=lambda r: r["label"]):
            it = items.get(r["id"], {})
            loc, pr = it.get("location") or {}, it.get("present") or {}
            out.append("| " + " | ".join(cell(x) for x in (
                r["label"], SEVERITY[cls], it.get("place"), it.get("path"), WHAT.get(it.get("rule"), it.get("rule")),
                it.get("length") if it.get("length") is not None else "n/a", it.get("entropy_band") or "n/a",
                f"{loc.get('source', '')}, read {str(loc.get('read_at', ''))[:10]}",
                f"{pr.get('state', 'not read')}, read {str(pr.get('read_at', ''))[:10]}", cls)) + " |")
    out.append("")
    conf = sorted((r for r in rows if r["class"] == "CONFIRMED"), key=lambda r: r["label"])
    if conf:
        out += ["Each CONFIRMED one, at its place:", ""]
        out += [(f"- {r['label']}: {'set to log' if items.get(r['id'], {}).get('rule') in LOGGING else 'readable in clear text at'} "
                 f"{items.get(r['id'], {}).get('place')}, {items.get(r['id'], {}).get('path')}"
                 + ("; what it logs is readable in clear text where the log goes, and the setting holds no value itself"
                    if items.get(r['id'], {}).get('rule') in LOGGING else "")
                 + ("." if items.get(r['id'], {}).get('rule') in LOGGING else "; whether it still works was not tested.")) for r in conf]
        out.append("")
    out += ["What closes each one:", "",
            "- Readable in clear text: replace it at its issuer first, since anyone who could read the place may hold it; "
            "then put the new one in Key Vault (or the platform's secret store) and refer to it there.",
            "- A credential-bearing header logged: remove the header from the logging setting, or mask it; then replace "
            "the credentials that were logged at their issuer.",
            "- Needs owner confirmation: the owner says whether the value is a credential, from its own records, never "
            "by trying it.", "",
            "The object id of each place is in the appendix, by label. The values were never saved, and no document "
            "holds them."]
    return "\n".join(out)


def briefing(rows, cov, items=None):
    n = collections.Counter(r["class"] for r in rows)
    if not cov.get("reads"):
        return None
    if n["CONFIRMED"]:
        it = [(items or {}).get(r["id"], {}) for r in rows if r["class"] == "CONFIRMED"]
        c = n["CONFIRMED"]
        logged = sum(1 for i in it if i.get("rule") in LOGGING)
        places = len({(i.get("object"), i.get("path")) for i in it}) if items else c
        s = (f"**Passwords and keys readable in clear text:** {c} critical {'finding' if c == 1 else 'findings'} of passwords "
             "and keys readable in clear text, from what this run read. Of them, " + ", and ".join(x for x in (
                 f"{c - logged} {'is a value' if c - logged == 1 else 'are values'} stored as plain text rather than locked in "
                 "a secrets vault" if c - logged else "",
                 f"{logged} {'is a logging setting' if logged == 1 else 'are logging settings'} set to write one into a log as "
                 "plain text whenever a call carries one (the setting holds no value, and no log was read, so whether one was "
                 "written is not known)" if logged else "") if x) + ". "
             + (f"They sit at {places} places{' (some places hold more than one)' if places < c else ''}, and a credential "
                "copied to several places counts once for each. " if c > 1 else "")
             + "Each is a critical finding of its own, separate from this threat. Nobody tried them to see whether they "
             "still work.")
    else:
        s = ("**Passwords and keys readable in clear text:** none was found in what this run read. That is not the same "
             "as none existing: only what this run read was checked.")
    if n["NOT ASSESSED"]:
        s += (f" {n['NOT ASSESSED']} more {'item needs' if n['NOT ASSESSED'] == 1 else 'items need'} their owner to confirm "
              "whether a credential is there (a value under a password or key name, or a logging setting that records "
              "message contents or a credential-named reply header): they are not assessed.")
    return "\n".join([BEGIN, s + " The technical companion lists each one under \"Clear-text credentials found while "
                      "hunting\".", END])


def appendix(rows, items):
    out = ["## Clear-text credentials: where each one is", "",
           "By label, the object id and the element that holds it. This appendix deliberately leaves out the values: "
           "they were never saved, so no file of the run holds them.", ""]
    if not rows:
        return "\n".join(out + ["None was found in what this run read."])
    out += ["| Label | Class | Object id | Element | Rule |", "|---|---|---|---|---|"]
    for r in sorted(rows, key=lambda r: r["label"]):
        it = items.get(r["id"], {})
        out.append("| " + " | ".join(cell(x) for x in (r["label"], r["class"], it.get("object"), it.get("path"), it.get("rule"))) + " |")
    return "\n".join(out)


def wrap(*parts):
    return "\n".join([BEGIN] + ["\n\n".join(parts), END])


def put(path, block, heading=None):
    """Write the block between the markers; with none, at the end of the section under heading, else of the file."""
    text = open(path, encoding="utf-8").read() if os.path.isfile(path) else ""
    if BEGIN in text and END in text:
        a, b = text.index(BEGIN), text.index(END) + len(END)
        text = text[:a] + block + text[b:]
    elif heading:
        m = re.search(r"^(?:#+\s*|\*\*)" + heading + r".*$", text, re.I | re.M)
        nxt = re.search(r"^#+\s", text[m.end():], re.M) if m else None
        at = m.end() + nxt.start() if nxt else len(text)
        text = (text[:at].rstrip("\n") + "\n\n" + block + "\n\n" + text[at:].lstrip("\n")).rstrip("\n") + "\n"
    else:
        text = text.rstrip("\n") + "\n\n" + block + "\n"
    with open(path, "w", encoding="utf-8") as f:
        f.write(text)
    return True


def report(project):
    rows, items, cov = rows_of(project)
    if not cov and not rows:
        print("cleartext report: no read of this run was classified; nothing written")
        return 0
    tech, brief, app = (os.path.join(project, f) for f in ("technical.md", "briefing.md", "appendix.md"))
    if os.path.isfile(tech):
        put(tech, wrap(technical(rows, items, cov)))
        blocks = (appendix(rows, items),)
    else:  # a threat model or a network detection search on its own: no companion, so the section goes with its places
        blocks = (technical(rows, items, cov), appendix(rows, items)) if rows else ()
    if os.path.isfile(brief):
        line = briefing(rows, cov, items)
        if line:
            put(brief, line, heading=r"(?:\d+\.\s*)?should you be concerned")
    if blocks and (os.path.isfile(app) or rows):
        if not os.path.isfile(app):
            with open(app, "w", encoding="utf-8") as f:
                f.write("# Appendix\n")
        put(app, wrap(*blocks))
    n = collections.Counter(r["class"] for r in rows)
    print(f"cleartext report: {n['CONFIRMED']} readable in clear text (CONFIRMED), {n['NOT ASSESSED']} need owner "
          f"confirmation, of {len(rows)} places; written into technical.md, briefing.md and appendix.md")
    return 0


# ---- the check: no value in any file of the run ----------------------------------------------------------------

DOCS = ("briefing", "technical", "appendix", "ir", "ir-brief", "threat-model", "threats-and-verdicts", "leverage-and-coverage",
        "what-the-model-revealed", "leverage-appendix", "tpra", "vendor-questions", "conditions", "test-plan", "dm", "CSIRT",
        "ndr", "ndr-brief", "scope")


def saved_reads(project):
    for p in sorted(glob.glob(os.path.join(project, "data", "raw", "**", "*.json"), recursive=True)):
        if f"{os.sep}clear-text{os.sep}" in p:
            continue
        try:
            rec = json.load(open(p, encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if isinstance(rec, dict) and "result" in rec and ("run_at" in rec or "http_status" in rec):
            yield p, rec


def check(project):
    hits = []
    for p, rec in saved_reads(project):
        _, sc = scan_read(rec)
        hits += [f"{os.path.relpath(p, project)}: {f['path']}: {f['rule']}, {f['length']} chars" for f in sc.found
                 if f.get("length") is not None]  # a logging setting holds no value: nothing of it can be in the read
    for p in sorted(glob.glob(os.path.join(project, "data", "raw", "**", "clear-text", "*.json"), recursive=True)) + \
            sorted(glob.glob(os.path.join(project, "data", "derived", "**", "*.json"), recursive=True)):
        try:
            obj = json.load(open(p, encoding="utf-8"))
        except (OSError, ValueError):
            continue
        sc = Scan("log")
        sc.run(obj)
        hits += [f"{os.path.relpath(p, project)}: {f['path']}: {f['rule']}, {f['length']} chars" for f in sc.found]
    for d in [f"{x}.md" for x in DOCS] + [os.path.join("dist", "openvex.json")]:
        p = os.path.join(project, d)
        if not os.path.isfile(p):
            continue
        with open(p, encoding="utf-8") as f:
            for i, line in enumerate(f, 1):
                hits += [f"{d}:{i}: {r}, {b - a} chars" for r, a, b in strong(line)]
    if hits:
        print("cleartext check: FAILED: a credential value is in a file of the run (references/clear-text.md). Never the "
              "value here: where it is, its rule and its length. Run cleartext.py scrub on the reads, and rewrite what "
              "copied it:\n  " + "\n  ".join(hits))
        return 1
    print("cleartext check passed: no saved read, derived file or published document holds a credential value")
    return 0


def scrub(project):
    """Reads saved before 1.21.0: classify each in memory, replace each credential in place, write its record."""
    n_files = n_found = 0
    tracked = []
    for p, rec in saved_reads(project):
        side = os.path.join(os.path.dirname(p), "clear-text", os.path.basename(p)[:-5] + ".clear-text.json")
        out, sc = scan_read(rec)
        if out != rec:
            with open(p, "w", encoding="utf-8") as f:
                json.dump(out, f, indent=1, ensure_ascii=False)
            n_files += 1
            n_found += len(sc.found)
            rel = os.path.relpath(p, project)
            r = subprocess.run(["git", "-C", project, "ls-files", "--error-unmatch", rel], capture_output=True, text=True)
            if r.returncode == 0:
                tracked.append(rel)
        if out != rec or not os.path.isfile(side):
            try:
                keep = json.load(open(side, encoding="utf-8")) if os.path.isfile(side) else None
            except (OSError, ValueError):
                keep = None
            sc.sidecar(os.path.dirname(p), os.path.basename(p)[:-5], rec.get("kind"), rec.get("run_at"), rec.get("http_status"), keep)
    print(f"cleartext scrub: {n_found} values replaced in {n_files} saved reads; each read's record written beside it")
    if tracked:
        print(f"  {len(tracked)} of them are in this project's git history as they were before: earlier commits still hold "
              "the values. Tell the owner; rewriting history is theirs to decide.")
    return 0


def main(argv):
    if len(argv) != 3 or argv[1] not in ("ledger", "report", "check", "scrub"):
        print(__doc__)
        return 2
    return {"ledger": ledger, "report": report, "check": check, "scrub": scrub}[argv[1]](argv[2])


if __name__ == "__main__":
    sys.exit(main(sys.argv))
