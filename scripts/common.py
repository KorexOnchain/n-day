#!/usr/bin/env python3
"""Shared helpers for the n-day recon pipeline. Stdlib only.

Two things every script inherits from here:
  - typed HTTP failures, so "confirmed zero" is never confused with "lookup failed"
  - an outbound host allowlist, so no script in this repo can touch an arbitrary target
"""
import csv
import hashlib
import http.client
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request


ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CACHE_DIR = os.path.join(ROOT, ".cache")
STATE_DIR = os.path.join(ROOT, "state")
VARIANTS_DIR = os.path.join(ROOT, "variants")
UA = "n-day-vuln-research-skill/1.0 (passive recon lead generation)"

# The only hosts any script here may contact. Adding to this list is a deliberate act;
# a live target's host must never appear in it.
ALLOWED_HOSTS = frozenset({
    "api.github.com",
    "raw.githubusercontent.com",
    "services.nvd.nist.gov",
    "api.wordpress.org",
    "downloads.wordpress.org",
    "www.cisa.gov",
    "cisa.gov",
    "api.shodan.io",
    "search.censys.io",
    "api.hackerone.com",
})

SUMMARY_WIDTH = 240


def now_utc():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def load_env(path=None):
    """Populate os.environ from .env. Never overrides an already-exported var.

    Values are never echoed -- only the names of vars that were loaded.
    """
    path = path or os.path.join(ROOT, ".env")
    loaded = []
    if not os.path.exists(path):
        return loaded
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            key = key.strip()
            value = value.strip().strip('"').strip("'")
            if key and key not in os.environ:
                os.environ[key] = value
                loaded.append(key)
    return loaded


def env(name, default=""):
    load_env()
    return os.environ.get(name, default)


class HttpError(Exception):
    """kind is one of: rate_limited, unauthorized, not_found, network, other."""

    def __init__(self, kind, message, status=None, retry_after=None):
        super().__init__(f"[{kind}] {message}")
        self.kind = kind
        self.message = message
        self.status = status
        self.retry_after = retry_after
        self.retryable = kind in ("rate_limited", "network")


RATE_LIMIT_HINTS = ("rate limit", "lookups remaining", "too many requests",
                    "quota", "throttl")
RE_SECRET_IN_BODY = re.compile(r"(?i)\b(key|token|secret|password|authorization)\b"
                               r"\s*[:=]\s*[^\s,;]+")


def redact_secrets(text):
    """Strip k=v shaped secrets from text we are about to print."""
    return RE_SECRET_IN_BODY.sub(lambda m: m.group(1) + "=<redacted>", text or "")


def classify_status(code, headers=None, body=""):
    """Classify an HTTP failure. `body` matters because Shodan reports an exhausted quota as
    a bare 403 with "Rate limit exceeded" in the text and no Retry-After header, which would
    otherwise read exactly like a mistyped key.
    """
    if code in (429, 503):
        return "rate_limited"
    if code == 403:
        h = headers or {}
        low = (body or "").lower()
        if (h.get("Retry-After") or h.get("x-ratelimit-remaining") in ("0", 0)
                or any(hint in low for hint in RATE_LIMIT_HINTS)):
            return "rate_limited"
        return "unauthorized"
    if code in (401, 400):
        return "unauthorized" if code == 401 else "other"
    if code == 404:
        return "not_found"
    if code == 422:
        return "other"
    return "other"


def assert_allowed_host(url):
    host = urllib.parse.urlparse(url).hostname or ""
    if host not in ALLOWED_HOSTS:
        raise HttpError(
            "other",
            f"refusing to contact '{host}' -- not in ALLOWED_HOSTS. This tool is passive: "
            f"it may not reach arbitrary internet hosts. See references/scope-gate.md.",
        )
    return host


def get(url, headers=None, timeout=30, retries=3, backoff=2.0):
    """Fetch bytes from an allowlisted host. Raises HttpError with a typed kind.

    Large responses (the nuclei tree is ~4 MB) do occasionally arrive truncated,
    so IncompleteRead/RemoteDisconnected are treated as retryable network faults
    rather than crashing the run.
    """
    assert_allowed_host(url)
    merged = {"User-Agent": UA, "Accept-Encoding": "identity"}
    merged.update(headers or {})
    last = HttpError("network", "no attempt made")
    for attempt in range(retries):
        req = urllib.request.Request(url, headers=merged)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return resp.read()
        except urllib.error.HTTPError as e:
            hdrs = {k.lower(): v for k, v in (e.headers.items() if e.headers else [])}
            try:
                body = e.read(512).decode("utf-8", "replace")
            except (OSError, http.client.HTTPException):
                body = ""
            kind = classify_status(e.code, hdrs, body)
            # The body is what separates "quota spent" from "key wrong" when the status is a
            # bare 403. The URL stays trimmed to its path so a ?key= never reaches a console
            # or a report, and the excerpt is redacted in case the API echoed the request.
            hint = redact_secrets(" ".join(body.split()))[:120]
            err = HttpError(kind, f"{e.code} {e.reason} for {url.split('?')[0]}"
                                  + (f" -- {hint}" if hint else ""),
                             status=e.code, retry_after=hdrs.get("retry-after"))
            if not err.retryable or attempt == retries - 1:
                raise err
            last = err
        except http.client.HTTPException as e:
            # IncompleteRead, RemoteDisconnected, BadStatusLine -- all transport-level.
            last = HttpError("network", f"{type(e).__name__} on {url.split('?')[0]}: {e}")
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            last = HttpError("network", f"{type(e).__name__}: {e} for {url.split('?')[0]}")
        if attempt < retries - 1:
            delay = last.retry_after if (last.retry_after and last.retry_after.isdigit()) else backoff ** attempt
            time.sleep(min(float(delay), 60.0))
    raise last


def get_json(url, headers=None, **kw):
    raw = get(url, headers=headers, **kw)
    try:
        return json.loads(raw.decode("utf-8", "replace"))
    except ValueError as e:
        raise HttpError("other", f"response was not JSON: {e}") from e


class Throttle:
    """Minimum spacing between requests to one endpoint."""

    def __init__(self, min_interval):
        self.min_interval = max(0.0, float(min_interval))
        self._last = 0.0

    def wait(self):
        if self.min_interval <= 0:
            return
        delta = time.time() - self._last
        if delta < self.min_interval:
            time.sleep(self.min_interval - delta)
        self._last = time.time()


def cache_path(name):
    os.makedirs(CACHE_DIR, exist_ok=True)
    return os.path.join(CACHE_DIR, hashlib.sha1(name.encode()).hexdigest()[:20])


def cached_fetch(name, url, ttl, headers=None, force=False, **kw):
    """Return (bytes, fresh). Serves stale cache on failure instead of raising."""
    path = cache_path(name)
    now = time.time()
    if not force and os.path.exists(path) and (now - os.path.getmtime(path)) < ttl:
        with open(path, "rb") as f:
            return f.read(), True
    try:
        raw = get(url, headers=headers, **kw)
    except HttpError as e:
        if os.path.exists(path):
            log_event("!", f"{name}: fetch failed ({e.kind}); using stale cache")
            with open(path, "rb") as f:
                return f.read(), False
        raise
    tmp = path + ".tmp"
    with open(tmp, "wb") as f:
        f.write(raw)
    os.replace(tmp, path)
    return raw, True


def log_event(kind, message, stream=None):
    """bountyforge convention: [+] ok, [!] warn, [*] info."""
    print(f"[{kind}] {message}", file=stream or sys.stdout)


def truncate(text, width=SUMMARY_WIDTH):
    text = re.sub(r"\s+", " ", text or "").strip()
    if len(text) <= width:
        return text
    cut = text[:width]
    tail = cut.rsplit(" ", 1)[0] if " " in cut[-30:] else cut
    return tail.rstrip(",;:-") + " ..."


# ---------------------------------------------------------------- versions

VERSION_RE = re.compile(r"\d+(?:\.\d+){1,3}")


def version_key(value):
    parts = re.split(r"[.\-+]", str(value or "").strip())
    out = []
    for p in parts:
        if p.isdigit():
            out.append((0, int(p), ""))
        elif p:
            out.append((1, 0, p))
    return tuple(out)


def is_version(text):
    return bool(text and VERSION_RE.fullmatch(str(text).strip()))


VERSION_PATTERNS = (
    r"all\s+versions\s+(?:up\s+to|through)[^0-9]{0,24}(\d+(?:\.\d+){1,3})",
    r"up\s+to\s*(?:,?\s*(?:and\s+)?including)?\s*(\d+(?:\.\d+){1,3})",
    r"\b(?:through|prior to|older than|before|up\s+to(?:\s+and\s+including)?|<=)\s*(\d+(?:\.\d+){1,3})",
)


def parse_advisory_versions(summary):
    """WordPress advisories say 'in all versions up to, and including, 3.6.5.4'."""
    text = summary or ""
    for pattern in VERSION_PATTERNS:
        m = re.search(pattern, text, re.IGNORECASE)
        if m:
            return m.group(1)
    return None


# ---------------------------------------------------------------- patch evidence

RE_COMMIT = re.compile(r"/(commit|compare|pull)(?:/|$)|\.diff$|\.patch$", re.IGNORECASE)
RE_WP_CODE = re.compile(
    r"plugins\.trac\.wordpress\.org/browser/|plugins\.svn\.wordpress\.org|"
    r"github\.com/[^/]+/[^/]+/(?:tree|blob)/",
    re.IGNORECASE,
)
# Describes the vulnerability and names the slug + affected version, but is not a code diff.
RE_WP_ADVISORY = re.compile(
    r"patchstack\.com/database/wordpress/|wpscan\.com/(?:wordpress-(?:plugins|vulnerabilities)|vulnerability)/|"
    r"wordfence\.com/threat-intel/vulnerabilities/|wpvulndb\.com/|factorblog\.com/",
    re.IGNORECASE,
)
RE_RELEASE = re.compile(r"/(?:releases?/tag|readme\.txt$|changelog)", re.IGNORECASE)
RE_ADVISORY = re.compile(r"/advisories/|threat-intel/vulnerabilities/|nvd\.nist\.gov|cisa\.gov", re.IGNORECASE)

# Slug lives in the reference URL far more often than in the summary.
RE_WP_SLUG = re.compile(
    r"(?:patchstack\.com/database/wordpress/(?:plugin|theme)/|wpscan\.com/wordpress-plugins/|"
    r"plugins\.(?:trac|svn)\.wordpress\.org/(?:browser/)?(?:tags/[^/]+/)?)([a-z0-9][a-z0-9\-]{2,})",
    re.IGNORECASE,
)


def classify_reference(url):
    """-> (kind, strength) where strength is strong | moderate | weak.

    'strong' exposes the actual fix (commit, PR, or a code line in the WP SVN/trac),
    so analyze_patch can diff it. 'moderate' names the plugin + affected version but
    no diff. 'weak' is a pointer to a database record.
    """
    if not url:
        return ("none", "weak")
    if RE_COMMIT.search(url):
        return ("commit", "strong")
    if RE_WP_CODE.search(url):
        return ("wp_code", "strong")
    if RE_RELEASE.search(url):
        return ("release", "strong")
    if RE_WP_ADVISORY.search(url):
        return ("wp_advisory", "moderate")
    if RE_ADVISORY.search(url):
        return ("advisory", "weak")
    return ("other", "weak")


# "The Blaze Demo Importer WordPress plugin before 1.0.17 does ..." -- names the
# software and the affected version even when the reference is only a database UUID.
RE_WP_NAMED = re.compile(
    r"\b(?:WordPress|WooCommerce)\b[^.]{0,80}?\b(?:plugin|theme)\b|"
    r"\b(?:plugin|theme)\s+for\s+WordPress\b",
    re.IGNORECASE,
)


def ref_urls(lead_or_adv, keys=("references", "patch_links")):
    """Reference URLs as plain strings, from either shape the sources use.

    GHSA's REST endpoint returns ["https://…"], NVD returns [{"url": "https://…"}], and the
    same two functions below have to read both. A dict reaching re.search() is a TypeError
    and a dict reaching a set is "unhashable" -- both crash the funnel on valid data.
    """
    out = []
    for key in keys:
        for item in (lead_or_adv.get(key) or []):
            url = item.get("url") if isinstance(item, dict) else item
            if isinstance(url, str) and url.strip():
                out.append(url.strip())
    return out


def patch_evidence(lead, min_strength="moderate"):
    """Everything that lets us read the root cause: classified refs plus patched version numbers.

    The old gate required a URL containing '/commit/', which matched nothing for WordPress
    (0/15 GHSA leads) and 1086/1113 NVD leads. Advisory pages that name the slug and the
    affected version are enough to start, so they now qualify at 'moderate'.
    """
    rank = {"weak": 0, "moderate": 1, "strong": 2}
    floor = rank.get(min_strength, 1)
    found, seen = [], set()
    for url in ref_urls(lead):
        kind, strength = classify_reference(url)
        if kind == "none" or url in seen:
            continue
        seen.add(url)
        found.append({"url": url, "kind": kind, "strength": strength})
    for entry in (lead.get("patched_versions") or []):
        if isinstance(entry, dict) and entry.get("patched_version"):
            found.append({"url": None, "kind": "patched_version", "strength": "strong",
                          "package": entry.get("package"), "value": entry["patched_version"]})

    vr = lead.get("version_range") or {}
    through = vr.get("through") if isinstance(vr, dict) else None
    names_software = bool(lead.get("wp_plugin_slug")) or bool(RE_WP_NAMED.search(lead.get("summary") or ""))
    if names_software and (through or lead.get("patched_versions")):
        found.append({"url": None, "kind": "wp_named", "strength": "moderate", "value": through})

    usable = [e for e in found if rank[e["strength"]] >= floor]
    return {"items": found, "strong": [e for e in found if e["strength"] == "strong"],
            "usable": usable, "any": bool(usable),
            "best": max((rank[e["strength"]] for e in found), default=-1)}


def strongest_patch_link(lead):
    ev = patch_evidence(lead)
    for want in ("commit", "wp_code", "release", "patched_version", "wp_advisory"):
        for item in ev["items"]:
            if item["kind"] == want:
                return item
    return ev["items"][0] if ev["items"] else None


def extract_wp_slug(lead_or_adv):
    """Plugin/theme slug from a reference URL, then from the GHSA summary phrasing."""
    text = " ".join(ref_urls(lead_or_adv))
    m = RE_WP_SLUG.search(text)
    if m:
        return m.group(1).lower()
    # "Missing Authorization vulnerability in DigitalME eRoom eroom-zoom-meetings-webinar allows"
    summary = lead_or_adv.get("summary") or ""
    m = re.search(r"vulnerability in .{0,60}?\s([a-z0-9]+(?:-[a-z0-9]+){1,6})\s+(?:allows|is vulnerable)",
                  summary, re.IGNORECASE)
    if m:
        return m.group(1).lower()
    # "The <Name> ... plugin for WordPress" -- slug needs the name, caller can resolve it
    for slug_field in ("wp_plugin_slug", "product_slugs"):
        value = lead_or_adv.get(slug_field)
        if isinstance(value, list) and value:
            return str(value[0]).lower()
        if isinstance(value, str) and value:
            return value.lower()
    return None


def parse_version_range(text):
    """'from n/a through 1.7.1', 'up to and including 3.6.5.4', '< 2.1.4'."""
    text = text or ""
    m = re.search(r"from\s+([\w.]+)\s+through\s+(\d+(?:\.\d+){1,3})", text, re.IGNORECASE)
    if m:
        return {"from": None if m.group(1).lower() == "n/a" else m.group(1), "through": m.group(2)}
    last = parse_advisory_versions(text)
    return {"from": None, "through": last} if last else None


# ---------------------------------------------------------------- CVSS vector

def parse_cvss_vector(vector):
    """'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' -> dict of metric -> value."""
    out = {}
    for part in str(vector or "").split("/"):
        if ":" in part:
            k, v = part.split(":", 1)
            out[k.upper()] = v
    return out


# ---------------------------------------------------------------- input


def read_leads(path):
    """(list of lead dicts, why_not) from a JSON file -- never a silent zero.

    Three scripts need this and each invented its own shape rules, which is how a
    dict-shaped or corrupted input got reported as "0 leads": indistinguishable from a
    genuinely quiet day. 'Could not read' and 'found none' are different facts and have to
    travel differently. Returns ([], reason) on anything it cannot turn into a lead list.
    """
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
    except OSError as exc:
        return [], f"cannot open: {type(exc).__name__}: {exc}"
    except ValueError as exc:
        return [], f"not valid JSON: {exc}"
    if isinstance(data, dict):
        for key in ("results", "leads", "items"):
            if isinstance(data.get(key), list):
                data = data[key]
                break
        else:
            return [], ("top level is a JSON object with no lead list under results/leads/"
                        "items -- a raw API dump; normalize it with fetch_ghsa.py or "
                        "fetch_nvd.py first")
    if not isinstance(data, list):
        return [], f"top level is {type(data).__name__}, not a list of leads"
    keep = [row for row in data if isinstance(row, dict)]
    if len(keep) != len(data):
        return keep, f"skipped {len(data) - len(keep)} row(s) that were not objects"
    return keep, None


# ---------------------------------------------------------------- output


def project_lead(lead, fields):
    row = {}
    for name, width in fields:
        value = lead.get(name)
        if width:
            value = truncate(str(value if value is not None else ""), width)
        row[name] = value
    return row


def write_jsonl_append(rows, path=None):
    """Append-only history; consumers read last-line-wins per id."""
    path = path or os.path.join(STATE_DIR, "leads.jsonl")
    os.makedirs(os.path.dirname(path), exist_ok=True)
    ts = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    with open(path, "a", encoding="utf-8") as f:
        for row in rows:
            f.write(json.dumps({**row, "_ts": ts}, ensure_ascii=False) + "\n")
    return path, len(rows)


def recency(lead):
    """Comparable UTC timestamp for "which of these two records is newer", or None.

    GHSA emits '...Z', NVD emits '...277' fractional and no zone; both are UTC and both
    are ISO to the second, so truncating to the second parses either and none-of-the-
    above beats a wrong guess about the zone.
    """
    from datetime import datetime
    for field in ("lastModified", "published", "updated_at", "_ts"):
        ts = lead.get(field)
        if not isinstance(ts, str):
            continue
        try:
            return datetime.strptime(ts[:19], "%Y-%m-%dT%H:%M:%S")
        except ValueError:
            continue
    return None


def str_id(value):
    """A lead/advisory id as a string, '' when absent or unusable.

    Everything downstream of a corpus assumes a string id -- .upper(), set membership, dict
    keys -- and a feed that returned a list/dict id would raise mid-run, after the fetch
    work is already paid for. Normalizing at ingest keeps non-strings out of the corpora.
    """
    if not value or isinstance(value, (list, dict)):
        return ""
    return str(value)


def merge_corpus(new_rows, path):
    """Union this fetch into the corpus already at `path`; newest record wins per id.

    An incremental fetch (--since-last-run) returns one window, not the corpus. Writing it
    straight over --out would shrink days of accumulated leads down to today's slice, and
    triage would then score only the slice. Merging is what makes the daily loop additive.

    Nothing is dropped: a lead that fell out of the window is still a lead, and how long it
    has sat unpatched is the signal being measured, so staleness is reported, never pruned.

    Counters: added (id the corpus did not have), updated (id whose stored record actually
    changed), unchanged (identical re-pull), superseded (stored record was newer than the
    one fetched, so it stayed), carried (id the corpus had that this window did not cover).

    Returns (rows, stats). If a prior file exists but cannot be parsed it is moved aside
    before anything is written; if it cannot be moved aside either, nothing is written and
    stats["unreadable"] is set -- a corrupt corpus must never be silently replaced.
    """
    from datetime import datetime
    epoch = datetime.min
    stats = {"in_window": len(new_rows), "added": 0, "updated": 0, "unchanged": 0,
             "superseded": 0, "carried": 0, "idless": 0, "unreadable": None,
             "write_failed": None, "oldest": None, "newest": None}

    prior = []
    if os.path.exists(path):
        try:
            with open(path, encoding="utf-8") as f:
                blob = json.load(f)
            if isinstance(blob, dict):
                blob = blob.get("results") or blob.get("leads") or []
            if not isinstance(blob, list):
                raise ValueError(f"top level is {type(blob).__name__}, not a list of leads")
            prior = [r for r in blob if isinstance(r, dict)]
        except (ValueError, OSError) as exc:
            side = f"{path}.unparseable-" + time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
            try:
                os.replace(path, side)
                stats["unreadable"] = f"{exc} -- previous file moved aside to {side}"
            except OSError as move_exc:
                stats["unreadable"] = (f"{exc} -- previous file left untouched "
                                       f"({path} not overwritten: {move_exc})")
                return [], stats

    best, prior_order = {}, []
    for row in prior:
        ident = str_id(row.get("id"))
        if not ident:
            stats["idless"] += 1
            continue
        stored = best.get(ident)
        if stored is None or (recency(row) or epoch) >= (recency(stored) or epoch):
            best[ident] = row
        if ident not in prior_order:
            prior_order.append(ident)

    window_ids, orphan_rows = [], []
    for row in new_rows:
        ident = str_id(row.get("id"))
        if not ident:
            stats["idless"] += 1
            orphan_rows.append(row)
            continue
        stored = best.get(ident)
        if stored is None:
            stats["added"] += 1
        elif stored == row:
            stats["unchanged"] += 1
        elif (recency(row) or epoch) >= (recency(stored) or epoch):
            stats["updated"] += 1
        else:
            stats["superseded"] += 1
            row = stored
        best[ident] = row
        if ident not in window_ids:
            window_ids.append(ident)
    stats["carried"] = len(prior_order) - sum(1 for i in window_ids if i in prior_order)

    stamps = [recency(r) for r in best.values() if recency(r)]
    if stamps:
        stats["oldest"], stats["newest"] = min(stamps).isoformat(), max(stamps).isoformat()

    outside = [i for i in prior_order if i not in set(window_ids)]
    rows = [best[i] for i in window_ids] + [best[i] for i in outside] + orphan_rows
    try:
        os.makedirs(os.path.dirname(os.path.abspath(path)) or ".", exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            json.dump(rows, f, indent=2)
    except OSError as exc:
        # Readable but not writable (read-only mount, another user's file). The corpus on
        # disk is still the old one, which is the safe outcome; say plainly that nothing
        # was saved instead of dying in a traceback after all the fetch work.
        stats["write_failed"] = f"{type(exc).__name__}: {exc}"
        return rows, stats
    return rows, stats


def merge_report(stats):
    """One line saying what a corpus merge did, in terms a researcher can act on."""
    parts = [f"+{stats['added']} new", f"{stats['updated']} changed",
             f"{stats['unchanged']} identical re-pull",
             f"{stats['carried']} carried from before this window"]
    if stats.get("superseded"):
        parts.insert(2, f"{stats['superseded']} kept (corpus record was newer)")
    if stats.get("idless"):
        parts.append(f"{stats['idless']} rows with no id (cannot be deduped)")
    span = (f" | spans {str(stats['oldest'])[:10]} .. {str(stats['newest'])[:10]}"
            if stats.get("oldest") else "")
    return "  merge: " + ", ".join(parts) + span


def ledger_index(path=None):
    """{id: {first_seen, last_seen, times}} read from the append-only ledger.

    This is the run memory: the ledger already records one timestamp per append, so
    'have I seen this CVE before, and when' needs no second state file that could
    disagree with the first. Returns empty dict when no ledger exists (first ever run).
    """
    path = path or os.path.join(STATE_DIR, "leads.jsonl")
    index = {}
    if not os.path.exists(path):
        return index
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                row = json.loads(line)
            except ValueError:
                continue
            if not isinstance(row, dict):
                continue  # a bare string/number/array parses fine but is not a ledger entry
            ident = str_id(row.get("id"))
            if not ident:
                continue
            ts = row.get("_ts")
            if not isinstance(ts, str):
                ts = ""  # comparing an int against an ISO string would raise mid-scan
            entry = index.setdefault(ident, {"first_seen": ts, "last_seen": ts, "times": 0})
            if ts:
                if not entry["first_seen"] or ts < entry["first_seen"]:
                    entry["first_seen"] = ts
                if ts > entry["last_seen"]:
                    entry["last_seen"] = ts
            entry["times"] += 1
    return index


def last_run_utc(index=None):
    """Most recent _ts anywhere in the ledger, or None if this is the first run."""
    seen = [v["last_seen"] for v in (index if index is not None else ledger_index()).values()
            if v.get("last_seen")]
    return max(seen) if seen else None


def days_since_last_run(ceiling=120):
    """Day-window that covers everything published since the last run, +1 for overlap.

    Returns None on a first-ever run, so callers keep their explicit default instead of
    silently fetching one day of data. Clamped: a laptop asleep for a month must not turn
    into 400 GitHub day-windows, and a gap you did not cover is better admitted than
    papered over -- say so out loud rather than pretending the window was continuous.
    """
    from datetime import datetime, timezone
    ts = last_run_utc()
    if not ts:
        return None
    try:
        then = datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        return None
    days = int((datetime.now(timezone.utc) - then).total_seconds() // 86400) + 1
    return max(1, min(days, ceiling)), days


def write_csv(rows, path):
    if not rows:
        with open(path, "w", encoding="utf-8") as f:
            f.write("")
        return path
    cols = list(rows[0].keys())
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=cols)
        writer.writeheader()
        for row in rows:
            writer.writerow({c: row.get(c) for c in cols})
    return path


def write_markdown_table(rows, path, title, note=None):
    lines = [f"# {title}", ""]
    if note:
        lines += [note, ""]
    if not rows:
        lines += ["_No leads survived the patch-evidence gate._", ""]
    else:
        cols = list(rows[0].keys())
        lines += ["| " + " | ".join(cols) + " |", "|" + "---|" * len(cols)]
        for row in rows:
            cells = [str(row.get(c, "")).replace("|", "\\|").replace("\n", " ") for c in cols]
            lines.append("| " + " | ".join(cells) + " |")
        lines.append("")
    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))
    return path


# ---------------------------------------------------------------- passive guard

IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
HOST_RE = re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63})\b", re.IGNORECASE)
# ccTLD/gTLD set for the strict host test below. Deliberately not exhaustive: it only
# has to catch 'someone pasted a website', and stay clear of ordinary code identifiers
# and engine syntax, so no dictionary-word gTLDs (app, dev, shop, ...) are included.
COMMON_TLDS = {
    "com", "net", "org", "edu", "gov", "mil", "int", "io", "co", "us", "uk", "ca", "au", "nz",
    "ie", "de", "fr", "es", "it", "nl", "be", "ch", "at", "se", "no", "dk", "fi", "pl", "cz",
    "pt", "gr", "hu", "ro", "bg", "hr", "si", "sk", "lt", "lv", "ee", "is", "ru", "ua", "by",
    "kz", "tr", "il", "in", "pk", "bd", "lk", "np", "id", "my", "sg", "th", "vn", "ph", "kr",
    "jp", "cn", "hk", "tw", "mn", "za", "ng", "ke", "eg", "ma", "tz", "gh", "br", "mx", "ar",
    "cl", "pe", "ve", "ec", "uy", "py", "bo", "gt", "cu", "do", "cr", "pa", "eu", "tv", "me",
    "info", "biz", "name", "pro", "asia", "aero", "mobi", "travel", "xxx", "onion",
}


def find_target_like(value):
    """Return the host/IP a string names, or None.

    This is the passive guard: query strings for scan engines are fine
    ('/wp-content/plugins/slug/'), but a string that names an actual machine is a
    target, and targets only exist after the scope gate. Deliberately narrow --
    only an IP, a URL with a non-allowlisted host, or a domain ending in a real
    TLD counts. Search syntax ('services.http.response.body', 'wp-json/h5p/v1')
    and file names ('readme.txt') must not trip it, or the tool becomes unusable.
    """
    text = str(value or "")
    if not text:
        return None
    m = IP_RE.search(text)
    if m and not m.group().startswith(("127.", "0.")):
        return m.group()
    if "://" in text:
        netloc = urllib.parse.urlparse(text).netloc
        if netloc and netloc not in ALLOWED_HOSTS and "." in netloc:
            return netloc
    for host in HOST_RE.findall(text):
        if host.lower() in ALLOWED_HOSTS:
            continue
        if host.lower().rsplit(".", 1)[-1] in COMMON_TLDS:
            return host
    return None


def assert_not_target(value, arg_name):
    host = find_target_like(value)
    if host:
        log_event("!", f"refusing '{arg_name}={value}': looks like a specific host ({host}).")
        print(
            "\nThis tool does not accept individual targets. A named host/IP is a target,\n"
            "and a target only exists once references/scope-gate.md has been completed in\n"
            "writing for a specific bounty program. Population-level query strings are fine;\n"
            "naming someone's site here is not.\n",
            file=sys.stderr,
        )
        raise SystemExit(2)
