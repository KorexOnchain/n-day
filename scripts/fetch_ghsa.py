#!/usr/bin/env python3
"""
Pull recent GitHub Security Advisories (GHSA) from GET /advisories.

Honest limits, measured against the live API:
  - The `page` parameter does nothing: pages 1, 2 and 3 return the identical 100
    records. The only working cursor is `published=START..END`, so this walks the
    window one day at a time. (The previous version looped on `page` and silently
    re-read the same 100 advisories, inflating every count.)
  - The API's own `keyword` parameter is also IGNORED. You get the newest advisories
    of every kind and must filter client-side (--keyword below is client-side).
  - `ecosystem=` is not a valid query param (422). `affects=ecosystem:npm` is
    accepted but returned nothing useful.
  - WordPress plugin advisories exist here only as `type: unreviewed` third-party
    imports (~3% of the firehose) and carry NO package metadata --
    `vulnerabilities[]` is empty, so there is no first_patched_version and no code
    diff to read. What they DO give you is the plugin slug, embedded in the
    patchstack/wpscan/trac reference URL, plus a CVSS vector and CWE. That slug is
    the join key fetch_wordpress.py needs, so this leg is still worth running --
    for identity, not for diffs.
  This leg is therefore strong for npm/PyPI/Composer/Maven packages (real patched
  version + commit refs) and weak for WordPress. For WordPress use fetch_nvd.py
  plus fetch_wordpress.py.

GITHUB_TOKEN is optional but raises the limit from 60 to 5000 req/hr.

Usage:
    python3 fetch_ghsa.py --keyword wordpress --days 90 --out leads_ghsa.json
    python3 fetch_ghsa.py --affects lodash --days 120
    python3 fetch_ghsa.py --match "for WordPress" --pages 20
"""
import argparse
import json
import re
import sys
import urllib.parse
from datetime import datetime, timedelta, timezone

import common

API_URL = "https://api.github.com/advisories"
PER_PAGE = 100

# "A flaw has been found in X up to 1.0.6. This vulnerability affects the function
#  saveGeneratedImages of the file packages/server/whatever.js"
RE_FUNC_FILE = re.compile(
    r"(?:affects|impacts|affected(?:\s+by)?(?:\s+this)?(?:\s+issue)?\s+is|is)\s+(?:an\s+unknown\s+)?"
    r"function\s+(\w+)\\?s?\s+of\s+the\s+file\s+([^\s.,;]+)", re.IGNORECASE)
RE_FILE = re.compile(r"\b(?:the\s+)?file\s+/?([\w./\-]+\.\w{2,6})\b", re.IGNORECASE)
RE_FUNC = re.compile(r"\bfunction\s+([A-Za-z_]\w{2,})\s*(?:\(|of)", re.IGNORECASE)
RE_GH_REPO = re.compile(r"github\.com/([A-Za-z0-9_.\-]+)/([A-Za-z0-9_.\-]+)")
NON_REPO_SEGMENTS = {"advisories", "security", "issues", "commit", "pull", "compare",
                     "releases", "blob", "tree", "gist", "orgs", "users", "topics"}


def _repo_hint(adv):
    scl = (adv.get("source_code_location") or "").strip()
    if scl:
        m = RE_GH_REPO.search(scl)
        if m and m.group(1) not in NON_REPO_SEGMENTS:
            return f"{m.group(1)}/{m.group(2)}"
    for url in common.ref_urls(adv, keys=("references",)):
        m = RE_GH_REPO.search(url)
        if m and m.group(1) not in NON_REPO_SEGMENTS and m.group(2) not in NON_REPO_SEGMENTS:
            return f"{m.group(1)}/{m.group(2)}"
    return None


def _affected_code(adv):
    text = (adv.get("description") or "") + " " + (adv.get("summary") or "")
    functions, files = [], []
    for m in RE_FUNC_FILE.finditer(text):
        functions.append(m.group(1))
        files.append(m.group(2))
    for m in RE_FILE.finditer(text):
        files.append(m.group(1))
    for m in RE_FUNC.finditer(text):
        functions.append(m.group(1))
    return sorted(set(functions))[:10], sorted(set(files))[:10]


def _query(token, affects, reviewed_only, published_expr):
    params = f"?published={urllib.parse.quote(published_expr)}&per_page={PER_PAGE}&sort=published&direction=desc"
    if affects:
        params += "&affects=" + urllib.parse.quote(affects, safe="")
    if reviewed_only:
        params += "&is_reviewed=true"
    headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return API_URL + params, headers


def _iso(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_iso(text):
    return datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def _fetch_expr(expr, token, affects, reviewed_only, throttle, stats):
    url, headers = _query(token, affects, reviewed_only, expr)
    throttle.wait()
    batch = common.get_json(url, headers=headers)
    stats["requests"] += 1
    return batch


def fetch_window(lo, hi, token, affects, reviewed_only, throttle, stats,
                 depth=0, max_depth=3):
    """Fetch one published range, splitting it in half whenever it saturates the cap.

    /advisories ignores `page` but honours timestamped ranges, and a busy day returns
    exactly PER_PAGE records with the oldest ones silently cut. Measured against the live
    API: one calendar day returned 100 while its four sub-windows unioned to 165 distinct
    advisories. So a full page is not 'this many', it is 'I stopped counting' -- and for a
    daily run that is the difference between a quiet day and a missing day.
    """
    batch = _fetch_expr(f"{_iso(lo)}..{_iso(hi)}", token, affects, reviewed_only, throttle, stats)
    if len(batch) >= PER_PAGE:
        if (hi - lo) < timedelta(minutes=1) or depth >= max_depth:
            stats["still_truncated"].append(f"{_iso(lo)}..{_iso(hi)}")
            return batch
        mid = lo + (hi - lo) / 2
        stats["splits"] += 1
        return batch + fetch_window(lo, mid, token, affects, reviewed_only, throttle,
                                    stats, depth + 1, max_depth) \
            + fetch_window(mid, hi, token, affects, reviewed_only, throttle,
                           stats, depth + 1, max_depth)
    return batch


def fetch_advisories(days, token, affects=None, max_requests=45, reviewed_only=False,
                     max_depth=3):
    """Walk the window one day at a time, splitting any day that overflows."""
    today = datetime.now(timezone.utc)
    throttle = common.Throttle(0.25 if token else 1.0)
    stats = {"requests": 0, "splits": 0, "still_truncated": []}
    results, seen = [], set()

    for back in range(max_requests):
        day = (today - timedelta(days=back)).date()
        if (today.date() - day).days > days:
            break
        lo = datetime.combine(day, datetime.min.time()).replace(tzinfo=timezone.utc)
        hi = lo + timedelta(hours=23, minutes=59, seconds=59)
        try:
            batch = fetch_window(lo, hi, token, affects, reviewed_only, throttle, stats,
                                 max_depth=max_depth)
        except common.HttpError as e:
            if e.kind == "unauthorized":
                print(f"! GitHub rejected the token ({e.status}); check GITHUB_TOKEN.", file=sys.stderr)
            elif e.kind == "rate_limited":
                print(f"! GitHub rate limited ({e.status}); keeping what we have.", file=sys.stderr)
            else:
                print(f"! GitHub error on {day}: {e}", file=sys.stderr)
            break
        for adv in batch:
            key = adv.get("ghsa_id") or adv.get("url")
            if key in seen:
                continue
            seen.add(key)
            results.append(adv)
        if not batch and back > 3:
            break
    if stats["splits"]:
        print(f"[*] {stats['splits']} saturated window(s) were split to get under the "
              f"100-record cap ({stats['requests']} requests total).")
    if stats["still_truncated"]:
        print(f"! {len(stats['still_truncated'])} window(s) still hit the cap after splitting "
              f"as far as {stats['still_truncated'][0]!r} -- that slice is genuinely "
              "incomplete; raise --max-depth or narrow the range.", file=sys.stderr)
    return results


def _affected_product(adv, slug):
    """Vendor/product named in the prose: 'This issue affects eRoom: from n/a through 1.7.1'."""
    text = adv.get("description") or ""
    m = re.search(r"(?:issue|vulnerability)?\s*affects\s+([^:：]{2,60})[:：]?\s*(?:from|in|up\s+to|$)",
                  text, re.IGNORECASE)
    if m:
        return m.group(1).strip()
    m = re.search(r"vulnerability in (.{2,60}?)\s+(?:[a-z0-9\-]{3,})\s+(?:allows|is vulnerable)",
                  adv.get("summary") or "", re.IGNORECASE)
    if m:
        return m.group(1).strip()
    return slug


def _cwe_ids(adv):
    out = []
    for entry in adv.get("cwes") or []:
        if isinstance(entry, dict) and entry.get("cwe_id"):
            out.append(entry["cwe_id"])
        elif isinstance(entry, str):
            out.append(entry)
    for cid in adv.get("cwe_ids") or []:
        if cid not in out:
            out.append(cid)
    return sorted(set(out))


def normalize(adv):
    """Keep the fields triage/analyze_patch need.

    Previously this threw away `first_patched_version` (the actual patch evidence) and
    kept only /commit/ or /pull/ links, which matched nothing for WordPress imports --
    0 of 15 leads ever survived triage.
    """
    packages, patched_versions, vulnerable_ranges = [], [], []
    for v in adv.get("vulnerabilities") or []:
        pkg = v.get("package") or {}
        if pkg.get("name"):
            packages.append({"name": pkg["name"], "ecosystem": pkg.get("ecosystem")})
        if v.get("first_patched_version"):
            patched_versions.append({"package": pkg.get("name"), "ecosystem": pkg.get("ecosystem"),
                                     "patched_version": v["first_patched_version"]})
        if v.get("vulnerable_version_range"):
            vulnerable_ranges.append(v["vulnerable_version_range"])

    references = common.ref_urls(adv, keys=("references",))
    cvss = adv.get("cvss") or {}
    functions, files = _affected_code(adv)
    prose = " ".join(filter(None, [adv.get("summary"), adv.get("description")]))
    lead_stub = {"references": references, "summary": adv.get("summary")}
    slug = common.extract_wp_slug(lead_stub)

    return {
        "id": common.str_id(adv.get("ghsa_id")),
        "cve_id": common.str_id(adv.get("cve_id")),
        "summary": adv.get("summary"),
        "description": adv.get("description"),
        "published": adv.get("published_at"),
        "lastModified": adv.get("updated_at"),
        "severity": adv.get("severity"),
        "cvss_score": cvss.get("score"),
        "cvss_vector": cvss.get("vector_string"),
        "cwes": _cwe_ids(adv),
        "product_slugs": sorted({p["name"] for p in packages if p["name"]}),
        "ecosystems": sorted({p["ecosystem"] for p in packages if p.get("ecosystem")}),
        "wp_plugin_slug": slug,
        "affected_product": _affected_product(adv, slug),
        "version_range": common.parse_version_range(prose),
        "repo_hint": _repo_hint(adv),
        "ghsa_type": adv.get("type"),
        "github_reviewed_at": adv.get("github_reviewed_at"),
        "affected_functions": functions,
        "affected_files": files,
        "patched_versions": patched_versions,
        "vulnerable_version_range": vulnerable_ranges,
        "references": references,
        "patch_links": [r for r in references
                        if common.classify_reference(r)[1] in ("strong", "moderate")],
        "html_url": adv.get("html_url"),
        "withdrawn": bool(adv.get("withdrawn_at")),
        "source": "ghsa",
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--keyword", default="", help="client-side substring filter (API's own keyword param is ignored)")
    ap.add_argument("--match", default="", help="client-side regex, e.g. --match 'for WordPress'")
    ap.add_argument("--affects", default="", help="server-side affects filter: package name or 'ecosystem:npm'")
    ap.add_argument("--days", type=int, default=90)
    ap.add_argument("--since-last-run", dest="since_last_run", action="store_true",
                    help="size --days from state/leads.jsonl's last timestamp instead of "
                         "re-pulling a fixed window every day")
    ap.add_argument("--max-requests", dest="max_requests", type=int, default=None,
                    help="day-windows to walk, newest first (default: one per --days)")
    ap.add_argument("--pages", dest="max_requests", type=int,
                    help="deprecated alias for --max-requests")
    ap.add_argument("--max-depth", type=int, default=3, dest="max_depth",
                    help="how far to split a saturated day (3 = down to ~3-hour windows; "
                         "each +1 doubles the requests for that day)")
    ap.add_argument("--reviewed-only", action="store_true", help="drop unreviewed third-party imports")
    ap.add_argument("--out", default="leads_ghsa.json")
    args = ap.parse_args()

    loaded = common.load_env()
    token = common.env("GITHUB_TOKEN")
    if not token:
        print("* No GITHUB_TOKEN; unauthenticated limit is 60 req/hr.", file=sys.stderr)

    if args.since_last_run:
        spanned = common.days_since_last_run()
        if not spanned:
            print("* --since-last-run: no prior run in state/leads.jsonl, using the full "
                  f"--days {args.days} window.")
        else:
            days, real_gap = spanned
            args.days = days
            if real_gap > days:
                print(f"! the gap since the last run is {real_gap}d but the walk is capped at "
                      f"{days}d -- advisories from the un-covered window are simply absent, "
                      "not searched-and-not-found. Re-run with a wider --days to backfill.")
            print(f"[*] --since-last-run: walking {days}d of published windows.")

    max_requests = args.max_requests or args.days
    raw = fetch_advisories(args.days, token, args.affects or None, max_requests,
                           args.reviewed_only, args.max_depth)

    match_re = re.compile(args.match, re.IGNORECASE) if args.match else None
    leads = []
    for adv in raw:
        blob = json.dumps(adv).lower()
        if args.keyword and args.keyword.lower() not in blob:
            continue
        if match_re and not match_re.search((adv.get("summary") or "") + "\n" + (adv.get("description") or "")):
            continue
        leads.append(normalize(adv))

    kept = len(leads)
    leads, merge = common.merge_corpus(leads, args.out)
    if merge["unreadable"] or merge["write_failed"]:
        print(f"! {args.out} was NOT updated: "
              f"{merge['unreadable'] or merge['write_failed']}. The corpus on disk still holds "
              f"{merge['carried']} carried lead(s) from before this window and this window's "
              f"{kept} record(s) are unsaved -- fix the path or permissions and re-run.",
              file=sys.stderr)
        raise SystemExit(2)

    with_patch = sum(1 for a in leads if common.patch_evidence(a)["any"])
    strong = sum(1 for a in leads if common.patch_evidence(a)["strong"])
    with_ver = sum(1 for a in leads if a["patched_versions"])
    with_repo = sum(1 for a in leads if a["repo_hint"])
    with_slug = sum(1 for a in leads if a["wp_plugin_slug"])
    print(f"Scanned {len(raw)} unique advisories in the window, kept {kept}, "
          f"corpus now {len(leads)} -> {args.out}")
    print(common.merge_report(merge))
    print(f"  patch evidence: {with_patch} (strong/diffable: {strong}) | "
          f"first_patched_version: {with_ver} | repo_hint: {with_repo} | wp slug: {with_slug}")
    if leads and not strong:
        print("* None of these have a diffable patch (commit or WP code line). enrich via "
              "fetch_wordpress.py using the slugs, and expect analyze_patch.py to refuse -- "
              "that is correct, not a bug.", file=sys.stderr)
    if raw and not args.keyword and not args.match:
        print("* No client-side filter applied -- this is the raw firehose, all ecosystems.",
              file=sys.stderr)
    if leads and with_patch == 0:
        print("! Nothing has patch evidence: triage will drop all of it. Inspect the reference "
              "classifier in common.py before trusting any ranking.", file=sys.stderr)
    if loaded:
        print(f"  (loaded {len(loaded)} .env vars: {', '.join(loaded)})")


if __name__ == "__main__":
    main()
