#!/usr/bin/env python3
"""
Pull CVEs from the NVD API 2.0 by keyword, CPE, or recency of *analysis*.

An NVD API key is optional but raises the rate limit substantially (5 req/30s ->
50 req/30s). Get one free at https://nvd.nist.gov/developers/request-an-api-key

Two windows matter for n-day hunting:
  --published     CVEs whose advisory is new  (the conventional n-day)
  --last-modified CVEs re-analysed recently, whose original patch can be years
                  old -- old software nobody updated, newly documented. Often
                  the quieter half of the market.

Usage:
    python3 fetch_nvd.py --keyword "wordpress plugin" --days 90 --out leads_nvd.json
    python3 fetch_nvd.py --last-modified --days 14 --keyword wordpress --out leads_recent.json
    python3 fetch_nvd.py --vendor crocoblock --product jetformbuilder --days 365
"""
import argparse
import json
import sys
import urllib.parse
from datetime import datetime, timedelta, timezone

import common

API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
PAGE_SIZE = 500


def _ts(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%S.000")


def fetch_cves(keyword, days, api_key, window="published", cpe=None, max_records=4000):
    end = datetime.now(timezone.utc)
    start = end - timedelta(days=days)
    params_base = {"resultsPerPage": PAGE_SIZE}
    if window == "published":
        params_base.update({"pubStartDate": _ts(start), "pubEndDate": _ts(end)})
    else:
        params_base.update({"lastModStartDate": _ts(start), "lastModEndDate": _ts(end)})
    if keyword:
        params_base["keywordSearch"] = keyword
    if cpe:
        params_base["cpeCriteria"] = cpe

    throttle = common.Throttle(1.0 if api_key else 6.0)
    headers = {"apiKey": api_key} if api_key else {}
    results, start_index, failures = [], 0, 0
    while start_index < max_records:
        params = dict(params_base, startIndex=start_index)
        url = API_URL + "?" + urllib.parse.urlencode(params)
        throttle.wait()
        try:
            data = common.get_json(url, headers=headers, timeout=45, retries=4)
        except common.HttpError as e:
            failures += 1
            note = "NVD rejected the key" if e.kind == "unauthorized" else (
                "rate limited" if e.kind == "rate_limited" else str(e))
            print(f"! NVD {note} at startIndex={start_index}; stopping pagination.", file=sys.stderr)
            break

        vulns = data.get("vulnerabilities") or []
        results.extend(vulns)
        total = int(data.get("totalResults") or 0)
        print(f"  ... {len(results)}/{total} CVEs ({window})", file=sys.stderr)
        start_index += PAGE_SIZE
        if start_index >= total or not vulns:
            break
    if failures:
        print(f"! {failures} NVD request(s) failed -- this list is partial, not empty.",
              file=sys.stderr)
    return results, failures


def _metrics(cve):
    """Return (score, vector, version, source). NVD may carry several; prefer 3.1 > 3.0 > 2.

    `source` matters: 'primary' is NVD's own calculation, 'secondary' is the CNA's
    (often the one that describes the actual plugin). They disagree constantly.
    """
    metrics = cve.get("metrics") or {}
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40", "cvssMetricV2"):
        entries = metrics.get(key) or []
        if not entries:
            continue
        chosen = next((e for e in entries if str(e.get("type", "")).lower() == "primary"), entries[0])
        data = chosen.get("cvssData") or {}
        return (data.get("baseScore"), data.get("vectorString"),
                data.get("version") or key, (chosen.get("type") or "unknown").lower())
    return (None, None, None, None)


def _cpes(cve):
    """Flatten CPE criteria into vendor/product/version triples."""
    out = []
    for config in cve.get("configurations") or []:
        for node in config.get("nodes") or []:
            for crit in node.get("cpeMatch") or []:
                uri = crit.get("criteria") or ""
                parts = uri.split(":")
                if len(parts) < 6:
                    continue
                out.append({
                    "vendor": parts[3],
                    "product": parts[4],
                    "version_start_including": crit.get("versionStartIncluding"),
                    "version_end_including": crit.get("versionEndIncluding"),
                    "version_end_excluding": crit.get("versionEndExcluding"),
                    "raw": uri,
                })
    return out


def normalize(entry):
    cve = entry.get("cve", {})
    descs = cve.get("descriptions") or []
    summary = next((d.get("value") for d in descs
                    if isinstance(d, dict) and d.get("lang") == "en"), "") or ""
    score, vector, cvss_version, cvss_source = _metrics(cve)
    references = common.ref_urls(cve, keys=("references",))
    cwes = []
    for w in cve.get("weaknesses") or []:
        for d in w.get("description") or []:
            val = d.get("value") or ""
            if val.startswith("CWE-"):
                cwes.append(val)
    cpes = _cpes(cve)
    patched = [c["version_end_excluding"] or c["version_end_including"] for c in cpes
               if c.get("version_end_excluding") or c.get("version_end_including")]
    slug = common.extract_wp_slug({"references": references, "summary": summary})

    return {
        "id": common.str_id(cve.get("id")),
        "cve_id": common.str_id(cve.get("id")),
        "summary": summary,
        "published": cve.get("published"),
        "lastModified": cve.get("lastModified"),
        "cvss_score": score,
        "cvss_vector": vector,
        "cvss_version": cvss_version,
        "cvss_source": cvss_source,
        "cwes": sorted(set(cwes)),
        "wp_plugin_slug": slug,
        "version_range": common.parse_version_range(summary),
        "cpe_products": sorted({c["product"] for c in cpes if c.get("product")}),
        "cpe_vendors": sorted({c["vendor"] for c in cpes if c.get("vendor")}),
        "cpes": cpes,
        "patched_versions": [{"package": c["product"], "patched_version": p}
                             for c, p in zip(cpes, patched) if p],
        "vulnerable_version_range": sorted({c["raw"] for c in cpes}),
        "references": references,
        # Kept for readers of old output: now "any evidence-grade link", not "commit-shaped link".
        "patch_links": [r for r in references
                        if common.classify_reference(r)[1] in ("strong", "moderate")],
        "source": "nvd",
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--keyword", default="")
    ap.add_argument("--vendor", default="", help="CPE vendor, e.g. crocoblock")
    ap.add_argument("--product", default="", help="CPE product / plugin slug")
    ap.add_argument("--cpe", default="", help="raw cpeCriteria string (overrides --vendor/--product)")
    ap.add_argument("--days", type=int, default=90)
    ap.add_argument("--since-last-run", dest="since_last_run", action="store_true",
                    help="size --days from state/leads.jsonl's last timestamp instead of "
                         "re-pulling a fixed window every day")
    ap.add_argument("--last-modified", action="store_true",
                    help="window on NVD re-analysis date instead of publish date")
    ap.add_argument("--max-records", type=int, default=4000)
    ap.add_argument("--out", default="leads_nvd.json")
    args = ap.parse_args()

    if not (args.keyword or args.cpe or args.product):
        ap.error("give --keyword, --product/--vendor, or --cpe")

    api_key = common.env("NVD_API_KEY")
    if not api_key:
        print("* No NVD_API_KEY; expect ~6s per page and occasional 500s.", file=sys.stderr)

    cpe = args.cpe
    if not cpe and args.product:
        vendor = args.vendor or "*"
        cpe = f"cpe:2.3:a:{vendor}:{args.product}:*:*:*:*:*:wordpress:*:*"

    if args.since_last_run:
        spanned = common.days_since_last_run()
        if not spanned:
            print("* --since-last-run: no prior run in state/leads.jsonl, using the full "
                  f"--days {args.days} window.")
        else:
            days, real_gap = spanned
            args.days = days
            if real_gap > days:
                print(f"! the gap since the last run is {real_gap}d but the window is capped "
                      f"at {days}d -- CVEs published in the un-covered span are absent, not "
                      "searched-and-missed. Widen --days to backfill.")
            print(f"[*] --since-last-run: querying the last {days}d "
                  f"of {'last-modified' if args.last_modified else 'published'} window.")

    raw, failures = fetch_cves(
        args.keyword, args.days, api_key,
        window="last-modified" if args.last_modified else "published",
        cpe=cpe, max_records=args.max_records,
    )
    leads = [normalize(e) for e in raw]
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
    with_vector = sum(1 for a in leads if a.get("cvss_vector"))
    with_slug = sum(1 for a in leads if a.get("wp_plugin_slug"))
    print(f"Fetched {kept} CVEs ({'last-modified' if args.last_modified else 'published'}"
          f" window, last {args.days}d), corpus now {len(leads)} -> {args.out}")
    print(common.merge_report(merge))
    print(f"  patch evidence: {with_patch} (diffable: {strong}) | CVSS vector: {with_vector} "
          f"| wp slug: {with_slug}")
    if failures:
        print("! partial result -- some pages failed; the missing records are simply absent "
              "from this file, not searched-and-not-found", file=sys.stderr)


if __name__ == "__main__":
    main()
