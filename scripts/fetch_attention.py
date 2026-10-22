#!/usr/bin/env python3
"""
How watched is this CVE? Answers it with a handful of cheap fetches instead of one
GitHub search per lead.

Why this exists: triage.py used to ask "does a PoC repo exist?" per CVE and routed
every failure (403, rate limit, network) into the same bucket as a genuine zero --
so a broken lookup looked like 'no PoC found, good, under the radar'. That is the
one mistake that sends a researcher at a CVE everyone else is already hammering.
Here every field carries its own status: known / unknown / not_attempted.

Sources, all free, one or two requests each, cached 24h in .cache/:
  - CISA KEV            -- exploited in the wild. A hard STOP flag, not a score.
  - nuclei-templates    -- a published detection template means blue teams and other
                           hunters are already looking. Template paths also name the
                           exact vulnerable endpoint, which feeds fingerprinting.
  - trickest/cve        -- directory of CVEs with public PoCs.
  - GitHub repo search  -- fallback for whatever the three indexes above miss.

Coverage caveat, kept honest: these indexes are thin for WordPress plugin n-days.
An absent template is weak evidence of quiet, never proof of it.

Usage:
    python3 fetch_attention.py --from leads_ghsa.json leads_nvd.json --out attention.json
    python3 fetch_attention.py --id CVE-2026-97342 --gh-lookup 20
"""
import argparse
import json
import re
import sys
import time

import common

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
TREE_URL = "https://api.github.com/repos/{repo}/git/trees/{ref}?recursive=1"
CACHE_TTL = 24 * 3600
RE_CVE_IN_PATH = re.compile(r"CVE-(\d{4})-(\d{4,7})", re.IGNORECASE)


def _gh_headers():
    token = common.env("GITHUB_TOKEN")
    headers = {"Accept": "application/vnd.github+json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return headers


def year_now():
    return int(time.strftime("%Y", time.gmtime()))


def fetch_kev(force=False):
    """-> (map cveID -> record, status)"""
    try:
        raw, fresh = common.cached_fetch("kev", KEV_URL, CACHE_TTL, force=force)
    except common.HttpError as e:
        return {}, f"unknown ({e.kind})"
    try:
        data = json.loads(raw.decode("utf-8", "replace"))
    except ValueError:
        return {}, "unknown (bad json)"
    out = {}
    for v in data.get("vulnerabilities") or []:
        cid = (v.get("cveID") or "").upper()
        if cid:
            out[cid] = {
                "date_added": v.get("dateAdded"),
                "due_date": v.get("dueDate"),
                "product": v.get("product"),
                "name": v.get("vulnerabilityName"),
                "required_action": v.get("requiredAction"),
                "notes": v.get("notes"),
            }
    return out, "known" if fresh else "known (stale cache)"


def fetch_tree_index(repo, subpath, force=False):
    """Tree listing for a subtree -> (set of CVE ids, status, note)."""
    name = f"tree:{repo}:{subpath}"
    ref = f"main:{subpath}" if subpath else "main"
    url = TREE_URL.format(repo=repo, ref=ref)
    try:
        raw, fresh = common.cached_fetch(name, url, CACHE_TTL, headers=_gh_headers(), force=force)
    except common.HttpError as e:
        return set(), f"unknown ({e.kind}{' ' + str(e.status) if e.status else ''})", None
    try:
        data = json.loads(raw.decode("utf-8", "replace"))
    except ValueError:
        return set(), "unknown (bad json)", None
    ids, paths = set(), []
    for entry in data.get("tree") or []:
        m = RE_CVE_IN_PATH.search(entry.get("path") or "")
        if m:
            ids.add(f"CVE-{m.group(1)}-{m.group(2)}".upper())
        if subpath.startswith("http/technologies") and entry.get("path", "").endswith(".yaml"):
            paths.append(entry["path"])
    note = "truncated listing" if data.get("truncated") else None
    status = "known" if fresh else "known (stale cache)"
    if note:
        status += f", {note}"
    return ids, status, paths


def gh_repo_hits(cve_id, throttle):
    """-> (count, status). status keeps 'confirmed zero' separate from 'lookup failed'."""
    throttle.wait()
    import urllib.parse
    url = ("https://api.github.com/search/repositories?q="
           + urllib.parse.quote(f"{cve_id} in:name,description,readme") + "&per_page=1")
    try:
        data = common.get_json(url, headers=_gh_headers(), retries=2)
    except common.HttpError as e:
        return None, f"unknown ({e.kind}{' ' + str(e.status) if e.status else ''})"
    if not isinstance(data, dict) or "total_count" not in data:
        return None, "unknown (unexpected response)"
    return int(data["total_count"]), "known"


def collect_ids(from_files, explicit):
    ids = []
    for value in explicit or []:
        if value.upper() not in [i.upper() for i in ids]:
            ids.append(value.upper())
    for path in from_files:
        leads, why = common.read_leads(path)
        if why:
            print(f"! {path}: {why}", file=sys.stderr)
        for lead in leads:
            for key in ("cve_id", "id"):
                value = str(lead.get(key) or "").upper()
                if value.startswith("CVE-") and value not in [i.upper() for i in ids]:
                    ids.append(value)
    return ids


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--from", dest="from_files", nargs="+", default=[],
                    help="lead JSON files whose CVE ids to check")
    ap.add_argument("--id", action="append", default=[], help="specific CVE id(s), repeatable")
    ap.add_argument("--years-back", type=int, default=2, help="how many years of indexes to pull")
    ap.add_argument("--gh-lookup", type=int, default=0,
                    help="do GitHub repo search for up to N ids the indexes did not cover")
    ap.add_argument("--no-wp-templates", action="store_true",
                    help="skip the WordPress plugin template listing")
    ap.add_argument("--refresh", action="store_true")
    ap.add_argument("--out", default="attention.json")
    args = ap.parse_args()

    common.load_env()
    wanted = collect_ids(args.from_files, args.id)
    if not wanted:
        if args.from_files:
            print("! nothing to check: no CVE ids in the file(s) given with --from. An empty "
                  "or unreadable input is not evidence that nothing is vulnerable -- see the "
                  "read report above.", file=sys.stderr)
        else:
            print("! nothing to check: pass --from <leads.json> or --id CVE-XXXX-YYYY",
                  file=sys.stderr)
        raise SystemExit(2)

    print(f"[*] checking {len(wanted)} CVE ids against free attention indexes")
    kev, kev_status = fetch_kev(force=args.refresh)
    print(f"  [+] KEV: {len(kev)} entries ({kev_status})")

    years = [str(year_now() - i) for i in range(args.years_back + 1)]
    nuclei_ids, nuclei_status = set(), []
    for year in years:
        ids, status, _ = fetch_tree_index("projectdiscovery/nuclei-templates",
                                          f"http/cves/{year}", force=args.refresh)
        nuclei_ids |= ids
        nuclei_status.append(f"{year}:{status}({len(ids)})")
    poc_ids, poc_status = set(), []
    for year in years:
        ids, status, _ = fetch_tree_index("trickest/cve", year, force=args.refresh)
        poc_ids |= ids
        poc_status.append(f"{year}:{status}({len(ids)})")
    print(f"  [+] nuclei templates: {len(nuclei_ids)} ids [{', '.join(nuclei_status)}]")
    print(f"  [+] trickest PoC index: {len(poc_ids)} ids [{', '.join(poc_status)}]")

    wp_templates, wp_status = {}, "not_attempted"
    if not args.no_wp_templates:
        for sub, label in (("http/technologies/wordpress/plugins", "plugins"),
                           ("http/technologies/wordpress/themes", "themes")):
            ids, status, paths = fetch_tree_index("projectdiscovery/nuclei-templates", sub,
                                                  force=args.refresh)
            for path in paths:
                slug = path.rsplit("/", 1)[-1].removesuffix(".yaml")
                wp_templates.setdefault(slug, path)
            if label == "plugins":
                wp_status = status
    print(f"  [+] WP nuclei templates: {len(wp_templates)} ({wp_status})")

    throttle = common.Throttle(2.5 if common.env("GITHUB_TOKEN") else 8.0)
    watched, gh_attempted = {}, 0
    for cve in wanted:
        entry = {
            "kev": kev.get(cve),
            "kev_status": kev_status,
            "nuclei_template": cve in nuclei_ids,
            "nuclei_status": nuclei_status[0].split(":")[1].split("(")[0] if nuclei_status else "unknown",
            "public_poc_index": cve in poc_ids,
            "poc_index_status": poc_status[0].split(":")[1].split("(")[0] if poc_status else "unknown",
            "gh_search": {"status": "not_attempted", "count": None},
        }
        watched[cve] = entry

    if args.gh_lookup:
        candidates = [c for c in wanted
                      if not watched[c]["kev"] and not watched[c]["nuclei_template"]
                      and not watched[c]["public_poc_index"]]
        for cve in candidates[:args.gh_lookup]:
            count, status = gh_repo_hits(cve, throttle)
            watched[cve]["gh_search"] = {"status": status, "count": count}
            gh_attempted += 1
        if len(candidates) > args.gh_lookup:
            print(f"! --gh-lookup {args.gh_lookup} covered {gh_attempted} of {len(candidates)} "
                  f"uncovered ids; the rest stay 'not_attempted' (NOT 'no PoC')", file=sys.stderr)

    with open(args.out, "w") as f:
        json.dump({"generated_at": common.now_utc(), "years": years,
                   "source_status": {"kev": kev_status, "nuclei": nuclei_status,
                                     "poc_index": poc_status, "wp_templates": wp_status},
                   "watched": watched, "wp_plugin_templates": wp_templates}, f, indent=2)

    kev_hits = [c for c in wanted if watched[c]["kev"]]
    nucle_hits = [c for c in wanted if watched[c]["nuclei_template"]]
    poc_hits = [c for c in wanted if watched[c]["public_poc_index"]]
    still_unknown = [c for c in wanted if watched[c]["gh_search"]["status"].startswith("unknown")]
    untouched = [c for c in wanted if not watched[c]["kev"] and not watched[c]["nuclei_template"]
                 and not watched[c]["public_poc_index"]
                 and watched[c]["gh_search"]["status"] in ("known", "not_attempted")]
    print(f"\n-> {args.out}")
    print(f"  KEV-listed (do not hunt): {len(kev_hits)} | nuclei template exists: {len(nucle_hits)} "
          f"| public PoC indexed: {len(poc_hits)}")
    print(f"  appears quiet: {len(untouched)} | lookups that FAILED (not 'quiet'): {len(still_unknown)}")
    if kev_hits:
        print("! KEV hits: " + ", ".join(kev_hits[:8]) + " -- rule 3 says deprioritize these.")


if __name__ == "__main__":
    main()
