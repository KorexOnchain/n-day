#!/usr/bin/env python3
"""
Step 5 — turn a patch-verified fingerprint into population-size queries.

Given a CVE and (ideally) the fingerprint that analyze_patch.py extracted from the
vendor's own published source, this generates the query strings that tell you how
many instances of the vulnerable software exist on the internet *in general*, runs
the two count APIs that have keys configured, and writes the whole set out for you
to run by hand in the other engines.

It never touches a customer's site and it cannot:

  * every outbound request goes through common.get(), which refuses any host that
    is not on the public-data allowlist (scan-engine APIs, wordpress.org, GitHub,
    CISA, archive.org);
  * any argument that looks like a hostname or IP is rejected outright. A specific
    machine is a TARGET, and targets only exist after references/scope-gate.md has
    been completed in writing for a program that pays you for this.

Counts are POPULATION signals, not a target list. Picking one asset out of the
population is a human, post-scope-gate decision.

Usage:
    python3 gen_recon_queries.py --id CVE-2026-112868            # from fingerprint.json
    python3 gen_recon_queries.py --id CVE-2024-12345 --no-counts # strings only, no API calls
    python3 gen_recon_queries.py --cve CVE-2024-12345 --banner "X-Powered-By: SomePlugin 2.3.1" \
        --product SomePlugin --version 2.3.1
"""
import argparse
import json
import os
import re
import sys
import urllib.parse

import common

# Engine -> (how to search by hand). Links are to the engine's own search UI.
ENGINE_URLS = {
    "shodan": "https://www.shodan.io/search?query={}",
    "censys": "https://search.censys.io/search?resource=hosts&q={}",
    "zoomeye": "https://www.zoomeye.org/searchResult?t=all&q={}",
    "fofa": "https://fofa.info/result?qbase64={}",
    "binaryedge": "https://www.binaryedge.io/search/?query={}",
    "greynoise": "https://viz.greynoise.io/riot/query/{}/timespan/90d/pagesize/250",
    "google": "https://www.google.com/search?q={}",
    "duckduckgo": "https://duckduckgo.com/?q={}",
}

KEY_HELP = {
    "shodan": "SHODAN_API_KEY",
    "censys": "CENSYS_API_ID + CENSYS_API_SECRET",
}


def link(engine, query, b64=False):
    import base64
    payload = base64.b64encode(query.encode()).decode() if b64 else urllib.parse.quote(query)
    return ENGINE_URLS[engine].format(payload)


def add(queries, engine, query, purpose):
    """Screened at the strict level: a query that names a real machine is a target."""
    common.assert_not_target(query, f"{engine} query")
    queries.append({"engine": engine, "query": query, "purpose": purpose,
                    "manual_url": link(engine, query, b64=(engine == "fofa"))})


def load_fingerprint(ident, variants_dir):
    path = os.path.join(variants_dir, ident, "fingerprint.json")
    if not os.path.exists(path):
        return None, path
    with open(path) as f:
        return json.load(f), path


def build_queries(fp, cve, product, version, banner, vulnerable_version, explicit_slug=""):
    """-> list of query dicts, grouped by engine, all population-level."""
    queries = []
    # A WordPress-shaped path is only invented when a slug is actually established
    # (by analyze_patch.py's fingerprint, or explicitly on the command line). Guessing
    # '/wp-content/plugins/<product-name>/' for a non-WP product would be fabrication.
    slug = (fp or {}).get("fingerprint", {}).get("slug") or explicit_slug or ""
    wp_shape = bool(slug)
    asset_path = (fp or {}).get("fingerprint", {}).get("asset_path") or \
        (f"/wp-content/plugins/{slug}/" if wp_shape else "")
    unauth_actions = ((fp or {}).get("fingerprint", {}) or {}).get("ajax_actions_unauthenticated") or []
    rest_routes = ((fp or {}).get("fingerprint", {}) or {}).get("rest_routes") or []
    stable_tag = vulnerable_version

    # --- raw banner / free text, the old interface, still honoured -------------
    if banner:
        for engine in ("shodan", "censys", "zoomeye", "fofa"):
            add(queries, engine, banner, "exact banner string as supplied")
    if product and version:
        add(queries, "shodan", f'"{product}" "{version}"', "product + version co-occurring")
        add(queries, "shodan", f'http.html:"{product}" "{version}"', "in body")
    elif product:
        for engine in ("shodan", "zoomeye", "fofa"):
            add(queries, engine, f'"{product}"', "product name, any version")

    if not (slug or banner or product):
        return queries

    # --- Shodan: body/header matches, version-discriminating -------------------
    if asset_path:
        add(queries, "shodan", f'http.html:"{asset_path}"',
            "sites serving this plugin's own path (any version)")
    if slug:
        add(queries, "shodan", f'product:"{slug}"', "banner product match")
        add(queries, "shodan", f'http.html:"{slug}" http.html:"WordPress"',
            "plugin present inside a WordPress install")
        if stable_tag:
            # readme.txt ships 'Stable tag: X' and '== X ==' changelog headings.
            add(queries, "shodan", f'http.html:"Stable tag: {stable_tag}" http.html:"{slug}"',
                f"pin the running release to the VULNERABLE one ({stable_tag})")
            add(queries, "shodan", f'http.html:"== {stable_tag} =="',
                "readme.txt changelog heading for the vulnerable release")
    for action in unauth_actions[:3]:
        add(queries, "shodan", f'http.html:"admin-ajax.php?action={action}"',
            f"unauthenticated AJAX action compiled from the patched source: {action}")

    # --- Censys v2: same idea, its own syntax ---------------------------------
    if asset_path:
        add(queries, "censys", f'services.http.response.body: "{asset_path}"',
            "HTTP body contains the plugin path")
    if slug:
        add(queries, "censys", f'services.http.response.body: "{slug}" AND '
                               f'services.http.response.body: "wp-content"',
            "WordPress + this plugin, same response body")
        if stable_tag:
            add(queries, "censys", f'services.http.response.body: "Stable tag: {stable_tag}"',
                f"version-pinned to {stable_tag}")
    if unauth_actions:
        add(queries, "censys",
            ' OR '.join(f'services.http.response.body: "action={a}"' for a in unauth_actions[:3]),
            "any unauthenticated action name visible in HTML")

    # --- ZoomEye / FOFA / BinaryEdge: strings only, no keys in this project ----
    if asset_path:
        add(queries, "zoomeye", f'"{asset_path}"', "body search")
        add(queries, "fofa", f'body="{asset_path}"', "body search")
        add(queries, "binaryedge", f'"{asset_path}"', "raw search")
    if slug:
        add(queries, "fofa", f'title="{slug}" || body="{slug}"', "title or body")

    # --- GreyNoise: is anything already mass-scanning this? --------------------
    if slug:
        add(queries, "greynoise", f'"{slug}"',
            "noise context: if scanners are already hitting this, the class is watched")

    # --- Search-engine dorks: find the plugin's own artefacts -----------------
    if slug:
        dorks = [
            (f'site:*/wp-content/plugins/{slug}/ inurl:readme.txt', "readme.txt exposes the version"),
            (f'inurl:"/wp-content/plugins/{slug}/" intext:"{slug}"', "plugin directory listing"),
            (f'"requires WordPress" "{slug}" intext:"Stable tag"', "readme marker"),
        ]
        for text, purpose in dorks:
            add(queries, "google", text, purpose)
        add(queries, "duckduckgo", dorks[0][0], dorks[0][1])
    for route in rest_routes[:2]:
        add(queries, "google", f'site:*/wp-json/{route} "{slug}"',
            f"REST route compiled from source: /wp-json/{route}")

    if cve:
        for engine in ("shodan", "censys", "zoomeye", "fofa"):
            add(queries, engine, f'"{cve}"', "anyone referencing this CVE id in content")
    return queries


def _fail(e):
    """Why a count call did not answer. The reason text is what tells a spent quota apart
    from a mistyped key -- both are a 403 otherwise."""
    detail = " ".join((e.message or str(e)).split())[:140]
    return f"lookup failed ({e.kind}{' ' + str(e.status) if e.status else ''}: {detail})"


def shodan_count(query):
    key = common.env("SHODAN_API_KEY")
    if not key:
        return None, f"skipped ({KEY_HELP['shodan']} not set)"
    url = "https://api.shodan.io/shodan/host/count?" + urllib.parse.urlencode(
        {"key": key, "query": query})
    try:
        data = common.get_json(url)
    except common.HttpError as e:
        return None, _fail(e)
    if "total" not in data:
        return None, "lookup failed (no total in response)"
    return data.get("total"), "known"


def censys_count(query):
    api_id, secret = common.env("CENSYS_API_ID"), common.env("CENSYS_API_SECRET")
    if not api_id or not secret:
        missing = [n for n, v in (("CENSYS_API_ID", api_id), ("CENSYS_API_SECRET", secret)) if not v]
        return None, f"skipped ({' + '.join(missing)} not set)"
    import base64
    url = "https://search.censys.io/api/v2/hosts/search?" + urllib.parse.urlencode(
        {"q": query, "per_page": 1})
    creds = base64.b64encode(f"{api_id}:{secret}".encode()).decode()
    try:
        data = common.get_json(url, headers={"Authorization": f"Basic {creds}"})
    except common.HttpError as e:
        return None, _fail(e)
    total = (data.get("result") or {}).get("total")
    return (total, "known") if total is not None else (None, "lookup failed (no total)")


def run_counts(queries, max_count_requests):
    """Count only the two engines with APIs and keys. '0' means confirmed zero; a
    failure is never written as 0.

    The budget is spent BEFORE the request is made, not after: Shodan and Censys meter by
    the lookup, so asking first and discarding the answer afterwards still costs the quota.
    """
    used = 0
    for entry in queries:
        engine = entry["engine"]
        if engine == "shodan":
            armed, call = bool(common.env("SHODAN_API_KEY")), shodan_count
        elif engine == "censys":
            armed = bool(common.env("CENSYS_API_ID") and common.env("CENSYS_API_SECRET"))
            call = censys_count
        else:
            continue
        if not armed:
            entry["count"], entry["count_status"] = None, \
                f"skipped ({KEY_HELP[engine]} not set)"
            continue
        if used >= max_count_requests:
            entry["count"], entry["count_status"] = None, "skipped (per-run cap)"
            continue
        used += 1
        entry["count"], entry["count_status"] = call(entry["query"])
    return used


def render(cve, fp_path, queries, versions):
    lines = [f"# Passive exposure queries: {cve}", ""]
    if versions:
        lines += [f"- vulnerable through: `{versions.get('vuln_version')}`",
                  f"- first fixed in: `{versions.get('fixed_version')}`",
                  f"- slug: `{versions.get('slug')}`", ""]
    lines += [f"- fingerprint source: "
              f"`{fp_path if fp_path and os.path.exists(fp_path) else 'cli arguments'}`",
              "", "## Population counts (general internet, NOT a target list)", ""]
    by_engine = {}
    for entry in queries:
        by_engine.setdefault(entry["engine"], []).append(entry)
    for engine in sorted(by_engine):
        lines.append(f"### {engine}")
        for entry in by_engine[engine]:
            lines.append(f"- `{entry['query']}`")
            lines.append(f"    - {entry['purpose']}")
            if entry.get("count") is not None:
                lines.append(f"    - count: **{entry['count']}** ({entry['count_status']})")
            elif entry.get("count_status"):
                lines.append(f"    - count: {entry['count_status']}")
            lines.append(f"    - run by hand: {entry['manual_url']}")
        lines.append("")
    lines += [
        "## Version verification recipe (before you believe any count)",
        "",
        "- A body/banner match is NOT proof of the vulnerable version. Banners get",
        "  cached, spoofed, or left behind by a partial upgrade.",
        "- For WordPress: fetch `/wp-content/plugins/<slug>/readme.txt` and read",
        "  `Stable tag:` plus the changelog heading. That is a documented, non-destructive",
        "  version check for a *population sample* you are not yet authorized to touch --",
        "  do it only against assets the scope gate has cleared.",
        "- Re-read the patch: if the diff was only a version bump with no behavioural",
        "  change, the whole lead is weaker than its score suggests.",
        "",
        "## Historical-instance lookups (post-scope-gate only)",
        "",
        "Wayback CDX and the CommonCrawl index are keyed by domain, so using them means",
        "naming a site. They therefore cannot be part of population recon here; they are",
        "verification tools for an asset you are already authorized to look at:",
        "",
        "- `http://web.archive.org/cdx/search/cdx?url=<AUTHORIZED-DOMAIN>*&filter=urlkey:.*<slug>.*&output=text&collapse=urlkey&limit=50`",
        "- `https://index.commoncrawl.org/CC-MAIN-<YYYY>-<NN>-index?url=<AUTHORIZED-DOMAIN>&matchType=domain&output=url`",
        "",
        "---",
        "*Generated against public vendor source and public search engines only. No",
        " customer system was contacted, and nothing here is authorization to contact one.*",
        "",
    ]
    return "\n".join(lines)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--id", "--cve", dest="id", default="",
                    help="CVE/GHSA id; loads variants/<id>/fingerprint.json when present")
    ap.add_argument("--banner", default="", help="raw banner/header string to search for")
    ap.add_argument("--product", default="", help="free-text product name")
    ap.add_argument("--slug", default="", help="WordPress plugin slug, if this is one")
    ap.add_argument("--version", default="", help="the VULNERABLE version (pre-patch)")
    ap.add_argument("--variants-dir", default=os.path.join(common.ROOT, "variants"))
    ap.add_argument("--out-dir", default=os.path.join(common.ROOT, "recon"))
    ap.add_argument("--no-counts", action="store_true",
                    help="emit query strings without calling any count API")
    ap.add_argument("--max-count-requests", type=int, default=12,
                    help="cap on engine API calls per run (Shodan/Censys are rate limited)")
    args = ap.parse_args()

    common.load_env()
    for name in ("banner", "product", "version", "id"):
        common.assert_not_target(getattr(args, name), f"--{name}")
    common.assert_not_target(args.slug, "--slug")

    # A typed banner is the original interface: no id, no fingerprint, hand-built queries.
    ident = args.id or re.sub(r"[^A-Za-z0-9._-]+", "-",
                              (args.slug or args.product or args.banner or "manual").strip())[:60]
    if not args.id:
        print("[*] no --id given, so there is no fingerprint to load; building queries from the "
              "arguments alone. For source-derived patterns run analyze_patch.py first.")
        fp, fp_path = None, None
    else:
        fp, fp_path = load_fingerprint(args.id, args.variants_dir)
        if fp:
            print(f"[+] fingerprint: {fp_path}")
        else:
            print(f"[*] no fingerprint at {fp_path}; "
                  f"run analyze_patch.py --id {args.id} for source-derived queries. "
                  "Falling back to the arguments given.")

    versions = (fp or {}).get("versions") or {}
    vuln_version = args.version or versions.get("vuln_version") or ""

    queries = build_queries(fp, ident, args.product, args.version, args.banner,
                              vuln_version, explicit_slug=args.slug)
    if not queries:
        print("\n! Nothing to query: no fingerprint and no --product/--banner. "
              "Pass --banner/--product/--version, or analyze the patch first.", file=sys.stderr)
        raise SystemExit(2)

    called = 0
    if not args.no_counts:
        called = run_counts(queries, args.max_count_requests)
    counts = [q for q in queries if q.get("count") is not None]
    skipped = [q for q in queries if q.get("count_status", "").startswith("skipped")]

    workdir = os.path.join(args.out_dir, ident)
    os.makedirs(workdir, exist_ok=True)
    text = render(ident, fp_path, queries, versions if fp else None)
    with open(os.path.join(workdir, "queries.md"), "w") as f:
        f.write(text)
    with open(os.path.join(workdir, "queries.json"), "w") as f:
        json.dump({"id": ident, "fingerprint": fp_path if fp else None,
                   "queries": queries, "count_requests_used": called,
                   "generated_at": common.now_utc()}, f, indent=2)

    print(f"[+] {len(queries)} queries across "
          f"{len({q['engine'] for q in queries})} engines -> {workdir}/queries.md")
    if counts:
        top = sorted(counts, key=lambda q: -q["count"])[:5]
        print("[+] population counts collected:")
        for q in top:
            print(f"      {q['count']:>12,}  {q['engine']:9s}  {common.truncate(q['query'], 70)}")
    if skipped:
        print(f"[*] {len(skipped)} count lookups skipped for missing keys "
              f"(strings are still in queries.md)")
    if not counts and not args.no_counts:
        print("* No counts available: set SHODAN_API_KEY and/or CENSYS_API_ID+CENSYS_API_SECRET "
              "in .env, or run the queries by hand from queries.md.")

    print("\n=== STOP BEFORE YOU PROCEED ===")
    print("A count is a population size, not permission. Choosing one asset out of it,")
    print("and any interaction with it, requires references/scope-gate.md completed in")
    print("writing for a program that explicitly covers this vendor. Version-match")
    print("evidence first, scope gate second, interaction never from this script.")


if __name__ == "__main__":
    main()
