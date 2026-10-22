#!/usr/bin/env python3
"""
Resolve exposure + version ladders from the WordPress.org plugin API. No auth, free.

This is the signal the pipeline was missing: a 70-install plugin and a 10-million-install
plugin used to score identically. It also produces the per-version download URLs that
analyze_patch.py diffs -- one zip per version, so variant analysis costs two requests
instead of crawling hundreds of SVN files.

Notes from probing the live API:
  - active_installs is rounded to the nearest hundred (70, 8000, 10000000). Good enough
    to bucket, not good enough to count.
  - `repository_url` is usually absent, so the vendor's GitHub repo has to come from the
    advisory references, not from here.
  - A plugin removed from the directory returns HTTP 404. That is NOT a miss -- an
    unlisted plugin will never be patched again, which is the best n-day there is. It is
    recorded as lookup_status="closed_or_removed" and triage scores it up.

Usage:
    python3 fetch_wordpress.py --slug jetformbuilder --out leads_wp.json
    python3 fetch_wordpress.py --from leads_ghsa.json leads_nvd.json --out leads_wp.json
    python3 fetch_wordpress.py --name "Ultimate Member" --resolve-only
"""
import argparse
import json
import os
import re
import sys
import time
import urllib.parse

import common

API = "https://api.wordpress.org/plugins/info/1.2/"
CACHE_TTL = 24 * 3600
FIELDS = {
    "active_installs": 1, "tested": 1, "requires": 1, "requires_php": 1,
    "last_updated": 1, "added": 1, "versions": 1, "short_description": 1,
    "homepage": 1, "tags": 1, "num_ratings": 1, "business_model": 1,
}


def _url(action, request):
    params = {}
    for key, value in request.items():
        if isinstance(value, dict):
            for sub, sv in value.items():
                params[f"request[{key}][{sub}]"] = str(sv)
        else:
            params[f"request[{key}]"] = str(value)
    return f"{API}?action={action}&" + urllib.parse.urlencode(params)


def _record(slug, data):
    versions = data.get("versions") or {}
    ladder = sorted((v for v in versions if v and v != "trunk"), key=common.version_key)
    return {
        "slug": slug,
        "name": data.get("name"),
        "lookup_status": "ok",
        "active_installs": data.get("active_installs"),
        "tested": data.get("tested"),
        "requires_wp": data.get("requires"),
        "requires_php": data.get("requires_php"),
        "current_version": data.get("version"),
        "last_updated": data.get("last_updated"),
        "added": data.get("added"),
        "business_model": data.get("business_model"),
        "num_ratings": data.get("num_ratings"),
        "homepage": data.get("homepage"),
        "short_description": common.truncate(data.get("short_description"), 200),
        "version_ladder": ladder,
        "version_urls": {v: versions.get(v) for v in ladder},
        "zip_trunk": versions.get("trunk"),
    }


def plugin_information(slug, force=False):
    url = _url("plugin_information", {"slug": slug, "fields": FIELDS})
    try:
        raw, _ = common.cached_fetch(f"wp-plugin:{slug}", url, CACHE_TTL, force=force)
    except common.HttpError as e:
        if e.kind == "not_found":
            return {"slug": slug, "lookup_status": "closed_or_removed"}
        return {"slug": slug, "lookup_status": "lookup_failed", "lookup_error": e.kind}
    try:
        data = json.loads(raw.decode("utf-8", "replace"))
    except ValueError:
        return {"slug": slug, "lookup_status": "bad_response"}
    if not isinstance(data, dict) or not data.get("slug"):
        return {"slug": slug, "lookup_status": "closed_or_removed"}
    return _record(slug, data)


def normalize_name(text):
    text = (text or "").lower()
    text = re.sub(r"\b(plugin|for|wordpress|woocommerce)\b", " ", text)
    return re.sub(r"[^a-z0-9]+", "", text)


def resolve_slug(name, force=False):
    """Display name -> slug via the directory search. Returns (slug|None, candidates)."""
    url = _url("query_plugins", {"search": name, "per_page": 8,
                                 "fields": {"active_installs": 1, "short_description": 1}})
    try:
        raw, _ = common.cached_fetch(f"wp-search:{normalize_name(name) or name}", url, CACHE_TTL, force=force)
    except common.HttpError as e:
        return None, [{"error": e.kind}]
    data = json.loads(raw.decode("utf-8", "replace"))
    cands = []
    for p in data.get("plugins") or []:
        cands.append({"slug": p.get("slug"), "name": p.get("name"),
                      "active_installs": p.get("active_installs")})
    target = normalize_name(name)
    exact = [c for c in cands if target and normalize_name(c["name"]) == target]
    if len(exact) == 1:
        return exact[0]["slug"], cands
    # Prefer the highest-install close match; ties go to nothing rather than a guess.
    if target:
        contains = [c for c in cands if target[:8] and target[:8] in normalize_name(c["name"])]
        if len(contains) == 1:
            return contains[0]["slug"], cands
    return None, cands


def fix_candidate(vuln_version, ladder):
    """First release newer than the last vulnerable version."""
    if not vuln_version or not ladder:
        return None
    vk = common.version_key(vuln_version)
    newer = [v for v in ladder if common.version_key(v) > vk]
    return newer[0] if newer else None


def names_agree(advisory_name, plugin_name):
    """Guard against a slug guessed from prose pointing at the wrong plugin."""
    a, b = normalize_name(advisory_name), normalize_name(plugin_name)
    if not a or not b:
        return None
    if len(a) < 5:
        return None
    return a in b or b in a


def _ts(lead):
    """Unix time for 'how new is this lead', 0 when it carries no usable date."""
    stamp = common.recency(lead)
    return stamp.timestamp() if stamp else 0.0


def load_prior_corpus(path):
    """Previous leads_wp.json as a dict; {} when there is none.

    A file that cannot be parsed is moved aside rather than guessed about, and if it
    cannot be moved aside either the run stops -- an unreadable corpus must never be
    quietly replaced by a smaller one.
    """
    if not os.path.exists(path):
        return {}
    try:
        with open(path, encoding="utf-8") as f:
            blob = json.load(f)
        if not isinstance(blob, dict):
            raise ValueError(f"top level is {type(blob).__name__}, not the expected map")
        return blob
    except (ValueError, OSError) as exc:
        side = f"{path}.unparseable-" + time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
        try:
            os.replace(path, side)
            print(f"! {path} could not be read ({exc}); moved aside to {side} and starting "
                  "a fresh file", file=sys.stderr)
        except OSError as move_exc:
            print(f"! {path} could not be read ({exc}) and could not be moved aside "
                  f"({move_exc}); refusing to overwrite it -- nothing written this run. "
                  "Point --out at a new path.", file=sys.stderr)
            raise SystemExit(2)
        return {}


def slugs_from_leads(paths):
    out, by_cve, names, slug_dates = [], {}, [], {}
    for path in paths:
        leads, why = common.read_leads(path)
        if why:
            print(f"! {path}: {why}", file=sys.stderr)
        for lead in leads:
            slug = lead.get("wp_plugin_slug") or common.extract_wp_slug(lead)
            cve = common.str_id(lead.get("cve_id") or lead.get("id"))
            product = lead.get("affected_product")
            if slug:
                out.append(slug)
                slug_dates[slug] = max(slug_dates.get(slug, 0.0), _ts(lead))
                if cve:
                    by_cve[cve] = {"slug": slug,
                                   "advisory_product": product,
                                   "published": lead.get("published"),
                                   "slug_source": "reference_url" if lead.get("wp_plugin_slug") else "prose_guess",
                                   "vuln_version": (lead.get("version_range") or {}).get("through")
                                   or common.parse_advisory_versions(lead.get("summary"))}
            elif cve and common.RE_WP_NAMED.search(lead.get("summary") or ""):
                # "The Foo Widget WordPress plugin through 1.2.3 ..." -- name only, needs search
                m = re.search(r"The\s+(.{3,70}?)\s+(?:WordPress|WooCommerce)\s+plugin",
                              lead.get("summary") or "", re.IGNORECASE)
                if m:
                    names.append({"cve": cve, "name": m.group(1).strip(),
                                  "published": lead.get("published"),
                                  "vuln_version": (lead.get("version_range") or {}).get("through")
                                  or common.parse_advisory_versions(lead.get("summary"))})
    return sorted(set(out)), by_cve, names, slug_dates


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--slug", action="append", default=[], help="repeatable")
    ap.add_argument("--name", action="append", default=[], help="display name to resolve, repeatable")
    ap.add_argument("--from", dest="from_files", nargs="+", default=[],
                    help="lead JSON files to harvest slugs from")
    ap.add_argument("--out", default="leads_wp.json")
    ap.add_argument("--max", type=int, default=80, help="cap on plugin lookups per run")
    ap.add_argument("--refresh", action="store_true")
    ap.add_argument("--skip-names", action="store_true",
                    help="do not resolve name-only advisories via directory search")
    ap.add_argument("--resolve-only", action="store_true", help="just print name->slug resolutions")
    args = ap.parse_args()

    common.load_env()
    slugs, by_cve, name_candidates, slug_dates = slugs_from_leads(args.from_files)
    prior = load_prior_corpus(args.out)
    prior_plugins = {k: v for k, v in (prior.get("plugins") or {}).items()
                     if isinstance(v, dict)}
    # "known" = the corpus already has a definitive answer, which includes removed-from-
    # directory: a 404 is a result, not a miss, and re-asking about 81 dead plugins every
    # run is what left genuinely-unresolved slugs starved at the back of the queue. Only a
    # failed lookup is worth retrying.
    known = {k for k, v in prior_plugins.items()
             if v.get("lookup_status") in ("ok", "closed_or_removed")}
    forced = set(args.slug)
    slugs = sorted(set(slugs) | forced)

    # Newest first, and anything the corpus has never resolved goes ahead of re-reading
    # what it already knows. Alphabetical order meant --max 60 looked up the same 60
    # 'a…' plugins every single run while today's CVEs stayed a blank install count.
    def rank(slug):
        bucket = 0 if slug in forced else (1 if slug in known else 0)
        return (bucket, -slug_dates.get(slug, 0.0))

    for name in args.name:
        slug, cands = resolve_slug(name, force=args.refresh)
        print(f"{'[+]' if slug else '[*]'} '{name}' -> {slug or 'ambiguous'}")
        for c in cands[:5]:
            print(f"       {c.get('slug')} | {common.truncate(c.get('name'), 40)} | installs={c.get('active_installs')}")
        if slug:
            slugs.append(slug)
            forced.add(slug)
    if args.resolve_only:
        return

    # Name-only advisories ("The Foo Widget WordPress plugin through 1.2.3") are the majority
    # of the NVD WordPress firehose. Whatever --max does not need for unknown slugs goes to
    # them; when the unknown slugs fill --max outright, a quarter of it is still reserved for
    # names, because a queue of already-known slugs must not starve the unnamed ones forever.
    slugs.sort(key=rank)
    pending = [s for s in slugs if args.refresh or s not in known]
    leftover = max(0, args.max - len(pending))
    room = leftover or (0 if args.skip_names else
                        min(len(name_candidates), max(1, args.max // 4)))
    if room and not args.skip_names:
        name_candidates.sort(key=_ts, reverse=True)
        for item in name_candidates[:room]:
            slug, _ = resolve_slug(item["name"], force=args.refresh)
            if not slug:
                item["slug"] = None
                continue
            item["slug"] = slug
            if slug not in slugs:
                slugs.append(slug)
            by_cve.setdefault(item["cve"], {
                "slug": slug, "advisory_product": item["name"], "slug_source": "name_search",
                "published": item.get("published"),
                "vuln_version": item.get("vuln_version")})
    unresolved = [i for i in name_candidates if i.get("slug") is None and i in name_candidates[:room]]
    if not args.skip_names and len(name_candidates) > room:
        print(f"  name-only advisories: {room} of {len(name_candidates)} searched this run "
              f"(--max budget); the other {len(name_candidates) - room} stay nameless until a "
              "run with room -- raise --max or run again")

    slugs.sort(key=rank)
    queue = slugs[:args.max]
    throttle = common.Throttle(0.35)
    fetched = {}
    for slug in queue:
        throttle.wait()
        fetched[slug] = plugin_information(slug, force=args.refresh)

    # Carry the corpus forward: an incremental run resolves today's slugs, but last week's
    # CVE -> slug -> install-count map is what triage scores. Fresh lookups win; carried
    # entries stay (their age is the patch-lag signal, not rot).
    regressed = []
    for slug, rec in fetched.items():
        old = prior_plugins.get(slug)
        definitive = ("ok", "closed_or_removed")
        if old and old.get("lookup_status") in definitive \
                and rec.get("lookup_status") not in definitive:
            fetched[slug] = old
            regressed.append(slug)
    carried_plugins = {k: v for k, v in prior_plugins.items() if k not in fetched}
    carried_cves = {k: v for k, v in (prior.get("by_cve") or {}).items()
                    if isinstance(v, dict) and k not in by_cve}
    plugins = {**carried_plugins, **fetched}
    by_cve = {**carried_cves, **by_cve}

    resolved = [p for p in plugins.values() if p["lookup_status"] == "ok"]
    closed = [p for p in plugins.values() if p["lookup_status"] == "closed_or_removed"]
    failed = [p for p in plugins.values() if p["lookup_status"] not in ("ok", "closed_or_removed")]

    for cve, meta in list(by_cve.items()):
        record = plugins.get(meta["slug"]) or {}
        meta["fixed_version_candidate"] = fix_candidate(meta.get("vuln_version"),
                                                       record.get("version_ladder") or [])
        meta["active_installs"] = record.get("active_installs")
        meta["plugin_status"] = record.get("lookup_status")
        meta["slug_verified"] = names_agree(meta.get("advisory_product") or meta.get("slug"),
                                           record.get("name"))

    payload = {
        "generated_at": common.now_utc(),
        "plugins": plugins,
        "by_cve": by_cve,
        "unresolved_names": unresolved,
    }
    try:
        with open(args.out, "w") as f:
            json.dump(payload, f, indent=2)
    except OSError as exc:
        print(f"! {args.out} was NOT written: {type(exc).__name__}: {exc}. The file on disk is "
              "unchanged, so nothing is lost, but this run's lookups are unsaved. Fix the path "
              "or permissions and re-run.", file=sys.stderr)
        raise SystemExit(2)

    mismatched = sorted(cve for cve, m in by_cve.items() if m.get("slug_verified") is False)
    print(f"Plugins: {len(plugins)} in file ({len(fetched)} looked up this run, "
          f"{len(carried_plugins)} carried) | {len(resolved)} ok, {len(closed)} "
          f"removed-from-directory, {len(failed)} lookup failures -> {args.out}")
    print(f"  CVE map: {len(by_cve)} entries ({len(by_cve) - len(carried_cves)} touched this "
          f"run, {len(carried_cves)} carried; {len(mismatched)} with a slug/name mismatch), "
          f"{len(unresolved)} names left unresolved")
    if regressed:
        print(f"! {len(regressed)} lookup(s) failed this run but already had a definitive "
              "answer (ok or removed) on file, so the earlier record was kept -- its install "
              "count may be stale: " + ", ".join(sorted(regressed)[:6]), file=sys.stderr)
    if resolved:
        ranked = sorted(resolved, key=lambda p: p.get("active_installs") or 0, reverse=True)
        print("  exposure range: " + ", ".join(
            f"{p['slug']}={p.get('active_installs')}" for p in ranked[:5]))
    if mismatched:
        print(f"! slug/name disagree for: {', '.join(mismatched[:6])} -- the slug was guessed from "
              f"prose, so confirm the plugin before trusting installs or running analyze_patch.",
              file=sys.stderr)
    if closed:
        print("* Removed plugins never get patched -- treat those CVEs as long-lived n-days "
              "with unknown install count, not as dead leads.")
    if failed:
        print(f"! {len(failed)} lookups failed (network/rate limit), NOT 'plugin missing': "
              f"{', '.join(p['slug'] for p in failed[:6])}", file=sys.stderr)
    if len(slugs) > args.max:
        unseen_left = len([s for s in slugs[args.max:] if s not in known])
        print(f"! capped at --max {args.max}; {len(slugs) - args.max} slugs deferred, "
              f"{unseen_left} of them never resolved before -- the next run queues those "
              "first", file=sys.stderr)


if __name__ == "__main__":
    main()
