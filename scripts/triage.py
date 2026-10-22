#!/usr/bin/env python3
"""
Rank n-day leads by two independent questions:

  1. IS IT STILL BROKEN?   exposure x patch lag x plugin maintenance status
  2. IS IT WORTH REPORTING? impact class x reachability x payout band

The old scorer answered only a third question ("is it quiet?") and nothing else,
which is why its top eight leads all tied at 6.0 and why a 70-install stored-XSS
plugin ranked above a 500k-install broken-access-control one.

Inputs are the JSON files from fetch_ghsa.py / fetch_nvd.py, plus the optional
enrichment from fetch_wordpress.py (installs + version ladder) and
fetch_attention.py (KEV / nuclei / public-PoC indexes).

Usage:
    python3 triage.py --in leads_ghsa.json leads_nvd.json --out triaged.json
    python3 triage.py --in leads_*.json --wp leads_wp.json --attention attention.json \
                      --top 25 --floor strong
"""
import argparse
import json
import os
import re
import sys
import time

import common

# ---------------------------------------------------------------- impact class

# (pattern, class label, payout band 0-5). Ordered: first match wins.
IMPACT_RULES = [
    (r"remote code injection|code injection|arbitrary code|command injection|os command|"
     r"\brce\b|php object injection|unserialize|deserializ|\beval\(\)|webshell|backdoor",
     "RCE / code injection", 5),
    (r"sql injection|\bsqli?\b|union select|blind sql", "SQL injection", 5),
    (r"arbitrary file upload|unrestricted file upload|file upload vulnerability|"
     r"unauthorized upload|malicious file upload", "Arbitrary file upload", 5),
    (r"authentication bypass|authorization bypass|broken access control|missing authorization|"
     r"improper(er)? (authorization|access control)|privilege escalation|elevated privileges|"
     r"account takeover|unauthorized (password|email) change|insecure (password|otp) reset",
     "Auth bypass / priv esc", 5),
    (r"server[- ]side request forgery|\bssrf\b", "SSRF", 4),
    (r"arbitrary (file )?(download|read)|file read via|path traversal|directory traversal|"
     r"\blfi\b|local file inclusion|unrestricted file deletion", "Arbitrary file read/traversal", 4),
    (r"installation exploitation|developer tools exploitation|\bphar\b", "Deserialization / include", 4),
    (r"insecure direct object reference|\bidor\b|sensitive data (disclosure|exposure)|"
     r"personal (data|information).{0,30}disclos|unmasked|pii", "Data exposure / IDOR", 3),
    (r"stored cross[- ]site scripting|stored xss|persistent xss", "Stored XSS", 3),
    (r"cross[- ]site scripting|\bxss\b|cross site scripting", "XSS (unspecified)", 2),
    (r"cross[- ]site request forgery|\bcsrf\b", "CSRF", 2),
    (r"information disclosure|version disclosure|directory listing|debug information|"
     r"unauthenticated configuration", "Info disclosure", 1),
    (r"open redirect|url redirect", "Open redirect", 1),
    (r"denial of service|\bdos\b|resource exhaustion", "DoS", 1),
]
HIGH_CONTEXT = re.compile(r"\b(admin|administrator|checkout|payment|subscription|wp-login|"
                          r"elementor|woocommerce)\b", re.IGNORECASE)

CWE_CLASS = {
    "CWE-89": ("SQL injection", 5), "CWE-94": ("RCE / code injection", 5),
    "CWE-95": ("RCE / code injection", 5), "CWE-98": ("RCE / code injection", 5),
    "CWE-502": ("Deserialization / include", 4), "CWE-862": ("Auth bypass / priv esc", 5),
    "CWE-863": ("Auth bypass / priv esc", 5), "CWE-287": ("Auth bypass / priv esc", 5),
    "CWE-22": ("Arbitrary file read/traversal", 4), "CWE-35": ("Arbitrary file read/traversal", 4),
    "CWE-434": ("Arbitrary file upload", 5), "CWE-918": ("SSRF", 4),
    "CWE-79": ("XSS (unspecified)", 2), "CWE-80": ("XSS (unspecified)", 2),
    "CWE-352": ("CSRF", 2), "CWE-200": ("Info disclosure", 1),
    "CWE-639": ("Data exposure / IDOR", 3), "CWE-73": ("Arbitrary file read/traversal", 4),
}

INSTALL_BUCKETS = [(1_000_000, 4), (100_000, 3), (10_000, 2), (1_000, 1)]

SELF_HOSTED_HINTS = re.compile(
    r"\b(plugin|appliance|on[- ]?prem|self[- ]?hosted|firmware|vpn|gateway|"
    r"server edition|enterprise edition|agent|connector)\b", re.IGNORECASE)
SAAS_HINTS = re.compile(r"\b(saas|cloud service|hosted service|managed service)\b", re.IGNORECASE)


def impact_class(lead):
    text = " ".join(filter(None, [lead.get("summary"), lead.get("description"),
                                  " ".join(lead.get("affected_functions") or [])]))
    for pattern, label, band in IMPACT_RULES:
        if re.search(pattern, text, re.IGNORECASE):
            if band <= 3 and HIGH_CONTEXT.search(text) and "XSS" in label:
                return label, min(band + 1, 5), "keyword+admin-context"
            return label, band, "keyword"
    for cwe in lead.get("cwes") or []:
        if cwe in CWE_CLASS:
            label, band = CWE_CLASS[cwe]
            return label, band, f"cwe:{cwe}"
    return "Unspecified", 1, "none"


def reachability(lead):
    """How easy is it to reach the bug? Uses the CVSS vector, then prose, then nothing."""
    vector = common.parse_cvss_vector(lead.get("cvss_vector"))
    score, source = 0, None
    if vector:
        score += 1 if vector.get("AV") == "N" else 0
        score += 1 if vector.get("PR") == "N" else 0
        score += 1 if vector.get("UI", "N") == "N" else 0
        source = "cvss_vector"
    if score == 0:
        text = (lead.get("summary") or "") + " " + (lead.get("description") or "")
        if re.search(r"unauthenticated|not require any authentication|while logged out", text, re.I):
            score, source = 3, "prose:unauthenticated"
        elif re.search(r"subscriber|contributor|logged[- ]in|authenticated user", text, re.I):
            score, source = 1, "prose:authenticated"
        elif re.search(r"administrator|editor", text, re.I):
            score, source = 0, "prose:admin-only"
    return min(score, 3), source


def exposure(lead, wp_meta):
    installs = (wp_meta or {}).get("active_installs")
    status = (wp_meta or {}).get("plugin_status")
    if installs is None and wp_meta:
        installs = wp_meta.get("active_installs")
    if installs is None:
        # Directory-removed plugin: base unknown, but it will never be patched.
        if status == "closed_or_removed":
            return 1, installs, "closed_or_removed"
        return 1, None, "unknown"
    for floor, points in INSTALL_BUCKETS:
        if installs >= floor:
            return points, installs, "active_installs"
    return 0, installs, "active_installs"


def patch_lag(lead, wp_meta):
    published = lead.get("published") or lead.get("published_at")
    if not published:
        return 1, None
    stamp = published.replace("Z", "").split(".")[0]
    try:
        when = time.strptime(stamp, "%Y-%m-%dT%H:%M:%S")
    except ValueError:
        try:
            when = time.strptime(stamp, "%Y-%m-%d")
        except ValueError:
            return 1, None
    age = (time.time() - time.mktime(when)) / 86400.0
    score = 1 if age < 7 else 3 if age <= 60 else 2 if age <= 120 else 1 if age <= 365 else 0
    if (wp_meta or {}).get("plugin_status") == "closed_or_removed":
        score = min(score + 1, 3)
    return score, round(age, 1)


def stealth(lead, attention):
    """0 = everyone is already looking, 3 = genuinely quiet.

    Unknown is deliberately scored as 1, not 3: the previous code let a failed
    lookup masquerade as 'no PoC found'.
    """
    cve = (lead.get("cve_id") or lead.get("id") or "").upper()
    rec = (attention or {}).get(cve)
    if not rec:
        return 1, "no_attention_data", []
    reasons = []
    if rec.get("kev"):
        reasons.append(f"KEV since {rec['kev'].get('date_added')} (exploited in the wild)")
        return 0, "kev", reasons
    if rec.get("nuclei_template"):
        reasons.append("nuclei detection template published")
        return 1, "nuclei", reasons
    if rec.get("public_poc_index"):
        reasons.append("listed in a public PoC index")
        return 1, "poc_index", reasons
    gh = rec.get("gh_search") or {}
    if gh.get("status") == "known":
        count = gh.get("count") or 0
        if count == 0:
            reasons.append("GitHub PoC search returned a confirmed zero")
            return 3, "gh_zero", reasons
        if count <= 2:
            reasons.append(f"{count} GitHub repo(s) reference this CVE")
            return 2, "gh_few", reasons
        reasons.append(f"{count} GitHub repos reference this CVE")
        return 1, "gh_many", reasons
    reasons.append("PoC lookup did not complete -- treated as watched, not as quiet")
    return 1, "unverified", reasons


def self_hosted(lead, weight):
    if weight == 0:
        return 0
    text = json.dumps({"s": lead.get("summary"), "d": (lead.get("description") or "")[:400]})
    if SAAS_HINTS.search(text):
        return 0
    if SELF_HOSTED_HINTS.search(text):
        return weight
    return max(1, weight // 2)


def cvss_band(lead):
    score = lead.get("cvss_score")
    if score is None:
        return 1
    if score >= 9.0:
        return 0
    if score >= 7.0:
        return 2
    if score >= 4.0:
        return 1
    return 0


# ---------------------------------------------------------------- merge

def merge_leads(leads):
    """One record per CVE, union of references and fields, sources listed.

    GHSA and NVD publish the same WordPress advisory, so without this every lead
    would be counted twice and ranked twice.
    """
    by_key = {}
    for lead in leads:
        key = (lead.get("cve_id") or lead.get("id") or "").upper()
        if not key:
            key = f"{lead.get('source')}-{abs(hash(str(lead.get('summary'))))}"
        if key not in by_key:
            by_key[key] = {**lead, "sources": [lead.get("source")], "all_ids": [lead.get("id")]}
            continue
        merged = by_key[key]
        merged["sources"].append(lead.get("source"))
        merged["all_ids"].append(lead.get("id"))
        for field in ("references", "patch_links", "cwes", "affected_files",
                      "affected_functions", "patched_versions", "vulnerable_version_range"):
            seen = {json.dumps(x, sort_keys=True) if isinstance(x, dict) else x
                    for x in (merged.get(field) or [])}
            for item in lead.get(field) or []:
                marker = json.dumps(item, sort_keys=True) if isinstance(item, dict) else item
                if marker not in seen:
                    merged.setdefault(field, []).append(item)
                    seen.add(marker)
        for field in ("cvss_vector", "cvss_score", "wp_plugin_slug", "affected_product",
                      "version_range", "repo_hint", "description", "ghsa_type", "severity"):
            if not merged.get(field) and lead.get(field):
                merged[field] = lead[field]
        if not merged.get("published") or (lead.get("published") and
                                           lead["published"] < merged["published"]):
            merged["published"] = lead.get("published")
    return list(by_key.values())


def score_lead(lead, wp_map, attention, args):
    wp_meta = None
    slug = lead.get("wp_plugin_slug") or common.extract_wp_slug(lead)
    cve = (lead.get("cve_id") or lead.get("id") or "").upper()
    if wp_map:
        wp_meta = (wp_map.get("by_cve") or {}).get(cve)
        if not wp_meta and slug:
            wp_meta = (wp_map.get("plugins") or {}).get(slug)

    evidence = common.patch_evidence(lead, min_strength=args.floor)
    if not evidence["any"]:
        return None, "no_patch_evidence"

    grade = {2: ("diffable", 2), 1: ("named_version", 1), 0: ("pointer_only", 0)}.get(
        evidence["best"], ("none", 0))

    cls, band, class_source = impact_class(lead)
    reach, reach_source = reachability(lead)
    exp, installs, exp_source = exposure(lead, wp_meta)
    lag, age_days = patch_lag(lead, wp_meta)
    quiet, quiet_source, quiet_reasons = stealth(lead, attention)
    sh = self_hosted(lead, args.self_hosted_weight)
    cb = cvss_band(lead)

    score = exp + lag + band + reach + quiet + sh + cb + grade[1]
    best = common.strongest_patch_link(lead)

    reasons = [
        f"impact: {cls} (band {band}, via {class_source})",
        f"reachability {reach}/3 via {reach_source}",
        f"exposure {exp}/4 ({'installs=' + str(installs) if installs is not None else exp_source})",
        f"patch age {age_days}d -> lag {lag}/3",
        f"attention: {quiet_source} -> stealth {quiet}/3" + (f" ({'; '.join(quiet_reasons)})" if quiet_reasons else ""),
        f"patch evidence: {grade[0]}",
    ]
    if wp_meta and wp_meta.get("plugin_status") == "closed_or_removed":
        reasons.append("plugin removed from the directory: nobody will ever ship a fix")
    if wp_meta and wp_meta.get("slug_verified") is False:
        reasons.append("! slug guessed from prose and does not match the plugin name")

    return {
        "id": cve or lead.get("id"),
        "other_ids": [i for i in lead.get("all_ids") or [] if i and i != cve],
        "sources": lead.get("sources"),
        "slug": slug,
        "product": wp_meta.get("advisory_product") if wp_meta else lead.get("affected_product"),
        "vuln_version": (wp_meta or {}).get("vuln_version")
                       or (lead.get("version_range") or {}).get("through"),
        "fixed_version_candidate": (wp_meta or {}).get("fixed_version_candidate"),
        "plugin_status": (wp_meta or {}).get("plugin_status"),
        "active_installs": installs,
        "impact_class": cls,
        "payout_band": band,
        "cvss_score": lead.get("cvss_score"),
        "cvss_vector": lead.get("cvss_vector"),
        "cwes": lead.get("cwes"),
        "age_days": age_days,
        "score": score,
        "scorecard": {
            "impact_class": band, "reachability": reach, "exposure": exp, "patch_lag": lag,
            "stealth": quiet, "self_hosted": sh, "cvss_band": cb, "patch_grade": grade[1],
        },
        "score_sources": {
            "impact_via": class_source, "reachability_via": reach_source,
            "exposure_via": exp_source, "attention_via": quiet_source, "patch_grade": grade[0],
        },
        "patch_ref": (best or {}).get("url") or (best or {}).get("value"),
        "patch_kind": (best or {}).get("kind"),
        "repo_hint": lead.get("repo_hint"),
        "html_url": lead.get("html_url"),
        "summary": common.truncate(lead.get("summary"), args.summary_width),
        "score_reasons": reasons,
    }, None


def dedupe_final(rows):
    """Deterministic order: score, then installs, impact, reachability, freshness, id."""
    seen, out = set(), []
    ordered = sorted(rows, key=lambda r: (
        -r["score"],
        -(r["active_installs"] or 0),
        -r["payout_band"],
        -r["scorecard"]["reachability"],
        r["age_days"] if r["age_days"] is not None else 1e9,
        r["id"],
    ))
    for row in ordered:
        if row["id"] in seen:
            continue
        seen.add(row["id"])
        out.append(row)
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--in", dest="infiles", nargs="+", required=True)
    ap.add_argument("--wp", default="", help="leads_wp.json from fetch_wordpress.py")
    ap.add_argument("--attention", default="", help="attention.json from fetch_attention.py")
    ap.add_argument("--out", default="triaged.json")
    ap.add_argument("--floor", default="moderate", choices=["weak", "moderate", "strong"],
                    help="minimum patch-evidence strength (strong = only diffable)")
    ap.add_argument("--self-hosted-weight", type=int, default=2,
                    help="0 disables the self-hosted bias (for SaaS/cloud research)")
    ap.add_argument("--top", type=int, default=25, help="rows in table.md / csv")
    ap.add_argument("--only-new", dest="only_new", action="store_true",
                    help="keep only CVEs absent from state/leads.jsonl before this run "
                         "(the daily loop: yesterday's leads are already triaged)")
    ap.add_argument("--min-installs", type=int, default=0)
    ap.add_argument("--summary-width", type=int, default=200)
    ap.add_argument("--no-kev-drop", dest="drop_kev", action="store_false", default=True,                    help="keep KEV-listed CVEs in the ranking instead of quarantining them")
    args = ap.parse_args()

    common.load_env()
    raw = []
    per_file = {}
    unreadable = []
    for path in args.infiles:
        items, why = common.read_leads(path)
        if why:
            print(f"! {path}: {why}" + ("" if items else " -- read 0, which is NOT "
                                        "'no leads found'"), file=sys.stderr)
        if not items and why:
            unreadable.append(path)
        per_file[path] = items
        raw.extend(items)

    # Corpora are read back with the assumption that an id is a string (.upper(), dict keys,
    # os.path.join, ledger lookups). A feed could hand back a list/dict/number id, so ids are
    # coerced once here instead of at each of the dozen places that later touch one; an id
    # that cannot become a string falls through to the idless drop below.
    for r in raw:
        r["id"] = common.str_id(r.get("id"))
        if r.get("cve_id") is not None:
            r["cve_id"] = common.str_id(r.get("cve_id"))

    idless = sum(1 for r in raw if not r.get("id"))
    if idless:
        raw = [r for r in raw if r.get("id")]
        print(f"! dropped {idless} lead(s) with no id -- they cannot be deduped, tracked in "
              "the ledger, or logged by log_lead.py, so counting them as leads would be a lie",
              file=sys.stderr)
    if unreadable and not raw:
        print(f"! every --in file failed to load ({', '.join(unreadable)}): nothing at all is "
              "being scored. Not continuing with an empty ranking.", file=sys.stderr)
        raise SystemExit(2)
    if unreadable:
        print(f"! scoring a PARTIAL input -- {len(unreadable)} file(s) unreadable "
              f"({', '.join(unreadable)}); whatever was in them is missing from this ranking",
              file=sys.stderr)

    wp_map = attention = None
    if args.wp:
        try:
            with open(args.wp) as f:
                wp_map = json.load(f)
        except (OSError, ValueError) as e:
            print(f"! could not load --wp {args.wp}: {e} (scoring without install counts)",
                  file=sys.stderr)
    if args.attention:
        try:
            with open(args.attention) as f:
                attention = (json.load(f) or {}).get("watched")
        except (OSError, ValueError) as e:
            print(f"! could not load --attention {args.attention}: {e} "
                  f"(every lead will be scored as 'unverified', i.e. stealth 1)", file=sys.stderr)

    leads = merge_leads(raw)
    print(f"Merged {len(raw)} raw leads -> {len(leads)} unique CVEs "
          f"(sources: {', '.join(f'{p}={len(v)}' for p, v in per_file.items())})")

    scored, dropped = [], 0
    for lead in leads:
        row, why = score_lead(lead, wp_map, attention, args)
        if row is None:
            dropped += 1
            continue
        if args.min_installs and (row["active_installs"] or 0) < args.min_installs \
                and row["plugin_status"] != "closed_or_removed":
            continue
        scored.append(row)

    quarantined = []
    if args.drop_kev:
        quarantined = [r for r in scored if r["score_sources"]["attention_via"] == "kev"]
        scored = [r for r in scored if r["score_sources"]["attention_via"] != "kev"]

    scored = dedupe_final(scored)

    # Read the ledger BEFORE appending this run to it, so 'seen' means 'in a previous run'.
    # The append-only ledger already stamps a _ts per row, so the run memory needs no second
    # state file that could drift out of agreement with the first.
    ledger = common.ledger_index()
    prior_run = common.last_run_utc(ledger)
    new_count = 0
    for r in scored:
        entry = ledger.get(r["id"])
        r["first_seen"] = entry["first_seen"] if entry else common.now_utc()
        r["seen_runs"] = entry["times"] if entry else 0
        r["is_new"] = entry is None
        new_count += 1 if r["is_new"] else 0

    if args.only_new:
        scored = [r for r in scored if r["is_new"]]
        # The daily loop runs on quiet days too. --only-new writes beside the main files,
        # never over them, so an empty slice cannot wipe the scored set that handle.py and
        # analyze_patch.py read.
        if args.out == "triaged.json":
            args.out = "triaged_new.json"
        table_name, csv_name = "table_new.md", "leads_new.csv"
    else:
        table_name, csv_name = "table.md", "leads.csv"

    if not scored and not args.only_new:
        print("! nothing scored -- refusing to overwrite triaged.json / table.md / leads.csv "
              "with an empty set. Those three are what handle.py and analyze_patch.py read, so "
              "blanking them looks like a quiet day and is actually a lost ranking. Check "
              "--floor (now %s) and the --in files; use --only-new for a new-only slice or "
              "--out to score into a separate file." % args.floor, file=sys.stderr)
        raise SystemExit(1)

    with open(args.out, "w") as f:
        json.dump(scored, f, indent=2)

    rows = []
    for rank, r in enumerate(scored[:args.top], 1):
        rows.append({
            "#": rank, "CVE": r["id"], "score": r["score"], "impact": r["impact_class"],
            "new": "NEW" if r["is_new"] else f"since {r['first_seen'][:10]}",
            "installs": r["active_installs"] if r["active_installs"] is not None else "-",
            "plugin": r["plugin_status"] or "-", "age_d": r["age_days"],
            "slug": r["slug"] or "-", "vuln_ver": r["vuln_version"] or "-",
            "fix_ver": r["fixed_version_candidate"] or "-", "patch": r["patch_kind"] or "-",
            "cvss": r["cvss_score"], "summary": r["summary"],
        })
    common.write_csv(rows, csv_name)
    common.write_markdown_table(rows, table_name, "N-day leads (highest first)",
                                note=f"floor={args.floor}  merged={len(leads)}  "
                                     f"dropped_no_patch_evidence={dropped}  "
                                     f"kev_quarantined={len(quarantined)}  "
                                     f"scored={len(scored)}"
                                     + ("  [NEW-ONLY slice]" if args.only_new else ""))
    path, count = common.write_jsonl_append(scored)

    print(f"\nGate report (this is where the old scorer silently lost 98% of leads):")
    print(f"  floor={args.floor}: {len(scored)} scored, {dropped} dropped for no patch evidence")
    if prior_run:
        print(f"  run memory: last run {prior_run}; {new_count} of these are NEW since then, "
              f"{len(scored) - new_count} carried over from earlier runs")
    else:
        print("  run memory: no state/leads.jsonl before this run -- this is the first pass, "
              "so nothing can be called new")
    grades = {}
    for r in scored:
        grades[r["score_sources"]["patch_grade"]] = grades.get(r["score_sources"]["patch_grade"], 0) + 1
    print(f"  patch grades: {grades}")
    if scored:
        spread = sorted({r["score"] for r in scored}, reverse=True)
        print(f"  score range: {scored[0]['score']} down to {scored[-1]['score']} "
              f"across {len(spread)} distinct values")
        if len(spread) < 3:
            print("! ranking is nearly flat -- check that --wp and --attention were supplied",
                  file=sys.stderr)
    print(f"\nTop {min(args.top, len(scored))}:")
    for r in rows[:args.top]:
        print(f"  [{r['score']:>2}] {r['CVE']:<16} {common.truncate(r['impact'], 26):<26} "
              f"installs={str(r['installs']):>9}  slug={r['slug']}")
    if quarantined:
        print(f"\n! quarantined {len(quarantined)} KEV-listed CVE(s): "
              f"{', '.join(q['id'] for q in quarantined[:8])}", file=sys.stderr)
    label = "NEW-only slice" if args.only_new else "full"
    print(f"\n-> {args.out} ({label}), {csv_name}, {table_name}, {path} (+{count} rows)")


if __name__ == "__main__":
    main()
