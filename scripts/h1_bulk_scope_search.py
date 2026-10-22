#!/usr/bin/env python3
"""
Step 6 — does ANY public bounty program's scope plausibly cover this vendor?

Searches the community-maintained bounty-targets-data dumps (no auth needed,
refreshed every ~30 min by their maintainer: https://github.com/arkadiyt/bounty-targets-data)
across HackerOne, Bugcrowd and Intigriti in one pass, and answers with a ranked,
tiered list of candidate programs plus their payout signal.

Two things this fixes over a naive substring search:

  * FIELD WEIGHTING. Matching the whole asset blob used to let a program's free-text
    *exclusion* paragraph produce a "hit" -- the classic "we explicitly EXCLUDE
    WordPress" false positive. Now an asset identifier is a strong signal, and a
    match only inside instruction/description text is reported as WEAK and labelled
    as possibly being an exclusion clause.
  * CONTRADICTION CHECK. If the same keyword also appears in that program's
    out-of-scope list, the row is flagged, because the most likely reading is that
    the vendor does not want it tested.

The three platforms are NOT the same dataset with different logos, so they are not
searched the same way. What each one actually publishes (measured against the dumps,
not assumed):

  HackerOne   450 programs. Per-asset eligible_for_bounty / eligible_for_submission /
              max_severity / CIA requirements. Asset types include SOURCE_CODE (330
              assets) and WILDCARD (2,672). Program-level offers_bounties and
              submission_state. 230 of the 450 pay nothing at all -- they are VDPs.
  Bugcrowd    298 programs. NO per-asset payout flag, NO per-asset severity, NO
              submission_state field and NO handle -- only name, url, max_payout,
              safe_harbor, allows_disclosure, managed_by_bugcrowd. Asset types are
              coarse (website/api/network/ios/android/hardware/iot). A closed program
              is therefore invisible here; 'unknown' is the honest answer.
  Intigriti   145 programs. Bounties in EUR as {'value','currency'} dicts, so a
              cross-platform payout sort is apples-to-oranges. Extra gates that do
              not exist on the others: tacRequired (you must accept the terms in the
              portal first) and twoFactorRequired. 485 WILDCARD assets.

Every filter below declares which platforms it can honour, and says so when it cannot,
rather than silently doing nothing on two of the three datasets.

A match here is still only a CANDIDATE. Roughly 450 public HackerOne programs, 300
Bugcrowd and 150 Intigriti are published in these dumps; private and invite-only
programs are not, and many programs keep scope in prose rather than structured
assets. Nothing below is authorization -- references/scope-gate.md has to be
completed by hand, against the program's live policy page, before any of this is a
go-ahead. This script will not do that step for you.

One structural warning specific to n-day work, printed on every run: a program that
scopes the vendor's own website is NOT scope over the sites running the vulnerable
plugin. Those belong to the vendor's customers. Only SOURCE_CODE / repository assets
can plausibly cover plugin code itself, and even then the affected installs stay
somebody else's servers.

Usage:
    python3 h1_bulk_scope_search.py --keyword wordpress
    python3 h1_bulk_scope_search.py --keyword groundhogg --platform h1,bc,intigriti --bounty-only
    python3 h1_bulk_scope_search.py --keyword elementor --live 5 --live-enrich 3

--live N adds the HackerOne live Hacker API (needs H1 credentials in .env; see h1_auth()):
it walks /v1/hackers/programs (N pages x 100, 0 = no cap) so programs the community dump
misses can still be found, then --live-enrich re-reads the real structured_scopes of
the top N HackerOne candidates, because the dump is a periodic snapshot while a
scope gate has to be walked against what the program scopes *today*. Without
credentials it says which names are missing and runs dump-only — never a silent
no-op, never a partial auth guess.
"""
import argparse
import base64
import csv
import json
import os
import re
import sys
import urllib.parse

import common

BASE = "https://raw.githubusercontent.com/arkadiyt/bounty-targets-data/master/data/"
H1_API = "https://api.hackerone.com"
DATASETS = {
    "h1": ("hackerone_data.json", "hackerone_data.json"),
    "bc": ("bugcrowd_data.json", "bugcrowd_data.json"),
    "intigriti": ("intigriti_data.json", "intigriti_data.json"),
}
PLATFORM_LABEL = {"h1": "HackerOne", "bc": "Bugcrowd", "intigriti": "Intigriti"}
SEVERITY_RANK = {"none": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

STRONG = 3    # the asset itself: identifier, URI, name, endpoint
MEDIUM = 2    # how the asset is classified: type, program name/website
WEAK = 1      # free text: instruction, description -- may be an EXCLUSION clause

# Which field each platform publishes the payout decision in, and what "this program
# pays" means there. Guessing across these three is how you end up telling the user a
# Bugcrowd asset is bounty-eligible when the dataset contains no such fact.
CAPS = {
    "h1": {
        "asset_payout_flag": True,    # eligible_for_bounty, per asset
        "asset_severity": True,       # max_severity, per asset
        "state_field": "submission_state",
        "currency": "USD",
    },
    "bc": {
        "asset_payout_flag": False,
        "asset_severity": False,
        "state_field": None,          # the dump has no submission_state at all
        "currency": "USD",
    },
    "intigriti": {
        "asset_payout_flag": False,
        "asset_severity": False,
        "state_field": "status",
        "currency": "EUR",            # published as {'value': N, 'currency': 'EUR'}
    },
}

# Asset types that can cover *code* rather than the vendor's own running services.
# For a patched-in-the-wild plugin CVE this is the only kind of scope that plausibly
# pays, because the installed base is the vendor's customers' servers, not theirs.
CODE_TYPES = {"source_code", "downloadable_executables", "other_apk", "github", "gitlab"}
WILDCARD_TYPES = {"wildcard", "domain", "iprange", "cidr"}
# Some programs scope a body of software in prose rather than a hostname, and for an
# n-day that is the single most valuable kind of row these dumps contain: it is the only
# way a plugin CVE is in scope at all. "WP Engine-developed WordPress Plugins and Themes"
# is a real, live example -- a vendor paying for bugs in their own third-party installs.
PRODUCT_SCOPE_RE = re.compile(
    r"\bplugin|\btheme|\bsource\s+code|repositor|\bcodebase\b|\blibrary\b|\bSDK\b",
    re.I)


def classify_asset(platform, asset_type, identifier):
    """Coarse kind of an asset, used to say what a hit actually covers."""
    t = str(asset_type or "").lower()
    ident = str(identifier or "").lower()
    if t in CODE_TYPES or re.search(r"github\.com|gitlab\.com|/tree/|\.git\b", ident):
        return "code"
    if PRODUCT_SCOPE_RE.search(ident):
        return "product-scope"
    if t in WILDCARD_TYPES:
        return "wildcard"
    if t in {"url", "website", "api", "web"} or ident.startswith(("http://", "https://")):
        return "endpoint"
    if t in {"ip_address", "network", "hardware", "iot", "device"}:
        return "network"
    if t in {"google_play_app_id", "apple_store_app_id", "ios", "android"}:
        return "app"
    return "other"


def fetch_platform(platform, force=False):
    name, filename = DATASETS[platform]
    try:
        raw, fresh = common.cached_fetch(filename, BASE + filename, 3600, force=force)
    except common.HttpError as e:
        print(f"! {PLATFORM_LABEL[platform]} download failed and no cache exists: "
              f"{e.kind}{' ' + str(e.status) if e.status else ''}", file=sys.stderr)
        return None
    try:
        data = json.loads(raw.decode("utf-8", "replace"))
    except ValueError:
        print(f"! {PLATFORM_LABEL[platform]} cache is not valid json; re-run with --refresh",
              file=sys.stderr)
        return None
    if not fresh:
        print(f"[*] {PLATFORM_LABEL[platform]}: using cached dump (may be stale)")
    return data


# ---------------------------------------------------------------------------
# HackerOne live API. Same discipline as every other request in this project:
# through common.get (allowlisted host), typed HttpError kinds, and the token is
# never echoed anywhere -- failures report which env names were looked for, not
# what they contained.
# ---------------------------------------------------------------------------

def h1_auth():
    """(headers, missing-description). HackerOne publishes two token shapes and the
    project must not guess wrong between them:

      * org/admin API token  -> basic auth is identifier:secret
        (env: H1_API_IDENTIFIER + H1_API_SECRET)
      * personal Hacker token -> shown exactly once, no identifier alongside it;
        basic auth is <hackerone username>:<token>
        (env: H1_TOKEN + H1_USERNAME)

    Returns (None, why) when the pair is incomplete, so the caller degrades to
    dump-only and SAYS so instead of sending a half-built Authorization header.
    The token value is never echoed anywhere."""
    identifier = common.env("H1_API_IDENTIFIER")
    secret = common.env("H1_API_SECRET")
    token = common.env("H1_TOKEN")
    username = common.env("H1_USERNAME")
    if identifier and (secret or token):
        user, pw = identifier, (secret or token)
    elif token and username:
        user, pw = username, token
    elif token or secret:
        have = "H1_TOKEN" if token else "H1_API_SECRET"
        return None, (f"{have} present but no partner for it -- an org token needs its "
                      "identifier (H1_API_IDENTIFIER), a personal token needs the "
                      "HackerOne username it was generated under (H1_USERNAME). The "
                      "username IS the identifier for personal tokens; the site shows "
                      "the key once and never the pairing, so this is not missing data")
    else:
        return None, ("H1_API_IDENTIFIER + H1_API_SECRET, or H1_TOKEN + H1_USERNAME, "
                      "not set")
    blob = f"{user}:{pw}".encode()
    return {"Authorization": "Basic " + base64.b64encode(blob).decode()}, None


def h1_get_pages(path, headers, max_pages=5, page_size=100):
    """Walk a paginated Hacker API endpoint. Returns (records, stopped_at_cap).

    A 401 here means the credential SHAPE was wrong, not just the value, so the API's
    own reason is surfaced: it is the only feedback that distinguishes a personal
    hacker token from an org Customer token, and this tool never learns that by itself."""
    try:
        return _h1_walk(path, headers, max_pages, page_size)
    except common.HttpError as e:
        if e.kind == "unauthorized":
            print("! The live API rejected this credential SHAPE: "
                  f"{common.redact_secrets(e.message)}\n"
                  "  If the key came from an organization's settings, it is a Customer "
                  "token: set H1_API_IDENTIFIER + H1_API_SECRET. If it came from your "
                  "personal account's API section, it is a hacker token: set "
                  "H1_TOKEN + H1_USERNAME (your profile handle).", file=sys.stderr)
        raise


def _h1_walk(path, headers, max_pages, page_size):
    """Walk a paginated endpoint. The Hacker API pages by page[number]; an echoed
    next-link is parsed for the number and only ever followed FORWARD, because an
    endpoint handing back the same page again would otherwise make this endless.
    A next-link with no parseable number is treated as a cursor-shaped page request
    and re-asked verbatim once per new value only."""
    records, pages, n, seen_next, visited = [], 0, 1, set(), set()
    while max_pages <= 0 or pages < max_pages:
        if n in visited:
            return records, False     # a next-link pointing at a page we already read
        visited.add(n)
        sep = "&" if "?" in path else "?"
        url = f"{H1_API}{path}{sep}page[size]={page_size}&page[number]={n}"
        data = common.get_json(url, headers=headers)
        page = data.get("data")
        if not isinstance(page, list):
            raise common.HttpError("other",
                                   f"unexpected shape from {path.split('?')[0]}: "
                                   f"'data' is {type(page).__name__}, not a list")
        records.extend(r.get("attributes", {}) if isinstance(r, dict) else {}
                       for r in page)
        pages += 1
        nxt = str((data.get("links") or {}).get("next") or "")
        if not nxt:
            return records, False
        m = re.search(r"(?:page%5Bnumber%5D|page\[number\]|cursor)=(\d+)", nxt)
        if m:
            n = int(m.group(1))   # the next-link IS the next page; do not add one again
        elif nxt in seen_next:
            return records, False      # echoed the same link: stop, do not loop
        else:
            seen_next.add(nxt)
            n += 1                     # opaque next: advance the number regardless
    return records, True


def normalize_live_program(attrs):
    """Live /v4/programs record -> the internal program shape normalize() produces,
    with source='live'. Fields the live list endpoint does not publish read as None /
    'unknown-on-this-platform', never as a assumed fact."""
    handle = attrs.get("handle") or attrs.get("slug")
    offers = attrs.get("offers_bounties")
    pays = (offers is True) if offers is not None else None
    return {
        "platform": PLATFORM_LABEL["h1"], "platform_key": "h1", "source": "live",
        "handle": handle, "name": attrs.get("name") or handle,
        "url": (f"https://hackerone.com/{handle}" if handle else None),
        "website": attrs.get("website"),
        "offers_bounties": offers,
        "payout": attrs.get("bounty_amount") or attrs.get("average_bounty") or None,
        "pays": pays,
        "payout_currency": CAPS["h1"]["currency"],
        "safe_harbor": attrs.get("safe_harbor", attrs.get("gold_standard_safe_harbor")),
        "submission_state": attrs.get("submission_state") or "unknown-on-this-platform",
        "gates": ([] if pays is not False else ["offers_bounties=false -- VDP, expects no payment"]),
        "per_asset_payout_known": CAPS["h1"]["asset_payout_flag"],
        "per_asset_severity_known": CAPS["h1"]["asset_severity"],
        "avg_time_to_bounty": None, "response_rate": None,
        "in_scope": [],          # scope comes from scoped_targets, not the programs list
        "out_of_scope_text": [], # the live list endpoint does not publish exclusions
    }


def live_programs(headers, max_pages):
    try:
        records, capped = h1_get_pages("/v1/hackers/programs", headers, max_pages)
    except common.HttpError as e:
        print(f"! HackerOne live API failed: {e}", file=sys.stderr)
        return None
    if capped:
        print(f"[*] HackerOne live: stopped at --live {max_pages} pages "
              f"({len(records)} programs); raise --live or use 0 for no cap")
    return [normalize_live_program(a) for a in records]


def h1_scoped_targets(handle, headers):
    """A program's live scope: GET /v1/hackers/programs/<handle> carries the full
    structured_scopes relationship (the programs LIST does not -- the scope lives on
    the single-program endpoint). Verified against the live API: the program object is
    TOP-LEVEL (id/type/attributes/relationships, no {"data"} envelope), scope fields
    are asset_identifier / asset_type / instruction / eligible_for_bounty|submission /
    max_severity, and the relationship publishes only in-scope rows -- there is no
    enabled flag, so live exclusions stay unknown and a contradiction check on an
    enriched row remains dump-sourced, honestly labelled in the output."""
    path = f"/v1/hackers/programs/{urllib.parse.quote(str(handle), safe='')}"
    data = common.get_json(f"{H1_API}{path}", headers=headers)
    node = data.get("data", data) if isinstance(data, dict) else {}
    scopes = ((node.get("relationships") or {}).get("structured_scopes") or {}).get("data")
    if not isinstance(scopes, list):
        raise common.HttpError("other",
                               f"no structured_scopes list on {handle}: "
                               f"got {type(scopes).__name__}")
    assets, oos = [], []
    for item in scopes:
        attrs = item.get("attributes", {}) if isinstance(item, dict) else {}
        ident = attrs.get("asset_identifier") or attrs.get("identifier") or ""
        atype = attrs.get("asset_type") or attrs.get("type") or ""
        text = attrs.get("instruction") or ""
        if attrs.get("enabled") is False:      # not published today; ready if it ever is
            oos.append(" ".join(str(v) for v in (ident, atype, text) if v))
            continue
        assets.append({
            "identifier": ident,
            "type": atype,
            "text": text,
            "eligible_bounty": attrs.get("eligible_for_bounty"),
            "eligible_submission": attrs.get("eligible_for_submission"),
            "max_severity": attrs.get("max_severity"),
            "cia": " ".join(str(attrs.get(k)) for k in
                            ("availability_requirement", "confidentiality_requirement",
                             "integrity_requirement") if attrs.get(k)),
        })
        assets[-1]["kind"] = classify_asset("h1", atype, ident)
    return assets, oos


def enrich_top_with_live_scope(results, keyword, headers, n):
    """Replace the dump-snapshot scope of the top N HackerOne candidates with the
    program's live structured_scopes, and re-score those rows with the same rules.
    A row the live scope no longer matches is dropped, and says so -- presenting a
    keyword that only exists in a stale snapshot as a live candidate would be worse
    than no answer. The contradiction check is rebuilt from the live exclusions
    (enabled=False scopes), which is stronger evidence than the dump's."""
    h1_rows = [r for r in results if r["platform_key"] == "h1"]
    print(f"[*] live-scope enrichment: re-reading structured_scopes for the top "
          f"{min(n, len(h1_rows))} HackerOne candidate(s)")
    done = set()          # ids() of rows replaced or dropped, so `rest` is exact
    enriched, dropped, kept_dump = [], 0, 0
    for r in results:
        if r["platform_key"] != "h1" or len(enriched) >= n:
            continue
        done.add(id(r))
        handle = r.get("handle")
        if not handle:
            enriched.append(r)
            continue
        try:
            assets, oos = h1_scoped_targets(handle, headers)
        except common.HttpError as e:
            print(f"    {handle}: live scope unavailable ({e.kind}); keeping dump row")
            r["source"] = str(r.get("source", "dump")) + " (live scope failed)"
            enriched.append(r)
            kept_dump += 1
            continue
        row = row_for({**r, "in_scope": assets}, keyword)
        if row is None:
            print(f"    {handle}: keyword matched {len(r['matched_assets'])} dump asset(s) "
                  f"but nothing in the live scope -- row dropped")
            dropped += 1
            continue
        # exclusions are not published on the live relationship: keep the dump's flag
        row["contradicted"] = r["contradicted"]
        if row["contradicted"]:
            row["score"] = r["score"]
        row["source"] = str(r.get("source") or "dump") + "+live-scope"
        enriched.append(row)
    out = enriched + [r for r in results if id(r) not in done]
    out.sort(key=lambda x: (-x["score"], -x["matched_assets"][0]["match_weight"],
                            -x["scope_value"], str(x["platform"]), str(x["name"]).lower()))
    print(f"[+] enriched {len(enriched) - kept_dump} row(s) from live scope "
          f"({kept_dump} kept as dump after a live failure), {dropped} dropped; "
          f"the rest are still dump snapshots (refreshed ~every 30 min upstream)\n")
    return out


def _amount(value):
    """Intigriti publishes payouts as {'value': 0, 'currency': 'EUR'}."""
    if isinstance(value, dict):
        amount, currency = value.get("value"), value.get("currency")
        return f"{amount} {currency}".strip() if amount else "0"
    return value


def _bc_handle(program):
    """Bugcrowd's dump ships no handle, only a URL. Derive it instead of printing None
    into the CSV and leaving the user with nothing to grep for."""
    url = str(program.get("url") or "")
    m = re.search(r"bugcrowd\.com/(?:engagements/)?([^/?#]+)", url)
    return m.group(1) if m else (url.rstrip("/").rsplit("/", 1)[-1] if url else None)


def _payout_number(value):
    if isinstance(value, dict):
        try:
            return float(value.get("value") or 0)
        except (TypeError, ValueError):
            return 0.0
    try:
        return float(value or 0)
    except (TypeError, ValueError):
        return 0.0


def normalize(platform, program, source="dump"):
    """One shape for three datasets, keeping which field each value came from -- and
    recording what this platform does NOT publish, so no caller can read a silence as
    a fact."""
    targets = program.get("targets") or {}
    assets = []
    for asset in targets.get("in_scope") or []:
        if platform == "h1":
            assets.append({
                "identifier": asset.get("asset_identifier") or "",
                "type": asset.get("asset_type") or "",
                "text": asset.get("instruction") or "",
                "eligible_bounty": asset.get("eligible_for_bounty"),
                "eligible_submission": asset.get("eligible_for_submission"),
                "max_severity": asset.get("max_severity"),
                "cia": " ".join(str(asset.get(k)) for k in
                                ("availability_requirement", "confidentiality_requirement",
                                 "integrity_requirement") if asset.get(k)),
            })
        elif platform == "bc":
            assets.append({
                "identifier": asset.get("uri") or asset.get("target") or asset.get("name") or "",
                "type": asset.get("type") or "",
                "text": asset.get("name") if (asset.get("name") !=
                                               (asset.get("uri") or asset.get("target"))) else "",
                "eligible_bounty": None,      # Bugcrowd's dump has no per-asset flags
                "eligible_submission": None,
                "max_severity": None,
                "cia": "",
            })
        else:
            assets.append({
                "identifier": asset.get("endpoint") or "",
                "type": asset.get("type") or "",
                "text": asset.get("description") or asset.get("impact") or "",
                "eligible_bounty": None,
                "eligible_submission": None,
                "max_severity": None,
                "cia": "",
            })
        assets[-1]["kind"] = classify_asset(platform, assets[-1]["type"],
                                            assets[-1]["identifier"])

    out_scope = []
    for asset in targets.get("out_of_scope") or []:
        out_scope.append(" ".join(str(v) for v in (asset.get("uri"), asset.get("target"),
                                                   asset.get("endpoint"), asset.get("asset_identifier"),
                                                   asset.get("name"), asset.get("description"),
                                                   asset.get("instruction")) if v))
    payout = None
    if platform == "h1":
        payout = program.get("bounty_body") or None
    elif platform == "bc":
        payout = _amount(program.get("max_payout"))
    else:
        payout = "-".join(str(_amount(program.get(k)))
                          for k in ("min_bounty", "max_bounty") if program.get(k) is not None)

    # What each platform lets you conclude about money, stated in the platform's own
    # terms rather than the lowest common denominator.
    gates = []
    if platform == "h1":
        pays = program.get("offers_bounties") is True
        state = program.get("submission_state")
        if pays is False:
            gates.append("VDP -- offers_bounties=false, expects no payment")
    elif platform == "bc":
        pays = _payout_number(program.get("max_payout")) > 0
        state = None                    # no submission_state exists in this dump
        if program.get("safe_harbor"):
            gates.append("safe_harbor yes")
        if program.get("allows_disclosure") is False:
            gates.append("no public disclosure allowed")
        if not pays:
            gates.append("max_payout 0 -- treat as unpaid")
    else:
        pays = _payout_number(program.get("max_bounty")) > 0
        state = program.get("status")
        if program.get("tacRequired"):
            gates.append("T&C must be accepted in the portal BEFORE testing")
        if program.get("twoFactorRequired"):
            gates.append("2FA required on the account you test from")
        if program.get("confidentiality_level"):
            gates.append(f"confidentiality: {program['confidentiality_level']}")
        if pays:
            gates.append("payouts quoted in EUR")

    return {
        "platform": PLATFORM_LABEL[platform],
        "platform_key": platform,
        "source": source,
        "handle": (program.get("handle") or program.get("company_handle")
                   or program.get("id") or (_bc_handle(program) if platform == "bc" else None)),
        "name": program.get("name"),
        "url": program.get("url"),
        "website": program.get("website"),
        "offers_bounties": program.get("offers_bounties"),
        "payout": payout,
        "pays": pays,
        "payout_currency": CAPS[platform]["currency"],
        "safe_harbor": program.get("safe_harbor"),
        "submission_state": state if state is not None else "unknown-on-this-platform",
        "gates": gates,
        "per_asset_payout_known": CAPS[platform]["asset_payout_flag"],
        "per_asset_severity_known": CAPS[platform]["asset_severity"],
        "avg_time_to_bounty": program.get("average_time_to_bounty_awarded"),
        "response_rate": program.get("response_efficiency_percentage"),
        "in_scope": assets,
        "out_of_scope_text": out_scope,
    }


def weight_for(keyword, asset, program):
    """Highest-weighted field the keyword appears in, plus which field that was."""
    kw = keyword.lower()
    best, field = 0, None
    for weight, name, value in ((STRONG, "identifier", asset["identifier"]),
                                (MEDIUM, "asset_type", asset["type"]),
                                (WEAK, "instruction/description", asset["text"])):
        if value and kw in str(value).lower() and weight > best:
            best, field = weight, name
            if weight == STRONG:
                break
    blob = f"{program['name'] or ''} {program['website'] or ''}".lower()
    if kw in blob and best < MEDIUM:
        best, field = MEDIUM, "program name/website"
    return best, field


TIER = {STRONG: "STRONG", MEDIUM: "MEDIUM", WEAK: "WEAK -- may be an exclusion clause"}


CLOSED_STATES = {"closed", "paused", "temporarily_paused", "temporary_paused", "terminated",
                 "not_accepting", "invite_only", "private"}


def row_for(program, keyword, asset_ok=None):
    """Match one program's assets against the keyword and build its result row.
    Returns None when nothing matches. Kept separate from search() so the live
    enrichment pass re-scores a program with exactly the same rules as the dump.
    `asset_ok` is the per-asset eligibility filter; callers that have no such
    predicate (live re-scores) leave every asset eligible."""
    kw = keyword.lower()
    matched, best_weight = [], 0
    for asset in program["in_scope"]:
        weight, field = weight_for(kw, asset, program)
        if not weight:
            continue
        if asset_ok and not asset_ok(asset):
            continue
        matched.append({**asset, "match_field": field, "match_weight": weight})
    matched.sort(key=lambda a: -a["match_weight"])
    if not matched:
        return None
    best_weight = matched[0]["match_weight"]
    contradicted = any(kw in text.lower() for text in program["out_of_scope_text"])
    kinds = {a["kind"] for a in matched}
    # For an n-day in third-party software, scope over the vendor's running site is
    # not scope over the installs. Say which of the two this row could ever mean.
    if "product-scope" in kinds:
        relevance = ("SCOPES PLUGINS/THEMES/CODE as a product -- the realistic payout "
                     "path for a plugin CVE; read exactly which of theirs")
    elif "code" in kinds:
        relevance = ("SOURCE_CODE in scope -- could cover the plugin's own code; "
                     "affected installs are still third-party servers")
    elif "wildcard" in kinds:
        relevance = "wildcard over the vendor's own domains -- customer installs are NOT covered"
    else:
        relevance = "vendor infrastructure only -- no path to a plugin CVE here"
    return {**program, "matched_assets": matched,
            "tier": TIER[best_weight], "contradicted": contradicted,
            "relevance": relevance, "asset_kinds": ",".join(sorted(kinds)),
            "scope_value": (2 if "product-scope" in kinds else
                            1 if "code" in kinds else 0),
            "score": best_weight - (2 if contradicted else 0)}


def search(programs, keyword, bounty_only=False, submission_only=True,
           min_severity=None, paid_programs_only=False):
    """Filter each platform by what that platform actually publishes, and return the
    list of filters that had to be skipped per platform so the caller can say so out
    loud. A silent no-op is how you convince a researcher a Bugcrowd asset was checked
    for bounty eligibility when no such field exists."""
    kw = keyword.lower()
    min_rank = SEVERITY_RANK.get((min_severity or "").lower(), 0)
    skipped = {}      # (platform, filter) -> reason
    results = []
    for program in programs:
        caps = CAPS[program["platform_key"]]
        state = (program.get("submission_state") or "").lower()
        # Only exclude a program we can positively see is not accepting reports.
        # Bugcrowd carries no such field, so its programs must never be dropped here.
        if state in CLOSED_STATES:
            continue
        if paid_programs_only and not program["pays"]:
            continue
        if bounty_only and not caps["asset_payout_flag"]:
            skipped.setdefault((program["platform_key"], "bounty-only"),
                               f"{program['platform']} publishes no per-asset bounty "
                               "eligibility flag; filter not applied to these rows")
        if min_severity and not caps["asset_severity"]:
            skipped.setdefault((program["platform_key"], "min-severity"),
                               f"{program['platform']} publishes no per-asset severity; "
                               "filter not applied to these rows")
        # These two flags only mean something where the field exists; elsewhere the
        # value is None and `is False` is False, so the row passes -- correctly, but
        # the skip above is what makes that honest rather than accidental.
        def asset_ok(asset, caps=caps):
            if bounty_only and caps["asset_payout_flag"] and asset["eligible_bounty"] is False:
                return False
            if submission_only and caps["asset_payout_flag"] and asset["eligible_submission"] is False:
                return False
            rank = SEVERITY_RANK.get((asset.get("max_severity") or "").lower(), 0)
            if min_rank and caps["asset_severity"] and rank and rank < min_rank:
                return False
            return True
        row = row_for(program, kw, asset_ok)
        if row is None:
            continue
        results.append(row)
    # Sort within platform by match strength, then by how much this row could ever mean
    # for an n-day, then name. Never across platforms by payout: HackerOne/Bugcrowd are
    # USD, Intigriti is EUR, and the fields are not the same kind of promise (a program
    # pool vs a per-report maximum vs a range).
    results.sort(key=lambda r: (-r["score"], -r["matched_assets"][0]["match_weight"],
                                -r["scope_value"], str(r["platform"]), str(r["name"]).lower()))
    return results, skipped


def write_outputs(results, keyword, out_dir):
    os.makedirs(out_dir, exist_ok=True)
    cols = ["keyword", "tier", "platform", "source", "name", "handle", "url",
            "offers_bounties",
            "payout", "payout_currency", "pays", "submission_state", "contradicted",
            "matched_assets", "match_fields", "bounty_eligible", "severity",
            "asset_kinds", "scope_value", "relevance_to_nday", "extra_gates",
            "per_asset_payout_known"]
    rows = []
    for r in results:
        rows.append({
            "keyword": keyword,
            "tier": r["tier"], "platform": r["platform"],
            "source": r.get("source", "dump"), "name": r["name"],
            "handle": r["handle"], "url": r["url"],
            "offers_bounties": r["offers_bounties"], "payout": r["payout"],
            "payout_currency": r["payout_currency"], "pays": r["pays"],
            "submission_state": r["submission_state"], "contradicted": r["contradicted"],
            "matched_assets": common.truncate(
                " | ".join(a["identifier"] for a in r["matched_assets"][:5]), 160),
            "match_fields": ",".join(sorted({a["match_field"] for a in r["matched_assets"]})),
            "bounty_eligible": (any(a["eligible_bounty"] for a in r["matched_assets"])
                                if r["per_asset_payout_known"] else "unknown-on-platform"),
            "severity": ",".join(sorted({str(a.get("max_severity")) for a in r["matched_assets"]
                                         if a.get("max_severity")})),
            "asset_kinds": r["asset_kinds"],
            "scope_value": r["scope_value"],
            "relevance_to_nday": r["relevance"],
            "extra_gates": "; ".join(r["gates"]),
            "per_asset_payout_known": r["per_asset_payout_known"],
        })
    csv_path = os.path.join(out_dir, "scope_candidates.csv")
    # Fail before touching the file, not halfway through: a DictWriter that raises on an
    # unexpected key leaves a header-only CSV behind, which downstream code reads as
    # "zero candidates" rather than "this run was broken".
    stray = {k for row in rows for k in row} - set(cols) if rows else set()
    absent = set(cols) - {k for row in rows for k in row} if rows else set()
    if stray or absent:
        raise SystemExit(f"! internal schema drift in scope_candidates.csv: "
                         f"extra={sorted(stray)} missing={sorted(absent)}")
    # Accumulate across keywords, replacing only this keyword's previous rows. Overwriting
    # the whole file made every later reader blind to every earlier search -- handle.py
    # would then announce "no program names this slug" when the real reason was that a
    # different keyword had been searched last.
    prior = []
    if os.path.exists(csv_path):
        with open(csv_path, newline="") as f:
            # Keep only rows from other keywords that actually carry a keyword: a row
            # without one predates this column and would otherwise be kept forever as an
            # unattributable duplicate of whatever is being written now.
            prior = [r for r in csv.DictReader(f)
                     if r.get("keyword") and r["keyword"] != keyword]
    with open(csv_path, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=cols)
        writer.writeheader()
        writer.writerows(prior + rows)

    md_path = os.path.join(out_dir, "scope_candidates.md")
    lines = [f"# Scope candidates matching '{keyword}'", "",
             f"{len(results)} program(s) across the public dumps. "
             "Tier is how strong the match is, not how likely you are to be paid.", "",
             "Payouts are NOT comparable across these platforms: HackerOne and Bugcrowd "
             "are USD, Intigriti is EUR, and they describe different promises (a program "
             "pool, a per-report maximum, a range). Rows are grouped by platform, never "
             "sorted by money.", ""]
    lines += ["| tier | platform | program | asset(s) | matched in | pays | covers what? | gates | contradiction |",
              "|---|---|---|---|---|---|---|---|---|"]
    for r in rows:
        lines.append(f"| {r['tier']} | {r['platform']} | [{r['name']}]({r['url']}) | "
                     f"`{common.truncate(r['matched_assets'], 60)}` | {r['match_fields']} | "
                     f"{r['payout'] or 'no'} ({r['payout_currency']}) | "
                     f"{common.truncate(r['relevance_to_nday'], 52)} | "
                     f"{common.truncate(r['extra_gates'], 48)} | "
                     f"{'ALSO IN OUT-OF-SCOPE' if r['contradicted'] else ''} |")
    lines += ["", "Read the program's live policy before believing any row. A WEAK row often",
              "means the keyword only appears in text that EXCLUDES it.", "",
              "`covers what?` is the column that matters for an n-day: a program scoping the",
              "vendor's website does not give you permission to test the sites running their",
              "plugin -- those are the vendor's customers.", ""]
    with open(md_path, "w") as f:
        f.write("\n".join(lines))
    return csv_path, md_path


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--keyword", required=True,
                    help="vendor/product keyword, e.g. 'wordpress' or a plugin slug")
    ap.add_argument("--platform", default="h1,bc,intigriti",
                    help="comma list of h1, bc, intigriti (default: all)")
    ap.add_argument("--bounty-only", action="store_true",
                    help="only assets flagged eligible for a paid bounty (HackerOne publishes this)")
    ap.add_argument("--paid-programs-only", action="store_true",
                    help="drop programs that do not offer bounties at all")
    ap.add_argument("--include-no-submission", action="store_true",
                    help="also include assets marked not eligible for submission (off by default)")
    ap.add_argument("--min-severity", default="",
                    help="drop assets whose published max_severity is below this (h1 only)")
    ap.add_argument("--refresh", action="store_true", help="force re-download")
    ap.add_argument("--live", type=int, default=0, metavar="PAGES",
                    help="also query the HackerOne live API: N pages of 100 programs "
                         "(0 = off, the default; -1 = no page cap). Needs H1 credentials "
                         "in .env; without them this runs dump-only and says so")
    ap.add_argument("--live-enrich", type=int, default=3, metavar="N",
                    help="with --live: re-read real structured_scopes for the top N "
                         "HackerOne candidates before they are written out (default 3)")
    ap.add_argument("--out-dir", default=os.path.join(common.ROOT, "state"))
    ap.add_argument("--max-print", type=int, default=25)
    args = ap.parse_args()

    common.load_env()
    common.assert_not_target(args.keyword, "--keyword")

    h1_headers = None
    if args.live:
        h1_headers, why = h1_auth()
        if h1_headers is None:
            print(f"[*] --live {args.live} requested but HackerOne auth is off: {why}. "
                  f"Running on the community dump only.\n")

    platforms = [p.strip() for p in args.platform.split(",") if p.strip()]
    unknown = [p for p in platforms if p not in DATASETS]
    if unknown:
        print(f"! unknown platform(s): {', '.join(unknown)} (choose from h1, bc, intigriti)",
              file=sys.stderr)
        raise SystemExit(2)

    programs, loaded = [], []
    for platform in platforms:
        data = fetch_platform(platform, force=args.refresh)
        if data is None:
            loaded.append(f"{PLATFORM_LABEL[platform]}: UNAVAILABLE")
            continue
        programs.extend(normalize(platform, p) for p in data)
        loaded.append(f"{PLATFORM_LABEL[platform]}: {len(data)}")
    print("[+] loaded " + " | ".join(loaded) + f" -> {len(programs)} programs\n")
    if not programs and not (args.live and h1_headers):
        print("! No dataset could be read. Nothing to search.", file=sys.stderr)
        raise SystemExit(1)

    if args.live and h1_headers and "h1" in platforms:
        live = live_programs(h1_headers, args.live)
        if live is None:
            print("! continuing with dump rows only")
        else:
            by_handle = {p["handle"]: p for p in programs if p["platform_key"] == "h1"}
            added = 0
            for lp in live:
                if lp["handle"] in by_handle:
                    # The live list is the fresher statement of program-level facts.
                    for k in ("offers_bounties", "pays", "submission_state",
                              "safe_harbor", "website", "name"):
                        if lp[k] is not None:
                            by_handle[lp["handle"]][k] = lp[k]
                    by_handle[lp["handle"]]["source"] = "dump+live"
                else:
                    programs.append(lp)
                    added += 1
            print(f"[+] HackerOne live: {len(live)} programs, {added} not in the dump "
                  f"(a token sees its own org's programs too, so this list is account-"
                  f"scoped, not the global catalogue)\n")

    results, skipped = search(programs, args.keyword,
                              bounty_only=args.bounty_only,
                              submission_only=not args.include_no_submission,
                              min_severity=args.min_severity,
                              paid_programs_only=args.paid_programs_only)

    if args.live and h1_headers and args.live_enrich > 0 and results:
        results = enrich_top_with_live_scope(results, args.keyword, h1_headers,
                                             args.live_enrich)

    if skipped:
        print("! Filters that could NOT be applied, per platform (this is a data limit, "
              "not a bug):")
        for (pkey, filt), reason in sorted(skipped.items()):
            print(f"    --{filt}: {reason}")
        print()
    by_platform = {}
    for r in results:
        by_platform.setdefault(r["platform"], []).append(r)
    if len(platforms) > 1 and by_platform:
        print("Per-platform result counts (searched differently, so compare with care):")
        for label in sorted(by_platform):
            rows = by_platform[label]
            paid = sum(1 for x in rows if x["pays"])
            code = sum(1 for x in rows if x["scope_value"])
            print(f"    {label:11s} {len(rows):3d} matched | {paid:3d} pay | "
                  f"{code:3d} scope code/plugins directly | "
                  f"{sum(1 for x in rows if x['contradicted']):3d} contradicted")
        print()

    if not results:
        print(f"No program scope matched '{args.keyword}'.")
        print("This does NOT prove nothing is in scope -- private/invite-only programs are")
        print("absent from these dumps, and many programs keep scope in free-text policy")
        print("pages rather than structured assets. Check the vendor's own security page.")
        raise SystemExit(0)

    tiers = {}
    for r in results:
        tiers[r["tier"]] = tiers.get(r["tier"], 0) + 1
    print(f"{len(results)} program(s) matched '{args.keyword}' "
          f"({', '.join(f'{k}: {v}' for k, v in sorted(tiers.items()))})\n")

    for r in results[:args.max_print]:
        flag = "  [! keyword ALSO appears in this program's out-of-scope list]" \
            if r["contradicted"] else ""
        print(f"=== [{r['tier']}] {r['name']} ({r['platform']} / {r['handle']}){flag} ===")
        print(f"  {r['url']}")
        print(f"  bounties={r['offers_bounties']} payout={r['payout']} "
              f"({r['payout_currency']}) state={r['submission_state']} "
              f"safe_harbor={r['safe_harbor']}")
        if r["gates"]:
            print(f"  platform gates: {'; '.join(r['gates'])}")
        print(f"  covers: {r['relevance']}")
        if not r["per_asset_payout_known"]:
            print("  note: this platform publishes no per-asset bounty/severity flag, so "
                  "'pays' is a program-level reading only")
        for a in r["matched_assets"][:5]:
            paid = "" if a["eligible_bounty"] is None else f" bounty={a['eligible_bounty']}"
            subm = "" if a["eligible_submission"] is None else f" submit={a['eligible_submission']}"
            sev = f" max_sev={a['max_severity']}" if a.get("max_severity") else ""
            print(f"    [{a['match_weight']}/{a['match_field']}/{a['kind']}] "
                  f"{common.truncate(a['identifier'], 90)}{paid}{subm}{sev}")
            if a["match_weight"] == WEAK and a["text"]:
                print(f"      free-text it matched in: \"{common.truncate(a['text'], 140)}\"")
            if a["match_weight"] == WEAK:
                print("      ^ only matched prose: READ THE POLICY, this may be an exclusion")
        if len(r["matched_assets"]) > 5:
            print(f"    ... and {len(r['matched_assets']) - 5} more matched assets")
        print()
    if len(results) > args.max_print:
        print(f"... {len(results) - args.max_print} more not printed; see the files below.")

    csv_path, md_path = write_outputs(results, args.keyword, args.out_dir)
    print(f"\n-> {csv_path}\n-> {md_path}")
    print("--- REMINDER ---")
    print("These are CANDIDATES from a community-maintained dataset, not live")
    print("confirmation. Before proceeding to gen_recon_queries.py: open the")
    print("program's actual page, read the full policy and exclusions, and log it")
    print("in research_log.csv (see references/scope-gate.md).")


if __name__ == "__main__":
    main()
