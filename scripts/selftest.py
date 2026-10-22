#!/usr/bin/env python3
"""
Self-test for the invariants this pipeline has actually broken on more than once: corpus
merging (an incremental run must never shrink the corpus), the passive guard (no request may
leave the data-source allowlist), and the metered budget (a per-run cap must limit requests
made, not answers kept). Stdlib only, no network, nothing written outside a temp dir --
requests are counted by stubbing the lookup functions, and the one HTTP error path installs
its own fake urlopen. The HackerOne live wiring is tested the same way: cursor
pagination, the Basic auth header, incomplete credentials, and live-scope rows.
Run it after editing common.py, the fetchers, handle.py, or h1_bulk_scope_search.py.

    python3 scripts/selftest.py [-v]
"""
import argparse
import base64
import io
import json
import os
import re
import shutil
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import common

FAILURES = []
VERBOSE = False


def case(name, cond, detail=""):
    if VERBOSE or not cond:
        print(("PASS " if cond else "FAIL ") + name + ("" if cond else f"  <- {detail}"))
    if not cond:
        FAILURES.append(name)


def merge_tests():
    d = tempfile.mkdtemp()
    p = os.path.join(d, "corpus.json")

    rows, s = common.merge_corpus(
        [{"id": "CVE-1", "published": "2026-10-01T00:00:00Z", "v": "a"}], p)
    case("seeds a corpus on the first run", s["added"] == 1 and len(rows) == 1, s)

    rows, s = common.merge_corpus(
        [{"id": "CVE-2", "published": "2026-10-20T00:00:00Z", "v": "b"},
         {"id": "CVE-1", "lastModified": "2026-10-21T00:00:00Z", "v": "c"}], p)
    got = {r["id"]: r["v"] for r in json.load(open(p))}
    case("refreshes in place without duplicating",
         s["added"] == 1 and s["updated"] == 1 and got == {"CVE-1": "c", "CVE-2": "b"}, (s, got))

    rows, s = common.merge_corpus(
        [{"id": "CVE-1", "lastModified": "2026-10-02T00:00:00Z", "v": "STALE"}], p)
    got = {r["id"]: r["v"] for r in json.load(open(p))}
    case("an older fetch does not clobber a newer corpus record",
         got["CVE-1"] == "c" and s["superseded"] == 1, (s, got))

    rows, s = common.merge_corpus([{"id": "CVE-9", "published": "2026-10-22T00:00:00Z"}], p)
    case("a one-day window keeps the whole corpus",
         len(rows) == 3 and s["carried"] == 2, (len(rows), s))

    before = json.load(open(p))
    rows, s = common.merge_corpus(before, p)
    case("re-merging identical data changes nothing",
         before == json.load(open(p)) and s["updated"] == 0 and s["unchanged"] == len(before),
         (s, len(before), len(rows)))

    open(p, "w").write("{broken")
    rows, s = common.merge_corpus([{"id": "CVE-1", "published": "2026-10-22T00:00:00Z"}], p)
    aside = [f for f in os.listdir(d) if "unparseable" in f]
    case("an unparseable corpus is moved aside, not replaced blind",
         bool(s["unreadable"]) and len(aside) == 1, (s["unreadable"], os.listdir(d)))

    p2 = os.path.join(tempfile.mkdtemp(), "c.json")
    common.merge_corpus([{"id": "C", "published": "2026-10-02T04:18:06.277",
                          "lastModified": "2026-10-03T16:16:36.050", "v": "newer"}], p2)
    _, s = common.merge_corpus([{"id": "C", "lastModified": "2026-10-02T16:16:36.050",
                                 "v": "older"}], p2)
    case("GHSA 'Z' and NVD fractional timestamps compare correctly", s["superseded"] == 1, s)

    p3 = os.path.join(d, "dup.json")
    json.dump([{"id": "X", "lastModified": "2026-01-01T00:00:00Z", "v": "old"},
               {"id": "X", "lastModified": "2026-05-01T00:00:00Z", "v": "new"}], open(p3, "w"))
    rows, s = common.merge_corpus([], p3)
    case("duplicate ids inside a corpus dedupe to the newest",
         len(rows) == 1 and rows[0]["v"] == "new", rows)

    p4 = os.path.join(d, "idless.json")
    rows, s = common.merge_corpus([{"no_id": 1}, {"id": "Z", "published": "2026-01-01T00:00:00Z"}], p4)
    case("rows with no id are kept and counted, never dropped",
         s["idless"] == 1 and len(rows) == 2, (s, rows))

    p5 = os.path.join(d, "sub", "dir", "c.json")
    rows, s = common.merge_corpus([{"id": "Q", "published": "2026-01-01T00:00:00Z"}], p5)
    case("merge writes into a missing directory", os.path.exists(p5), s)

    p6 = os.path.join(d, "shape.json")
    json.dump({"results": [{"id": "R", "published": "2026-01-01T00:00:00Z"}]}, open(p6, "w"))
    _, s = common.merge_corpus([{"id": "S", "published": "2026-01-02T00:00:00Z"}], p6)
    case("a dict-shaped corpus is read via results/leads", s["carried"] == 1, s)

    p7 = os.path.join(d, "ro.json")
    json.dump([{"id": "T", "published": "2026-01-01T00:00:00Z"}], open(p7, "w"))
    os.chmod(p7, 0o444)
    _, s = common.merge_corpus([{"id": "U", "published": "2026-01-02T00:00:00Z"}], p7)
    case("an unwritable corpus fails cleanly and leaves the old file intact",
         s["write_failed"] and len(json.load(open(p7))) == 1, (s,))
    os.chmod(p7, 0o644)
    shutil.rmtree(d, ignore_errors=True)


def guard_tests():
    ok = True
    for host in ("api.github.com", "services.nvd.nist.gov", "downloads.wordpress.org",
                 "www.cisa.gov", "api.wordpress.org", "api.hackerone.com"):
        try:
            common.assert_allowed_host(f"https://{host}/x")
        except SystemExit:
            ok = False
    case("allowlisted data sources still pass the guard", ok)

    refused = []
    for url in ("https://target.example.com/", "http://10.0.0.5/admin",
                "https://shodan.io/query", "https://api.shodan.io.lmnr.nl/x",
                "https://198.51.100.7:8080/", "https://www.wordpress.org/plugins/x"):
        try:
            common.assert_allowed_host(url)
            refused.append(url)
        except SystemExit:
            pass
        except Exception:
            pass
    case("anything off the allowlist is refused", not refused, refused)

    # The guard has to stay quiet on the strings this tool actually handles, or every
    # query becomes a false positive and the passive rule gets switched off in practice.
    benign = ["/wp-content/plugins/jetengine/", "readme.txt", "action=h5p_get_iframe",
              "services.http.response.body", "wp-json/wp/v2/users", "CVE-2026-1234",
              "server_body=\"/wp-content/plugins/x\""]
    tripped = [(b, common.find_target_like(b)) for b in benign if common.find_target_like(b)]
    case("paths, action names and engine syntax are not mistaken for targets",
         not tripped, tripped)

    named = ["198.51.100.7", "https://shop-victim.example.com/cart", "victim.example.org",
             "target.co.uk"]
    missed = [n for n in named if not common.find_target_like(n)]
    case("a named host or IP IS recognised as a target", not missed, missed)

    raised = False
    try:
        common.assert_not_target("10.1.2.3", "--banner")
    except SystemExit:
        raised = True
    case("assert_not_target stops a target before any request", raised)


def funnel_tests():
    """handle.py's queueability rule and the ledger round-trip, without network."""
    lead = {"id": "CVE-2026-1", "slug": "foo", "vuln_version": "1.0",
            "fixed_version_candidate": "1.1"}
    import handle
    case("a lead with both versions and a slug is diffable", handle.diffable(lead))
    case("no fixed version means nothing to diff",
         not handle.diffable({**lead, "fixed_version_candidate": None}))
    case("no slug and no repo means nowhere to diff",
         not handle.diffable({**lead, "slug": None, "repo_hint": None}))

    d = tempfile.mkdtemp()
    ledger = os.path.join(d, "leads.jsonl")
    common.write_jsonl_append([{"id": "CVE-1", "score": 5}], ledger)
    common.write_jsonl_append([{"id": "CVE-1", "score": 7}, {"id": "CVE-2", "score": 3}], ledger)
    idx = common.ledger_index(ledger)
    case("the ledger remembers first_seen, last_seen and how many times",
         idx["CVE-1"]["times"] == 2 and idx["CVE-1"]["first_seen"] <= idx["CVE-1"]["last_seen"],
         idx)
    with open(ledger, "a") as f:
        f.write("{not json\n\n")
    idx2 = common.ledger_index(ledger)
    case("reading a ledger with junk still yields every good row",
         set(idx2) == {"CVE-1", "CVE-2"} and idx2["CVE-1"]["times"] == 2, idx2)
    case("no ledger at all means 'first run', not 'zero leads'",
         common.ledger_index(os.path.join(d, "missing.jsonl")) == {})
    shutil.rmtree(d, ignore_errors=True)

    rec = common.recency({"published": "not-a-date", "lastModified": "2026-05-05T00:00:00Z"})
    case("recency falls through an unparseable field to the next usable one",
         rec is not None and rec.month == 5, rec)
    case("recency returns None rather than guessing", common.recency({"summary": "x"}) is None)


def regression_tests():
    """Every bug this file found the hard way, pinned so it cannot come back quietly."""
    d = tempfile.mkdtemp()

    # A lead file whose references are [{"url": ...}] (NVD shape) used to raise
    # TypeError inside extract_wp_slug and "unhashable dict" inside patch_evidence.
    for refs in ([{"url": "https://plugins.svn.wordpress.org/jetengine/trunk/readme.txt"}],
                 ["https://plugins.svn.wordpress.org/otherplugin/trunk/x"]):
        lead = {"id": "CVE-2026-1", "summary": "x", "references": refs, "patch_links": []}
        slug = common.extract_wp_slug(lead)
        ev = common.patch_evidence(lead)
        case(f"references accepted in both shapes ({type(refs[0]).__name__})",
             slug is not None and ev["any"], (slug, ev))
    case("a dict reference yields a string URL, never a dict",
         common.ref_urls({"references": [{"url": " https://x.io/a "}, None, "https://y.io/b",
                                         {"note": "no url"}]})
         == ["https://x.io/a", "https://y.io/b"])

    # Shape sniffing: a raw API dump must report WHY it read zero, not read as a quiet day.
    plist = os.path.join(d, "list.json")
    json.dump([{"id": "CVE-2026-2"}], open(plist, "w"))
    rows, why = common.read_leads(plist)
    case("a normal lead list reads clean", rows and why is None, (rows, why))
    pdict = os.path.join(d, "dict.json")
    json.dump({"results": [{"id": "CVE-2026-3"}]}, open(pdict, "w"))
    rows, why = common.read_leads(pdict)
    case("a results-wrapped dump is unwrapped", len(rows) == 1 and why is None, (rows, why))
    pbare = os.path.join(d, "bare.json")
    json.dump({"generated_at": "x"}, open(pbare, "w"))
    rows, why = common.read_leads(pbare)
    case("an object with no lead list explains itself instead of returning []",
         rows == [] and why and "object" in why, why)
    pbad = os.path.join(d, "bad.json")
    open(pbad, "w").write("{not json")
    rows, why = common.read_leads(pbad)
    case("unparseable JSON reports the reason", rows == [] and "JSON" in (why or ""), why)
    rows, why = common.read_leads(os.path.join(d, "nope.json"))
    case("a missing file reports instead of pretending to be empty",
         rows == [] and why and "cannot open" in why, why)
    pmixed = os.path.join(d, "mixed.json")
    json.dump([{"id": "A"}, "junk", None, {"id": "B"}], open(pmixed, "w"))
    rows, why = common.read_leads(pmixed)
    case("non-object rows are dropped and counted", len(rows) == 2 and "2 row" in (why or ""),
         (rows, why))

    # handle.py's gate check must fail CLOSED on an unreadable scope log, never read it as
    # "no gate record" (which would silently downgrade a gated lead) or crash.
    import handle
    real_root = common.ROOT
    root = os.path.join(d, "root")
    os.makedirs(root)
    common.ROOT = root
    log = os.path.join(root, "research_log.csv")
    try:
        open(log, "w").write("id,status,program_confirmed\n\xffgarbage\n")
        handle._LOG_CACHE = handle._LOG_ERROR = None
        try:
            row, ready, missing = handle.gate_state("CVE-2026-100152")
            denied = ready is False and bool(missing)
        except SystemExit:
            denied = True
        case("a corrupt research_log.csv denies the gate instead of crashing or ignoring it",
             denied, (row, ready, missing))
        open(log, "w").write("id,status,program_confirmed,asset_pattern,confirmed_by\n"
                             "CVE-2026-100152,scored,,,,\n")
        handle._LOG_CACHE = handle._LOG_ERROR = None
        row, ready, missing = handle.gate_state("CVE-2026-100152")
        case("status=scored is not a gate", ready is False, (ready, missing))
        open(log, "w").write("id\nCVE-2026-100152\n")
        handle._LOG_CACHE = handle._LOG_ERROR = None
        try:
            row, ready, missing = handle.gate_state("CVE-2026-100152")
            closed = ready is False
        except KeyError as exc:
            closed = False
            print(f"   (KeyError {exc})")
        case("a scope log missing the status column fails closed, not KeyError",
             closed, (ready, missing))
    finally:
        common.ROOT = real_root
        handle._LOG_CACHE = handle._LOG_ERROR = None

    # An id is used as a dict key, a set member, the argument to .upper()/os.path.join and a
    # CSV field all over the funnel. A feed returning {"id": [...]} crashed merge_corpus with
    # "unhashable type" *after* every fetch had already run, and a bare-string or non-string
    # _ts line in state/leads.jsonl killed every reader of the run memory.
    case("str_id: '' for absent/list/dict, string for the rest",
         [common.str_id(v) for v in (None, "", ["a"], {"a": 1}, 5, "CVE-1")]
         == ["", "", "", "", "5", "CVE-1"])
    pid = os.path.join(d, "ids.json")
    json.dump([{"id": ["CVE-1"]}], open(pid, "w"))
    rows, st = common.merge_corpus([{"id": {"a": 1}}, {"id": "CVE-2"}, {"id": 7}, {"id": "7"}],
                                   pid)
    got = [common.str_id(r.get("id")) for r in rows]
    case("merge_corpus: unusable ids become idless instead of TypeError",
         st["idless"] == 2 and "CVE-2" in got and got.count("7") == 1, (rows, st))
    pled = os.path.join(d, "bad_ledger.jsonl")
    open(pled, "wb").write(b"\xff\xfe junk\n\"str\"\nnull\n[1]\n7\n"
                           b'{"id":"CVE-9","_ts":1700000000}\n'
                           b'{"id":"CVE-9","_ts":"2026-10-09T00:00:00Z"}\n'
                           b'{"nope":1}\n{"id":trunc')
    idx = common.ledger_index(pled)
    case("ledger_index: corrupt lines are skipped, a real entry still counts",
         set(idx) == {"CVE-9"} and idx["CVE-9"]["times"] == 2
         and idx["CVE-9"]["first_seen"] == "2026-10-09T00:00:00Z", idx)
    shutil.rmtree(d, ignore_errors=True)


def budget_tests():
    """Metered third-party APIs: the per-run cap has to limit requests, not results.

    run_counts used to call Shodan/Censys first and compare against --max-count-requests
    afterwards, so a 14-query run spent all 14 lookups on a "12" cap and simply discarded
    the last two answers. A quota is the one resource a cap is supposed to protect.
    """
    import gen_recon_queries as g
    real_env, real_shodan, real_censys = common.env, g.shodan_count, g.censys_count
    spent = []
    try:
        keys = {"SHODAN_API_KEY": "k", "CENSYS_API_ID": "i", "CENSYS_API_SECRET": "s"}
        common.env = lambda name, default="": keys.get(name, default)
        g.shodan_count = lambda q: (spent.append(q), (1, "known"))[1]
        g.censys_count = lambda q: (spent.append(q), (1, "known"))[1]

        def run(cap):
            del spent[:]
            qs = ([{"engine": "shodan", "query": f"s{i}"} for i in range(9)] +
                  [{"engine": "censys", "query": f"c{i}"} for i in range(5)])
            used = g.run_counts(qs, cap)
            capped = sum(1 for q in qs if q.get("count_status") == "skipped (per-run cap)")
            return len(spent), used, capped

        for cap in (12, 1, 0):
            made, used, capped = run(cap)
            case(f"--max-count-requests {cap}: at most {cap} requests leave the tool",
                 made == cap and used == cap and capped == 14 - cap,
                 f"made={made} used={used} capped={capped}")

        del spent[:]
        keys.clear()
        qs = [{"engine": "shodan", "query": "s"}, {"engine": "censys", "query": "c"}]
        g.run_counts(qs, 12)
        case("no key on file means no request at all, with the missing names stated",
             not spent and all(q["count_status"].startswith("skipped (") for q in qs),
             [q["count_status"] for q in qs])

        # Shodan reports a spent quota as a bare 403 with the reason only in the body, so
        # body-blind classification reads "quota gone" exactly like "key mistyped".
        case("403 + rate-limit body is rate_limited, 403 + bad-key body is unauthorized",
             common.classify_status(403, {}, "ERROR: Rate limit exceeded. 0 lookups "
                                    "remaining.") == "rate_limited"
             and common.classify_status(403, {}, "Invalid API key") == "unauthorized"
             and common.classify_status(403, {"Retry-After": "30"}, "") == "rate_limited")

        import urllib.error
        import urllib.request
        secret = "SUPERSECRETKEY1234"
        url = f"https://api.shodan.io/shodan/host/count?key={secret}&query=wordpress"

        def quota_403(req, timeout=None):
            hit.append(1)  # proves the fake answered, so no socket was ever opened
            body = io.BytesIO(f"Rate limit exceeded key={secret}".encode())
            raise urllib.error.HTTPError(url, 403, "Forbidden", {}, body)

        hit = []
        real_urlopen = urllib.request.urlopen
        try:
            urllib.request.urlopen = quota_403
            try:
                common.get(url, retries=1)
                ok, detail = False, "no HttpError raised"
            except common.HttpError as exc:
                ok = bool(hit) and exc.kind == "rate_limited" and secret not in str(exc)
                detail = f"fake answered={bool(hit)} {exc.kind} {str(exc)[:80]}"
            case("the 403 reason reaches the caller, the API key never does, "
                 "and no real request was made", ok, detail)
        finally:
            urllib.request.urlopen = real_urlopen
        case("redact_secrets strips key/token/password=... from an echoed body",
             common.redact_secrets("key=abc token: zzz password=hunter2")
             == "key=<redacted> token=<redacted> password=<redacted>",
             common.redact_secrets("key=abc token: zzz password=hunter2"))
    finally:
        common.env, g.shodan_count, g.censys_count = real_env, real_shodan, real_censys


def live_h1_tests():
    """The HackerOne live wiring, without a socket: page[number] pagination must union
    pages and refuse an echoed next-link, auth must be a real Basic header that never
    echoes into an error, half a credential pair must refuse to send anything, and a
    scope row the live structured_scopes no longer matches must be dropped."""
    import urllib.request
    import h1_bulk_scope_search as h
    ident, secret = "int-abc", "SUP3RSECRETxyz"

    real_env = common.env
    common.env = lambda name, default="": {
        "H1_API_IDENTIFIER": ident, "H1_API_SECRET": secret}.get(name, default)
    real_urlopen = urllib.request.urlopen
    seen = []
    try:
        headers, why = h.h1_auth()
        case("a full identifier+secret pair produces a Basic header",
             headers is not None and "missing" not in str(why), why)

        state = {"echo": False}

        def fake(req, timeout=None):
            seen.append(req)
            import urllib.parse as _up
            url = _up.unquote(req.full_url)
            if "/programs/" in url:      # single program: structured_scopes lives here
                handle = url.split("/programs/")[1].split("?")[0]
                scopes = ([{"attributes": {"asset_identifier": "wordpress plugin",
                                           "asset_type": "url", "enabled": True}}]
                          if handle == "p2" else
                          [{"attributes": {"asset_identifier": "github.com/x/code",
                                           "asset_type": "source_code",
                                           "eligible_for_bounty": True, "enabled": True}},
                           {"attributes": {"asset_identifier": "wiki.example.com",
                                           "asset_type": "url", "enabled": False}}])
                body = json.dumps({"type": "program", "id": "1",
                                   "attributes": {"handle": handle,
                                                  "offers_bounties": True},
                                   "relationships": {"structured_scopes":
                                             {"data": scopes}}})
            elif re.search(r"page\[number\]=(\d+)", url) and "/programs" in url:
                pg = int(re.search(r"page\[number\]=(\d+)", url).group(1))
                if pg > 2:   # the last page: no next link at all
                    return io.BytesIO(json.dumps({"data": [], "links": {}}).encode())
                nxt = (f"https://api.hackerone.com/v1/hackers/programs"
                       f"?page%5Bsize%5D=100&page%5Bnumber%5D={pg}"
                       if state["echo"] and pg >= 2 else
                       f"https://api.hackerone.com/v1/hackers/programs"
                       f"?page%5Bsize%5D=100&page%5Bnumber%5D={pg+1}")
                body = json.dumps({
                    "data": [{"attributes": {"handle": f"p{pg}", "name": f"P{pg}",
                                             "offers_bounties": pg == 2}}],
                    "links": {"next": nxt}})
            else:
                raise urllib.error.HTTPError(url, 401, "Unauthorized", {}, io.BytesIO(b""))
            return io.BytesIO(body.encode())

        urllib.request.urlopen = fake
        recs, capped = h.h1_get_pages("/v1/hackers/programs", headers, max_pages=9)
        case("page-number pagination unions pages until next disappears",
             len(recs) == 2 and capped is False, f"recs={len(recs)} capped={capped}")
        seen.clear()
        state["echo"] = True
        recs, capped = h.h1_get_pages("/v1/hackers/programs", headers, max_pages=9)
        state["echo"] = False
        case("a next-link that echoes the same page is refused, not looped",
             len(recs) <= 4, f"recs={len(recs)}")
        auths = {r.get_header("Authorization") for r in seen}
        case("every live request carries the Basic header",
             seen and auths == {"Basic "
                 + base64.b64encode(f"{ident}:{secret}".encode()).decode()},
             [a[:16] if a else None for a in auths])

        got = h.normalize_live_program({"handle": "x1", "name": "X1",
                                        "offers_bounties": True})
        assets, oos = h.h1_scoped_targets("x1", headers)
        row = h.row_for({**got, "in_scope": assets}, "code")
        case("a live program's structured_scopes produce a source_code row",
             row is not None and "code" in row["asset_kinds"],
             row["asset_kinds"] if row else "no row")
        case("enabled=false scopes come back as live exclusions",
             any("wiki.example.com" in t for t in oos), oos)

        # live scope that no longer matches must drop the row, not vouch for it
        dump_prog = h.normalize("h1", {"name": "Old", "handle": "old",
                                       "targets": {"in_scope": [
                                           {"asset_identifier": "wordpress plugin",
                                            "asset_type": "url"}]}})
        dump_row = h.row_for(dump_prog, "wordpress")
        out = h.enrich_top_with_live_scope([dump_row], "wordpress", headers, 1)
        case("a dump row the live scope does not confirm is dropped",
             all(r is not dump_row for r in out) or out == [],
             f"{len(out)} row(s) survived")
        dump_wp = h.normalize("h1", {"name": "P2", "handle": "p2",
                                     "targets": {"in_scope": [
                                         {"asset_identifier": "stale wordpress asset",
                                          "asset_type": "url"}]}})
        out = h.enrich_top_with_live_scope([h.row_for(dump_wp, "wordpress")],
                                           "wordpress", headers, 1)
        case("an enriched row carries live scope and live exclusions",
             len(out) == 1 and "live-scope" in str(out[0].get("source"))
             and out[0]["matched_assets"][0]["identifier"] == "wordpress plugin",
             out[0].get("source") if out else "no rows")

        # incomplete credential pairs refuse to send anything, naming what is missing
        common.env = lambda name, default="": {"H1_TOKEN": secret}.get(name, default)
        seen.clear()
        hdrs, why = h.h1_auth()
        case("a lone personal token sends nothing and names H1_USERNAME as the gap",
             hdrs is None and "H1_USERNAME" in why, why)
        common.env = lambda name, default="": {
            "H1_TOKEN": secret, "H1_USERNAME": "alice"}.get(name, default)
        hdrs, _ = h.h1_auth()
        case("H1_TOKEN + H1_USERNAME forms username:token basic auth",
             hdrs is not None and hdrs["Authorization"] == "Basic "
             + base64.b64encode(f"alice:{secret}".encode()).decode())
        common.env = lambda name, default="": {}
        hdrs, why = h.h1_auth()
        case("no credentials at all: dump-only, with the missing names stated",
             hdrs is None and "not set" in why, why)

        # an auth failure must not echo either half of the credential
        def denied(req, timeout=None):
            raise urllib.error.HTTPError("https://api.hackerone.com/v4/programs",
                                         401, "Unauthorized", {}, io.BytesIO(b"invalid token"))
        urllib.request.urlopen = denied
        common.env = lambda name, default="": {
            "H1_API_IDENTIFIER": ident, "H1_API_SECRET": secret}.get(name, default)
        try:
            common.get_json("https://api.hackerone.com/v4/programs",
                            headers={"Authorization": "Basic " + base64.b64encode(
                                f"{ident}:{secret}".encode()).decode()}, retries=1)
            ok, detail = False, "no HttpError raised"
        except common.HttpError as exc:
            ok = exc.kind == "unauthorized" and secret not in str(exc) and ident not in str(exc)
            detail = f"{exc.kind}: {str(exc)[:70]}"
        case("a 401 from HackerOne reports the kind, never the credential", ok, detail)
    finally:
        common.env, urllib.request.urlopen = real_env, real_urlopen


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("-v", "--verbose", action="store_true", help="print passing cases too")
    args = ap.parse_args()
    global VERBOSE
    VERBOSE = args.verbose

    merge_tests()
    guard_tests()
    funnel_tests()
    budget_tests()
    live_h1_tests()
    regression_tests()

    total = len(FAILURES)
    print(f"\n{'FAILURES: ' + str(total) if total else 'all invariants hold'}")
    for name in FAILURES:
        print(f"  - {name}")
    return 1 if total else 0


if __name__ == "__main__":
    sys.exit(main())
