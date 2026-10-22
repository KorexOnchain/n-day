---
name: n-day-vuln-research
description: Use this skill whenever the user wants to find newly patched/disclosed vulnerabilities that likely still have a large unpatched population, for authorized bug bounty or vendor-security research. Trigger on "find a vuln to research", "n-day hunting", "low patch adoption vuln", "check for unpatched instances of CVE-X", "pull recent advisories for [plugin/software]", "variant analysis of this patch". Covers: pulling recent GHSA/NVD/WordPress advisories, joining them to real install counts and version ladders, scoring by payout class AND patch lag, reading what a patch actually changed and hunting the sibling code paths it missed, ranking public bounty-program scope candidates, and generating passive exposure queries — always gated behind manual bug-bounty-scope confirmation. Do NOT use this skill to scan, probe, or touch a live system; it produces leads, diffs and query strings for a human to run and verify.
compatibility: Python 3 (stdlib only, no pip installs). Needs outbound HTTPS to api.github.com, services.nvd.nist.gov, api.wordpress.org, downloads.wordpress.org, www.cisa.gov, raw.githubusercontent.com; api.shodan.io, search.censys.io and api.hackerone.com are allowlisted too but are only contacted when a key is present. Optional keys in .env — GITHUB_TOKEN, NVD_API_KEY, SHODAN_API_KEY, CENSYS_API_ID + CENSYS_API_SECRET, and for the live scope API either H1_API_IDENTIFIER + H1_API_SECRET (org token) or H1_TOKEN + H1_USERNAME (personal Hacker token — shown once, the identifier is just your username); every script degrades to printing manual query strings or dump-only results when a key is absent, and says which key is missing.
---

# N-Day Vulnerability Research Assistant

Turns a category ("WordPress plugins") into a ranked funnel of patch-lagged leads,
reads the vendor's own diff to find unfixed sibling code paths, and prepares — never
executes — the recon to size the unpatched population.

## Hard rules (never skip these)

1. **Never scan, probe, or touch a live system.** This skill produces leads, diffs and
   query strings only. Enforcement is mechanical, not just prose: every request goes
   through `common.get()`, which refuses any host outside `common.ALLOWED_HOSTS`, and
   `common.assert_not_target()` rejects any argument that names a specific machine.
2. **Never suggest testing a target without an explicit, written scope confirmation**
   for that specific program (`references/scope-gate.md`). If scope is not confirmed,
   stop and ask. `log_lead.py` refuses `status=gated` without program + asset + a human
   name, for exactly this reason.
3. **Deprioritize anything already watched.** CISA KEV (exploited in the wild) drops a
   lead out of the pool. Published nuclei template / public PoC repo caps its stealth
   score. A lead with no known attention scores HIGHER, not lower.
4. **Always separate "research lead" from "authorized target".** A CVE is a lead. A
   vendor's live asset is a target, and targets only exist after step 5.

## Master operating procedure — run this FIRST, every time this skill is invoked

Never start from a guess about where the project stands. The funnel state lives on disk;
`handle.py` reads it, so boot from it rather than redoing paid-for work:

1. `python3 scripts/handle.py status` — the single source of truth for every lead, staged
   `fetched → scored → analyzed → gated → recon → briefed → active-ready` from the
   artifacts on disk (`variants/<ID>/report.md`, the gate row in `research_log.csv`,
   `recon/<ID>/queries.md`, `handoff/<ID>/packet.md`).
2. Read `table.md` (and `handle.py why --id X` for any lead the user names) before
   opening any JSON.
3. Classify the request into one mode and enter it at the lead's **true next step**,
   which `why` prints:
   - *"anything new?"* → `handle.py pass --since-last-run`; present only the NEW rows and
     say what is carried over.
   - *"rank / pick a lead"* → triage + `table.md`; quote scorecard reasons, not just numbers.
   - *"research CVE-X"* → `why --id CVE-X`, then start where it stops: no diff ⇒
     `analyze_patch.py`; diff but no gate ⇒ the scope gate (step 5, human, in writing);
     gated but no queries ⇒ `gen_recon_queries.py`; recon done ⇒ `handle.py brief`.
   - *"how exposed is it / unpatched instances?"* → passive exposure path (step 6), query
     strings only.
   - *names a program or asks "can I test X"* → scope gate ritual; nothing downstream
     happens until `research_log.csv` carries program + asset + a human name.
4. The hard rules above are not mode-dependent; they apply inside every one of these paths.
5. End the turn by stating, per lead touched, its new stage and what blocks the next one
   (the `why` line, verbatim where possible). A lead that "made progress" without a stage
   change did not.

## What the agent must do with the files

- Read `table.md` and `leads.csv`, **never** `leads_nvd.json` / `leads_ghsa.json` — the
  raw dumps are ~1 MB of prose and will crowd out your context. `triaged.json` is now
  the compact record (truncated summaries); the prose stays in the fetch output.
- Report **why** a lead scored what it did: every row carries a `scorecard` of its
  components. Quote the components, not just the number.
- Treat a failed lookup as unknown, not zero. `stealth` reason `no_attention_data`
  means "treated as watched"; `gh_zero` means confirmed-quiet. Never present an
  unknown as an absence.
- Every sibling handler from `analyze_patch.py` is an **OPEN LEAD**, never a finding.
  A finding needs both a confirmed TRIGGER (exact request, authenticated as what) and
  a confirmed IMPACT (what you actually gained), which only reading the code and
  verifying by hand can supply.
- Do not run step 6 queries yourself against infrastructure, and do not accept a
  hostname as an argument. Population counts are not a target list.

## Workflow

```
fetch_ghsa ┐                                      fetch_attention
fetch_nvd  ├─> merge/dedupe ─> triage ─> table.md ─> log_lead ─> analyze_patch ─> [SCOPE GATE] ─> gen_recon_queries
fetch_wordpress ┘                                                     (human, in writing)
```

### Step 1 — Pick the category
Ask which software to focus on if unspecified. Self-hosted, manually-updated software
(plugins, appliances, on-prem Java/PHP apps) has by far the best unpatched yield;
SaaS and auto-updating things do not.

### Step 2 — Pull advisories, joins, and the attention layer
```bash
python3 scripts/fetch_ghsa.py --keyword wordpress --days 60 --out leads_ghsa.json
python3 scripts/fetch_nvd.py --keyword "wordpress plugin" --days 60 --out leads_nvd.json
python3 scripts/fetch_nvd.py --last-modified --days 30 --out leads_nvd_recent.json  # old CVEs, freshly re-analysed
python3 scripts/fetch_wordpress.py --from leads_ghsa.json leads_nvd.json --out leads_wp.json
python3 scripts/fetch_attention.py --from leads_ghsa.json leads_nvd.json --out attention.json
```
`fetch_wordpress.py` is what makes this useful for plugins: real `active_installs`
counts, the vendor's full version ladder (so the fixed version is known instead of
guessed), and `plugin_status: closed_or_removed` — an unlisted plugin will never be
patched by anyone, which *raises* its patch-lag score.
`fetch_attention.py` answers "is this already watched?" with ~6 requests total instead
of one GitHub search per CVE.

### Step 3 — Triage
```bash
python3 scripts/triage.py --in leads_ghsa.json leads_nvd.json --wp leads_wp.json --attention attention.json
```
Six components: `exposure` (install buckets) · `patch_lag` (days since the fix; 7–60
days scores best) · `impact_class` (payout band from CWE + taxonomy: RCE / auth bypass
/ SQLi / unsafe upload are 5, stored XSS is 3, reflected XSS and open redirect are 1) ·
`reachability` (from the CVSS vector: AV:N, PR:N, UI:N) · `stealth` · `self_hosted`.
It prints a per-source survival table so a gate collapse is visible rather than silent,
and KEV hits are quarantined unless `--no-kev-drop`.

Read `table.md` and present the top leads as a table with their scorecard reasons. Let
the user pick which to pursue. Note honestly that this scoring demotes high-volume
low-payout classes: the tool optimises for payment, not for quietness.

### Step 4 — Variant analysis on the chosen lead
```bash
python3 scripts/analyze_patch.py --id CVE-2026-XXXXX --in triaged.json --wp leads_wp.json
```
Downloads the vendor's own vulnerable and fixed release (GitHub compare when the vendor
publishes a repo, otherwise the two published zips), diffs them locally, classifies what
the patch added (authorization / output escaping / `$wpdb->prepare`), then enumerates
every AJAX and REST registration in the tree and reports the ones the patch did not
touch. Writes `variants/<ID>/report.md`, `diff.json`, `siblings.json` and
`fingerprint.json`. If neither a last-vulnerable nor a first-fixed version can be
established it stops and says so — a guessed version produces confidently wrong
siblings, which is worse than no answer.

To run it across the top of the ranking instead of one at a time:
```bash
python3 scripts/handle.py queue --top 5 --dry-run   # see what it would fetch first
python3 scripts/handle.py queue --top 5
```
The queue walks the ranking in order and skips leads that already have a diff or whose
version pair cannot be resolved, so the download budget goes to leads that can actually
produce one. Each entry costs two released plugin zips.

### Step 5 — Scope gate (manual, mandatory)
Walk `references/scope-gate.md` with the user: which program(s) could cover affected
assets, that the live scope page was actually read, and the program name + asset
pattern written down. `h1_bulk_scope_search.py --keyword <vendor>` finds candidates
across HackerOne/Bugcrowd/Intigriti and flags rows whose keyword also appears in that
program's out-of-scope text — a candidate, never a confirmation. With credentials
present, `--live N` also walks the HackerOne live Hacker API (`/v1/hackers/programs`, N
pages of 100) so programs missing from the community dump can still surface, and
`--live-enrich N` (default 3) re-reads the real `structured_scopes` relationship of the
top N HackerOne candidates —
the dump is a periodic snapshot, and a scope gate has to be walked against what a
program scopes *today*. A dump row the live scope no longer matches is **dropped and
says so** rather than vouched for; the live program object also carries the program's
own exclusions (`enabled=false` scopes), so the contradiction check is rebuilt from
live data on enriched rows. Without credentials the flag reports
which env names are missing and runs dump-only — never a half-built auth attempt,
and the token is never echoed, including on a 401. Then:
```bash
python3 scripts/log_lead.py --id CVE-2026-XXXXX --status gated --program <handle> \
    --asset "<pattern from the scope page>" --confirmed-by <human>
```
Do not proceed to step 6 until this is stated explicitly for a named program.

The three platforms are searched differently because they publish different things, and
the script prints which filter it could not honour on which platform rather than
quietly no-oping:

| | HackerOne | Bugcrowd | Intigriti |
|---|---|---|---|
| per-asset `eligible_for_bounty` / `max_severity` | yes | **no** | **no** |
| closed-program signal | `submission_state` | **field absent** → `unknown-on-this-platform` | `status` |
| pays? | `offers_bounties` (230/450 are unpaid VDPs) | `max_payout > 0` | `max_bounty.value > 0` |
| currency | USD | USD | **EUR** — never sort across platforms by money |
| extra gates | per-asset CIA requirements | `safe_harbor`, `allows_disclosure` | **`tacRequired`** (accept T&Cs before testing), `twoFactorRequired` |

Two columns decide whether a row is worth reading at all:

- **`covers what?`** — for an n-day this is the crux. A program scoping the vendor's
  website gives you **no** permission to test the sites running their plugin; those
  belong to the vendor's customers. Only rows reading `SCOPES PLUGINS/THEMES/CODE` or
  `SOURCE_CODE in scope` are a plausible payout path.
- **`found by keyword`** — `state/scope_candidates.csv` accumulates across every keyword
  you have searched, replacing only that keyword's rows. So an absence may mean "never
  searched", not "no program exists". Re-run for the vendor before concluding anything,
  and say which of the two it was.

Real examples this surfaced in the public dumps: Automattic (HackerOne) and WP Engine
(Intigriti) both scope "WordPress Plugins & Themes" as a product, and 3CX (HackerOne)
lists a specific WordPress plugin as a bounty-eligible asset — while FormAssembly's
plugin asset is in scope but `bounty=False`, i.e. a VDP that will accept and not pay.

### Step 6 — Generate exposure queries (never execute them)
```bash
python3 scripts/gen_recon_queries.py --id CVE-2026-XXXXX
```
Builds queries from `fingerprint.json`, i.e. from paths and `action=` names that exist
in the patched source, and emits Shodan/Censys/ZoomEye/FOFA/BinaryEdge/GreyNoise/dork
strings plus population counts where keys allow (missing key = "skipped (X not set)",
never a silent zero). `--max-count-requests` (default 12) bounds **requests made**, not
answers kept — Shodan and Censys meter by the lookup, so a cap applied after the call would
still spend the quota; one CVE generates 14 count-eligible queries, so the cap is the only
thing between a run and a free tier's monthly allowance. A spent quota and a mistyped key
are both a bare 403 from Shodan, so the response body is read to tell them apart
(`rate_limited` vs `unauthorized`) and its reason is reported instead of a status code
alone. A banner or body match is not proof of the vulnerable version:
confirm the running version through `readme.txt` before believing any count, and treat
Wayback/CommonCrawl recipes as post-gate verification only, since they require naming a
domain.

### Step 7 — Log it
```bash
python3 scripts/log_lead.py --seed-from triaged.json --top 10
python3 scripts/log_lead.py --id CVE-2026-XXXXX --status analyzed --notes "3 siblings open"
python3 scripts/log_lead.py --list-open ; python3 scripts/log_lead.py --check
```
Append-only; last row per id is current state. `--check` flags rows claiming
gated/verified/reported without a recorded gate.

### Step 8 — Hand off to the other skills (optional, `handle.py`)
```bash
python3 scripts/handle.py status                      # where every lead sits in the funnel
python3 scripts/handle.py why   --id CVE-2026-XXXXX   # the exact blocker, per lead
python3 scripts/handle.py brief --id CVE-2026-XXXXX   # handoff packet
python3 scripts/handle.py list-ready
```
`handle.py` is a **router, not an executor**. It reads the artifacts this skill already
produced (`triaged.json`, `variants/<ID>/`, `recon/<ID>/`, `state/scope_candidates.csv`,
`research_log.csv`) and writes `handoff/<ID>/` in the vocabulary the sibling skills
expect:

- `packet.md` — the bountyforge agent + mode for this impact class, the matching
  rouge-kali tool docs, the command shape, the candidate programs, the sibling table.
- `maps/*.md` — bountyforge's six mandatory maps, pre-seeded with facts from published
  source. The questions in them stay questions; a seeded map is not a completed map.
- `leads.jsonl` — siblings in bountyforge's ledger shape, every row `OPEN LEAD` with
  TRIGGER and IMPACT both `UNKNOWN`.

Its stage ladder carries a `recon` rung (`recon/<ID>/queries.md`), so `why` tells apart a
gated lead that still needs exposure queries from one whose queries exist and only
awaits a packet.

The packet's content is decided by `research_log.csv`: **no gated row ⇒
`RESEARCH-ONLY`**, a code-reading brief that explicitly may not become live traffic. A
gated row flips it to `TEST-PLAN`. `handle.py` never invokes the Kali container and never
writes `pp-hunt`'s `scope.json` — writing that file *is* what granting scope means, so it
stays a human act. Prefer `handle.py pass` over re-typing the funnel by hand.

## Daily loop (incremental)
```bash
python3 scripts/handle.py pass --since-last-run        # windows sized from the ledger
python3 scripts/handle.py status                       # NEW vs carried-over
python3 scripts/handle.py queue --top 5
```
or, to re-score only what is new:
```bash
python3 scripts/triage.py --in leads_ghsa.json leads_nvd.json --wp leads_wp.json \
        --attention attention.json --only-new
```
`state/leads.jsonl` is the only run memory: every append is stamped `_ts`, so "have I seen
this before, and when" is read from it rather than kept in a second file that could
disagree with the first. `--since-last-run` sizes each fetch window from the last stamp; a
laptop asleep for a month is clamped at 120 days and **says so**, because advisories in the
uncovered span are absent, not searched-and-missed.

`leads_ghsa.json`, `leads_nvd.json` and `leads_wp.json` are **corpora, not snapshots**: each
run unions its window into what is already on disk, newest record wins per id, and records
that fell out of the window are carried forward rather than deleted — a lead's age is the
patch-lag signal, not rot. Running the daily loop must therefore never shrink a file; if it
does, the merge is broken. A corpus file that cannot be parsed is moved aside to
`<name>.unparseable-<utc>` instead of being silently replaced, and if it cannot be moved
aside either the run writes nothing and exits 2.

`fetch_wordpress.py` spends `--max` on the work the corpus has not done: slugs it has never
resolved first (newest CVE first), then a quarter of the budget on name-only advisories.
`closed_or_removed` counts as resolved — a 404 from the plugin directory is an answer, and
re-asking about dead plugins each run is what used to starve live ones. A failed lookup
never overwrites an answer already on file; it says so and keeps the old record.

`--only-new` writes beside the main outputs (`triaged_new.json`, `table_new.md`,
`leads_new.csv`) and never over them — an empty day must not wipe the scored set that
`handle.py` and `analyze_patch.py` read.

One trap found against the live API: GHSA's `/advisories` returns **exactly 100** records
for a busy window and drops the rest without complaint. One day measured 100 while its
sub-windows unioned to 165, so a daily run could look quiet when it had actually been cut
off. `fetch_ghsa.py` now splits saturated windows (`--max-depth`, default 3) and treats a
full page as "I stopped counting", not "there were this many".

An id is used as a dict key, a set member, a sort tie-break and the argument to `.upper()`
and `os.path.join`, so a feed that ever returned a list/dict/number id used to abort the run
*after* the fetch work was paid for — `TypeError: unhashable type` inside `merge_corpus`.
`common.str_id()` normalizes ids at both boundaries instead of at the dozen read sites: the
fetchers store a string id (or `""`), and `triage.py` coerces ids on the way in so a corpus
written by an older version cannot crash it either. An id that cannot become a string falls
into the existing "dropped N leads with no id" count rather than being silently kept.

All of these failure modes, and the passive guard, are pinned by a self-test — no network,
nothing written outside a temp dir:
```bash
python3 scripts/selftest.py        # add -v to see each case
```
Run it after editing `common.py`, the fetchers, `handle.py`, or `h1_bulk_scope_search.py`. It checks that an
incremental merge can only grow a corpus, that an unwritable or corrupt corpus file is
never replaced blind, that a corrupt ledger line is skipped instead of killing every reader
of the run memory, that a per-run count cap limits *requests made* rather than answers kept
(so a spent quota never reads as a mistyped key), that the HackerOne live path paginates by
cursor, sends a complete Basic header or nothing at all, and never echoes a credential,
and that paths / engine syntax stay
invisible to the target guard while a host or IP is not.

## Notes for the agent using this skill
- No patch evidence at all ⇒ the lead is dropped, not scored: there is nothing to diff
  and therefore no root cause to reason about.
- GHSA WordPress advisories are auto-imported from the same vendor feeds as NVD ones, so
  dedupe by CVE before counting anything; `triage.py` already unions by CVE and keeps
  `other_ids`.
- Coverage caveats worth repeating to the user: nuclei/trickest barely index WP-plugin
  n-days, so absence of a template is weak evidence; the bounty dumps cover only public
  programs.
- Keep answers short. A scored table plus its reasons beats a wall of JSON, and none of
  this makes a finding — a human reading code does.
