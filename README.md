# n-day

A passive vulnerability-research skill for bug bounty and vendor-security work:
it turns "what should I research this week?" into a ranked, evidence-backed
funnel — and stops, by construction, exactly at the line of touching a live
target.

The premise: when a vendor ships a patch, the interesting question is not the
CVE but the **lag** — how many installs still run the vulnerable version, and
what sibling code paths the patch *missed*. That gap is where responsible
n-day research (and payouts) live.

## What it does

```
fetch_ghsa ┐                                       fetch_attention
fetch_nvd  ├─> merge/dedupe ─> triage ─> table.md ─> log_lead ─> analyze_patch ─> [SCOPE GATE] ─> gen_recon_queries
fetch_wordpress ┘                                                      (human, in writing)
```

1. **Fetch** recent GHSA / NVD / WordPress advisories, joined with real
   `active_installs` counts and the vendor's full version ladder.
2. **Triage** with six components: exposure, patch lag, impact class,
   reachability, stealth (KEV / public-PoC attention *demotes* a lead), and
   self-hostedness. Every score ships with the reasons that produced it.
3. **Variant analysis**: download the vendor's own vulnerable and fixed
   release, diff them, classify what the patch added, and report every AJAX /
   REST handler it did not touch — as open leads, never findings.
4. **Scope gate**: a manual, written confirmation (program + asset + a human
   name recorded in `research_log.csv`). No code path in this repo can skip it.
5. **Passive recon**: generate Shodan / Censys / ZoomEye / FOFA / dork query
   *strings* from the patched source's own fingerprints — plus population
   counts where API keys allow.
6. **Handoff** (`handle.py`): a router that stages every lead
   (`fetched → scored → analyzed → gated → recon → briefed → active-ready`)
   and writes cross-skill packets — as files, never as traffic.

## Safety model (enforced, not aspirational)

- **It cannot reach a live target.** Every request goes through a single
  `common.get()` guarded by a host allowlist of the advisory APIs it reads.
- **Scope is a human act.** Gating a lead requires writing a program, an asset
  pattern, and your name into the log; the tool refuses without them.
- **A failed lookup is unknown, never zero.** Missing keys and spent quotas
  report themselves as such.
- **Secrets stay out of output.** Error bodies are redacted; keys are never
  echoed.

## Quick start

```bash
cp .env.example .env          # optional keys; everything degrades gracefully
python3 scripts/handle.py status                    # where the funnel stands
python3 scripts/handle.py pass --since-last-run     # daily incremental run
python3 scripts/triage.py --in leads_ghsa.json leads_nvd.json \
        --wp leads_wp.json --attention attention.json
python3 scripts/analyze_patch.py --id CVE-2026-XXXXX --in triaged.json
python3 scripts/gen_recon_queries.py --id CVE-2026-XXXXX
python3 scripts/selftest.py                         # 59 offline invariants
```

No dependencies: Python 3 standard library only.

`SKILL.md` is the full operating procedure — the master boot sequence, the
per-stage rules, and every quirk found against the live APIs (GHSA's silent
100-record truncation, Shodan's 403-is-both-errors, HackerOne's two-API host).
Generated artifacts (`triaged.json`, `variants/`, `recon/`, `state/`) are
gitignored; the repo holds only the source.
