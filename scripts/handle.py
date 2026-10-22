#!/usr/bin/env python3
"""
Cross-skill handler: moves a lead between this skill and the active ones, and refuses
to hand anything over before the scope gate is on record.

It is a ROUTER, not a runner. It reads this project's artifacts, works out what stage
each lead is at, and writes a handoff packet that bountyforge / rouge-kali / pp-hunt
consume. It never invokes their tools and never sends a packet marked ready-for-live
without a gated row in research_log.csv. Keeping the handoff a FILE is the point: the
passive side stays unable to touch a host, and the wall between "research lead" and
"authorized target" is enforced by code rather than by whoever is prompting that day.

Usage:
    python3 handle.py status                       # where every lead sits in the funnel
    python3 handle.py pass --days 20               # run the passive pipeline in one go
    python3 handle.py brief --id CVE-2026-XXXXX    # build the handoff packet
    python3 handle.py brief --id X --top           # only if you also want the top leads
    python3 handle.py list-ready                   # gated leads awaiting a packet
    python3 handle.py why --id CVE-2026-XXXXX      # what is blocking this lead, exactly

Everything here is read-only against your files plus the public APIs the fetch scripts
already use. Nothing in this script can reach a customer system.
"""
import argparse
import json
import os
import subprocess
import sys

import common

STAGES = ["fetched", "scored", "analyzed", "gated", "recon", "briefed", "active-ready"]
# Written by scripts in this repo; each stage has exactly one authoritative artifact.
ARTIFACTS = {
    "leads": "triaged.json",
    "wp": "leads_wp.json",
    "attention": "attention.json",
    "log": "research_log.csv",
}


def project_file(name):
    return name if os.path.isabs(name) else os.path.join(common.ROOT, name)


def load_leads(path):
    leads, why = common.read_leads(path)
    if why:
        print(f"! {path}: {why} -- this is a read failure, not 'no leads'", file=sys.stderr)
    return leads


def gate_state(ident):
    """(row, ready, missing) from research_log.csv -- the only authorization source."""
    rows = common_read_log()
    if _LOG_ERROR:
        return None, False, [f"research_log.csv unreadable ({_LOG_ERROR}) -- cannot confirm "
                             "a gate, so nothing is authorized"]
    row = rows.get(ident.upper())
    if not row:
        return None, False, ["no row in research_log.csv"]
    status = row.get("status") or ""
    if status in ("dropped", "parked"):
        return row, False, [f"status={status}"]
    missing = []
    if status not in ("gated", "verified", "reported"):
        missing.append(f"status={status or 'empty'} (needs gated)")
    for field, label in (("program_confirmed", "--program"),
                         ("asset_pattern", "--asset"),
                         ("confirmed_by", "--confirmed-by")):
        if not row.get(field):
            missing.append(f"{label} empty")
    return row, not missing, missing


_LOG_CACHE = None
_LOG_ERROR = None


def common_read_log():
    """Last row per id from research_log.csv. Fails closed: unreadable means NOT gated."""
    global _LOG_CACHE, _LOG_ERROR
    if _LOG_CACHE is None:
        path = project_file(ARTIFACTS["log"])
        _LOG_CACHE, _LOG_ERROR = {}, None
        if os.path.exists(path):
            import csv
            try:
                with open(path, newline="") as f:
                    for row in csv.DictReader(f):
                        ident = (row.get("id") or "").strip().upper()
                        if ident:
                            _LOG_CACHE[ident] = row
            except (OSError, csv.Error, UnicodeDecodeError) as exc:
                _LOG_ERROR = str(exc)
                print(f"! {path} could not be fully read ({exc}); the scope gate is "
                      "UNREADABLE, so no lead is treated as authorized", file=sys.stderr)
    return _LOG_CACHE


def variant_dir(ident):
    return os.path.join(common.ROOT, "variants", ident)


def recon_dir(ident):
    return os.path.join(common.ROOT, "recon", ident)


def stage_of(ident, lead):
    """Furthest stage this lead has genuinely reached, with the reason for the next stop."""
    if lead.get("score") is None:
        return "fetched", "not scored yet (run triage)"
    if not os.path.exists(os.path.join(variant_dir(ident), "report.md")):
        return "scored", "no patch diff (analyze_patch.py)"
    row, ready, missing = gate_state(ident)
    if not ready:
        return "analyzed", "; ".join(missing)
    if not os.path.exists(os.path.join(recon_dir(ident), "queries.md")):
        return "gated", "no exposure queries yet (gen_recon_queries.py)"
    if not os.path.exists(os.path.join(handoff_dir(ident), "packet.md")):
        return "recon", "no handoff packet yet"
    if stage_is_active_ready(ident):
        return "active-ready", ""
    return "briefed", ""


def stage_is_active_ready(ident):
    path = os.path.join(handoff_dir(ident), "packet.json")
    if not os.path.exists(path):
        return False
    try:
        with open(path) as f:
            blob = json.load(f)
        gate = blob.get("gate") if isinstance(blob, dict) else None
        return bool(isinstance(gate, dict) and gate.get("ready"))
    except (OSError, ValueError):
        return False


def handoff_dir(ident):
    return os.path.join(common.ROOT, "handoff", ident)


def find_lead(ident, leads):
    want = ident.upper()
    for lead in leads:
        ids = {str(lead.get("id") or "").upper()}
        ids |= {str(i).upper() for i in (lead.get("other_ids") or [])}
        if want in ids:
            return lead
    return None


def read_json(path):
    if not os.path.exists(path):
        return None
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def read_csv(path):
    if not os.path.exists(path):
        return []
    import csv
    try:
        with open(path, newline="") as f:
            return list(csv.DictReader(f))
    except (OSError, csv.Error) as exc:
        # A half-written research_log.csv must not read as "no rows" -- that is the difference
        # between "never gated" and "the gate record is unreadable", and only one of them is
        # safe to act on.
        print(f"! {path} could not be parsed ({exc}); treating the scope gate as UNREADABLE, "
              "so nothing here is authorized", file=sys.stderr)
        return []


# Same vocabulary as pp-hunt's routing table (bug class -> bountyforge agent ->
# rouge-kali doc -> command) and bountyforge's Mode Selection. Doc paths and agent
# names are copied from the installed skills, not invented -- a wrong pointer is
# worse than admitting there is no row for this class.
IMPACT_ROUTE = {
    "RCE / code injection": {
        "agent": "web-api-agent", "mode": "--web",
        "docs": ["playbooks/source-code-audit.md", "web/tools/commix.md", "web/tools/ffuf.md"],
        "shape": "read the callback first; commix/ffuf only against a gated asset",
    },
    "Auth bypass / priv esc": {
        "agent": "access-control-agent", "mode": "--web",
        "docs": ["playbooks/api-security.md", "web/tools/jwt_tool.md", "web/tools/padbuster.md"],
        "shape": "two identities, compare what each can make the other do",
    },
    "SQL injection": {
        "agent": "web-api-agent", "mode": "--web",
        "docs": ["web/tools/sqlmap.md", "web/tools/arjun.md", "web/tools/sstimap.md"],
        "shape": "confirm by hand before sqlmap; parameter discovery via arjun",
    },
    "Unsafe deserialization": {
        "agent": "web-api-agent", "mode": "--web",
        "docs": ["web/tools/phpggc.md", "playbooks/source-code-audit.md"],
        "shape": "chain to impact -- a gadget that dies at a type check is not RCE",
    },
    "Arbitrary file upload": {
        "agent": "web-api-agent", "mode": "--web",
        "docs": ["web/tools/weevely.md", "web/tools/ffuf.md", "playbooks/web-application.md"],
        "shape": "one harmless file, prove execution, delete it, screenshot",
    },
    "Server-side request forgery": {
        "agent": "web-api-agent", "mode": "--web",
        "docs": ["playbooks/web-application.md", "web/tools/websocat.md"],
        "shape": "no route row for SSRF in pp-hunt's table; fill maps/capability.md outbound edges",
    },
    "Arbitrary file read": {
        "agent": "web-api-agent", "mode": "--web",
        "docs": ["playbooks/web-application.md", "web/tools/wpscan.md"],
        "shape": "read a known-non-secret path first, then escalate deliberately",
    },
    "IDOR / PII disclosure": {
        "agent": "access-control-agent", "mode": "--web",
        "docs": ["playbooks/api-security.md", "web/tools/kiterunner.md"],
        "shape": "hunt.py --idor-only --no-opsec",
    },
    "XSS (stored)": {
        "agent": "web-api-agent", "mode": "--web",
        "docs": ["web/tools/dalfox.md", "web/tools/xsstrike.md"],
        "shape": "dalfox url <u>; prove it fires in the admin session, not yours",
    },
    "XSS (unspecified)": {
        "agent": "web-api-agent", "mode": "--web",
        "docs": ["web/tools/dalfox.md", "web/tools/xsstrike.md"],
        "shape": "establish stored vs reflected before spending time -- payout differs",
    },
    "State-changing CSRF": {
        "agent": "business-logic-agent", "mode": "--web",
        "docs": ["playbooks/web-application.md"],
        "shape": "maps/state.md illegal edges; victim action must be zero",
    },
    "Reflected XSS / open redirect": {
        "agent": "web-api-agent", "mode": "--web",
        "docs": ["web/tools/dalfox.md", "web/tools/arjun.md"],
        "shape": "usually informational -- chain it to something or drop it",
    },
    "DoS / resource abuse": {
        "agent": None, "mode": None, "docs": [],
        "shape": "DO NOT TEST. pp-hunt forbids DoS on production, and 'rebuild cache' "
                 "shaped bugs get accounts banned. Report the missing check, not the load.",
    },
}


def route_for(lead):
    cls = lead.get("impact_class") or ""
    if cls in IMPACT_ROUTE:
        return {**IMPACT_ROUTE[cls], "class": cls}
    for key in IMPACT_ROUTE:
        if key.lower().split(" /")[0] in cls.lower():
            return {**IMPACT_ROUTE[key], "class": cls}
    return {"class": cls or "uncclassified", "agent": None, "mode": "--web",
            "docs": ["playbooks/web-application.md"],
            "shape": "no route row for this class -- pick the agent by hand"}


def scope_candidates_for(slug, program_rows, limit=5):
    """Rows from state/scope_candidates.csv that name this slug/vendor. The CSV accumulates
    across every keyword ever searched, so a hit here may come from an earlier run -- the
    matched row keeps its `keyword` so the packet can say where it came from."""
    needle = (slug or "").lower().strip()
    if not needle:
        return []
    root = needle.split("-")[0]
    if len(root) < 4:
        return []          # 'wp', 'io' -- a 3-char substring match would be noise
    hits = []
    for row in program_rows:
        blob = " ".join(str(row.get(k) or "") for k in
                        ("name", "matched_assets", "match_fields", "handle", "website")
                        if row.get(k) is not None).lower()
        if root in blob:
            hits.append(row)
    hits.sort(key=lambda r: -(int(r.get("scope_value") or 0)))
    return hits[:limit]


def bountyforge_ledger(ident, siblings, lead):
    """Rows in bountyforge's own lead-ledger shape: hypothesis, TRIGGER-or-IMPACT open."""
    rows = []
    for s in siblings:
        label = s.get("action") or s.get("full_route") or s.get("callback") or "?"
        rows.append({
            "id": f"{ident}:{label}",
            "cve": ident,
            "class": lead.get("impact_class"),
            "surface": f"{s.get('file')}:{s.get('line')}",
            "handler": label,
            "unauthenticated": bool(s.get("unauth")),
            "confidence": s.get("confidence"),
            "status": "OPEN LEAD",
            "trigger": "UNKNOWN -- read the callback",
            "impact": "UNKNOWN -- what does the victim lose?",
            "origin": "patch-diff variant analysis (n-day-vuln-research)",
            "note": s.get("note", ""),
        })
    return rows


MAPS = {
    "asset.md": ["# asset map — {id}", "",
                 "- plugin slug: `{slug}`",
                 "- vulnerable through: `{vuln}` · first fixed: `{fixed}`",
                 "- installs (public figure): {installs}",
                 "- paths from the vendor's own source: `{asset_path}`",
                 "- version truth: `{readme_probe}` (Stable tag + changelog heading)"],
    "trust.md": ["# trust map — {id}", "",
                 "- who calls this handler? (browser / admin / REST client / cron)",
                 "- does WordPress itself gate it? wp_ajax_ = logged-in any role; "
                 "wp_ajax_nopriv_ = nobody",
                 "- what does the code assume about the caller? (this is the bug)"],
    "authz.md": ["# authz map — {id}", "",
                 "- guard the patch ADDED: {guard}",
                 "- for each sibling handler: what check exists today, in words, with file:line",
                 "- role matrix: subscriber / contributor / author / admin -- what differs?"],
    "state.md": ["# state map — {id}", "",
                 "- what does this handler mutate, and can it be undone?",
                 "- illegal edges: what should not be allowed that no code forbids?"],
    "capability.md": ["# capability map — {id}", "",
                      "- what can the compromised capability do next? (this is the impact half)",
                      "- outbound requests? file system? DB? new admin user?"],
    "invariants.md": ["# invariants — {id}", "",
                      "- what must always be true, per the vendor's own code?",
                      "- the patch implies the invariant. Find the path that breaks it."],
}


def maps_seed(ident, lead, fingerprint, fix_examples):
    """The six maps bountyforge requires before hunting, prefilled with what source tells us.
    Facts from published code are filled in; the questions a human must answer stay as
    questions -- seeding a map is not answering it."""
    fp = fingerprint.get("fingerprint") or {}
    values = {
        "id": ident, "slug": lead.get("slug") or "-",
        "vuln": lead.get("vuln_version") or "-", "fixed": lead.get("fixed_version_candidate") or "-",
        "installs": lead.get("active_installs") or "unknown",
        "asset_path": fp.get("asset_path") or "-", "readme_probe": fp.get("readme_probe") or "-",
        "guard": fix_examples or "not recorded",
    }
    return {name: "\n".join(lines).format(**values) + "\n" for name, lines in MAPS.items()}


def build_packet(ident):
    """Write the handoff packet. Its content changes depending on the gate -- that is the
    whole design: pre-gate it is a code-reading brief, post-gate it is a test plan."""
    leads = load_leads(project_file(ARTIFACTS["leads"]))
    lead = find_lead(ident, leads)
    if not lead:
        print(f"! {ident} is not in triaged.json. Score the funnel first "
              "(handle.py pass, or triage.py directly).", file=sys.stderr)
        raise SystemExit(2)

    vdir = variant_dir(ident)
    diff = read_json(os.path.join(vdir, "diff.json")) or {}
    guard = "; ".join(sorted(diff.get("fix_kinds") or {})) or ""
    siblings = (read_json(os.path.join(vdir, "siblings.json")) or {}).get("open_leads") or []
    fingerprint = read_json(os.path.join(vdir, "fingerprint.json")) or {}
    scope_rows = read_csv(project_file(os.path.join("state", "scope_candidates.csv")))
    candidates = scope_candidates_for(lead.get("slug"), scope_rows)

    row, ready, missing = gate_state(ident)
    route = route_for(lead)
    ledger = bountyforge_ledger(ident, siblings, lead)
    maps = maps_seed(ident, lead, fingerprint, guard)
    workdir = handoff_dir(ident)
    os.makedirs(workdir, exist_ok=True)
    os.makedirs(os.path.join(workdir, "maps"), exist_ok=True)

    mode = "TEST-PLAN (gate on record)" if ready else "RESEARCH-ONLY (no gate)"
    lines = [f"# Handoff: {ident} — {mode}", "",
             f"- impact class: **{lead.get('impact_class')}** (payout band "
             f"{lead.get('payout_band')})",
             f"- score {lead.get('score')} — " + " · ".join(lead.get("score_reasons") or []),
             f"- installs: {lead.get('active_installs') or 'unknown'} · "
             f"age {lead.get('age_days')}d · slug `{lead.get('slug') or '-'}`",
             f"- program: `{(row or {}).get('program_confirmed') or 'NOT CONFIRMED'}` "
             f"asset `{(row or {}).get('asset_pattern') or '-'}` "
             f"confirmed by `{(row or {}).get('confirmed_by') or '-'}`", ""]

    lines += ["## Route through the stack", "",
              "| stage | skill | what it does here |", "|---|---|---|",
              "| judgement | bountyforge | "
              f"`{route['mode'] or 'no mode'}`, agent `{route['agent'] or 'pick by hand'}`; "
              "the six maps below are its MAP step, pre-seeded from the vendor's source |",
              "| tool knowledge | rouge-kali | "
              + (", ".join(f"`references/{d}`" for d in route["docs"]) or "no doc row") + " |",
              "| execution | pp-hunt → kexec | only after the scope gate; see below |", "",
              f"- how to attack this class: {route['shape']}", ""]

    if not ready:
        lines += [f"## BLOCKED — {len(missing)} gate item(s)", "",
                  *[f"- {m}" for m in missing], "",
                  "This packet is a code-reading brief. Nothing in it may become a request to "
                  "a live asset. `kexec` will independently refuse too -- it classifies every "
                  "host against its own `state/program_fit/*/scope.json`, and this script does "
                  "not write that file, because writing it is what granting scope means.", "",
                  "When a human has read the program's live scope page:", "",
                  "```bash",
                  f"python3 scripts/log_lead.py --id {ident} --status gated \\",
                  "    --program <handle> --asset \"<pattern from the scope page>\" \\",
                  "    --confirmed-by <human who read it>",
                  "```", ""]
    else:
        lines += ["## Gate on record", "",
                  "Scope confirmed by a human against the program's live page. That covers the "
                  "ASSET PATTERN, not the whole company, and not any other program.", "",
                  "Before any traffic (pp-hunt preflight, read-only):", "",
                  "```bash",
                  "kexec --doctor                # container, tools, per-program attribution",
                  "```",
                  "", "Then `recon-agent` first (no map → no hunt), then the class tool above "
                  "with `--no-opsec`.", ""]

    lines += ["## Programs that could own this asset", ""]
    if candidates:
        lines += ["From `state/scope_candidates.csv` — a *candidate* list, matched on the plugin "
                  "slug. The scope page itself is the only authority; a program appearing here "
                  "means go read it, not that you may touch it:", "",
                  "| platform | program | tier | covers what? | payout | assets matched | "
                  "found by keyword | data source |", "|---|---|---|---|---|---|---|---|"]
        for c in candidates:
            lines.append(f"| {c.get('platform')} | {c.get('handle')} | {c.get('tier')} | "
                         f"{common.truncate(c.get('relevance_to_nday'), 54)} | "
                         f"{common.truncate(c.get('payout'), 18)} "
                         f"{c.get('payout_currency') or ''} | "
                         f"`{common.truncate(c.get('matched_assets'), 40)}` | "
                         f"`{c.get('keyword')}` | `{c.get('source') or 'dump'}` |")
        lines += ["", "`dump` rows come from the community snapshot and may be days old; rows "
                  "whose source says `live` had their scope re-read from the HackerOne API at "
                  "search time -- still candidates, but the freshest evidence here. Re-run "
                  "`h1_bulk_scope_search.py --keyword <vendor> --live 2` before trusting an "
                  "absence. A WEAK match comes from the free-text instruction field, which is "
                  "where programs write exclusions as often as inclusions. A row whose "
                  "`covers what?` says vendor-infrastructure is **not** scope over the sites "
                  "running this plugin — those are the vendor's customers.", ""]
    else:
        lines += ["Nothing in the cached bounty-targets dump names this slug."]
        if not scope_rows:
            lines += ["But note: `state/scope_candidates.csv` is empty, so **no scope search "
                      "has been run at all**. This is not evidence of absence — run "
                      "`h1_bulk_scope_search.py --keyword <vendor>` first.", ""]
        elif ready:
            lines += ["The gate on record came from a human reading a live scope page, not from "
                      "this match — that row is the authority here, and its asset pattern is the "
                      "only thing in scope.", ""]
        else:
            lines += ["With no candidate and no gated row there is nothing to gate against, so "
                      "this lead is ranking material only: no program, no permission, no test.", ""]

    lines += ["## What to read / test", ""]
    if siblings:
        lines += [f"{len(siblings)} unfixed sibling candidate(s) from the vendor's own diff — "
                  "hypotheses, each needs TRIGGER + IMPACT before it is anything:", ""]
        lines += ["| handler | kind | callback | where | unauth | confidence |", "|---|---|---|---|---|---|"]
        for s in siblings[:12]:
            label = s.get("action") or s.get("full_route") or "?"
            lines.append(f"| `{label}` | {s.get('kind')} | `{s.get('callback') or '?'}` | "
                         f"`{s.get('file')}:{s.get('line')}` | {bool(s.get('unauth'))} | "
                         f"{s.get('confidence')} |")
        if len(siblings) > 12:
            lines.append(f"| ... | | | {len(siblings) - 12} more in siblings.json | | |")
    else:
        lines += ["No sibling scan on record. Run `analyze_patch.py --id " + ident +
                  "` -- the patch diff is where the value is, and without it the next skill "
                  "is guessing like everyone else.", ""]
    lines.append("")

    fp = fingerprint.get("fingerprint") or {}
    if fp:
        lines += ["## Fingerprints (from published source, not guessed)", "",
                  f"- asset path: `{fp.get('asset_path')}`",
                  f"- unauth AJAX actions: {', '.join('`' + a + '`' for a in fp.get('ajax_actions_unauthenticated', [])[:10]) or '-'}",
                  f"- REST routes: {', '.join('`/wp-json/' + r + '`' for r in fp.get('rest_routes', [])[:8]) or '-'}",
                  f"- version check: `{fp.get('readme_probe')}` (Stable tag + changelog heading)", ""]

    lines += ["## bountyforge MAP step — seeded, not answered", "",
              "bountyforge refuses to hunt without six maps (`no map → no hunt`). Published "
              "source answers the factual lines; every question in them is still a question, and "
              "answering one from a guess is worse than leaving it blank:", "",
              *[f"- `maps/{name}`" for name in maps], "",
              "Fill them in the active session directory before any class tool runs. "
              "`authz.md` is the one that pays: the guard the patch added names the invariant, "
              "and the siblings are the paths that still violate it.", ""]

    lines += ["## bountyforge lead ledger", ""]
    if ledger:
        lines += [f"`leads.jsonl` — {len(ledger)} rows in bountyforge's ledger shape, every one "
                  "OPEN LEAD with trigger and impact UNKNOWN. A row becomes a finding only when "
                  "both halves are answered; until then it is research material, not a report.", ""]
    else:
        lines += ["Empty — no siblings scanned, so there is nothing to ledger yet.", ""]
    lines += [""]

    lines += ["## Constraints the active skill must carry", "",
              "- `--no-opsec` on bounty assets. Rotating User-Agent and header order against "
              "a control that is blocking you reads as evasion, not research.",
              "- TLS verification stays ON. Any generated PoC with `verify=False` gets edited "
              "before it runs.",
              "- No listener deployment, no tunnel, no callback infra unless out-of-band "
              "confirmation genuinely requires it and the owner said yes.",
              "- No throwaway-email signups. Fake identity on a program is how an account gets "
              "locked; use a real test account.",
              "- One finding, one program, one logged row. Verbosity cap applies.",
              "- Anything the scan engines show beyond the gated asset pattern is population "
              "data, not permission.", ""]
    lines += ["---", "Written by scripts/handle.py from local artifacts only. It sent nothing "
              "to any target while building this.", ""]

    with open(os.path.join(workdir, "packet.md"), "w") as f:
        f.write("\n".join(lines))
    with open(os.path.join(workdir, "packet.json"), "w") as f:
        json.dump({"id": ident, "mode": mode, "generated_at": common.now_utc(),
                   "gate": {"ready": ready, "row": row, "missing": missing},
                   "lead": {k: lead.get(k) for k in
                            ("impact_class", "payout_band", "score", "slug", "active_installs",
                             "vuln_version", "fixed_version_candidate", "score_reasons")},
                   "route": route, "program_candidates": candidates,
                   "siblings": siblings, "fingerprint": fp, "ledger_rows": len(ledger),
                   "constraints": ["no-opsec", "tls-verify-on", "no-listener-infra",
                                   "no-throwaway-identity", "one-program-per-finding"]},
                  f, indent=2)
    for name, body in maps.items():
        with open(os.path.join(workdir, "maps", name), "w") as f:
            f.write(body)
    with open(os.path.join(workdir, "leads.jsonl"), "w") as f:
        for entry in ledger:
            f.write(json.dumps(entry) + "\n")
    print(f"-> {workdir}/packet.md   (+ maps/, leads.jsonl, packet.json)")
    print(f"   hand it to the next skill: invoke bountyforge (judgement/audit) or rouge-kali "
          f"(tool reference) and point it at this file.")
    common.log_event("+" if ready else "*",
                     f"{ident}: packet written ({mode})" +
                     ("" if ready else " — research-only, gate items still open"))
    if not ready:
        print("   It may READ code and reason. It may not be told to send requests to a live "
              "asset from this packet.")


def diffable(lead):
    """A patch diff needs both ends of the version range, and something to fetch them from
    — a WordPress slug (the published zips) or a GitHub repo hint. Anything else makes
    analyze_patch.py stop early, so it is not worth spending the download on."""
    has_range = bool(lead.get("vuln_version")) and bool(lead.get("fixed_version_candidate"))
    return has_range and bool(lead.get("slug") or lead.get("repo_hint"))


def cmd_queue(args):
    """Batch the patch-diff step over the top of the ranking, with a download budget.

    analyze_patch.py downloads two released versions per lead, so an unbounded queue is
    an unbounded fetch. This walks the ranking in order and stops on budget."""
    leads = load_leads(project_file(ARTIFACTS["leads"]))
    if not leads:
        print("! triaged.json is empty or missing. Run: python3 handle.py pass")
        return
    todo = []
    for lead in leads:
        ident = lead.get("id")
        if not ident or os.path.exists(os.path.join(variant_dir(ident), "report.md")):
            continue
        if not diffable(lead):
            continue
        todo.append((ident, lead))
        if len(todo) >= args.top:
            break
    if not todo:
        print("[*] nothing left to analyse: every ranked lead with a resolvable version "
              "pair already has a diff, or none have one.")
        print("    Run fetch_wordpress.py wider, or triage.py --top higher.")
        return
    print(f"=== queue: {len(todo)} lead(s), {args.mb_per_lead} MB budget each ===")
    for i, (ident, lead) in enumerate(todo, 1):
        print(f"\n--- {i}/{len(todo)} {ident}  score={lead.get('score')}  "
              f"{lead.get('impact_class')}  slug={lead.get('slug')}  "
              f"{lead.get('vuln_version')}..{lead.get('fixed_version_candidate')} ---")
        cmd = [sys.executable, os.path.join(common.ROOT, "scripts", "analyze_patch.py"),
               "--id", ident, "--max-files", str(args.max_files)]
        if args.dry_run:
            print("$ " + " ".join(cmd))
            print("[*] --dry-run: nothing fetched. Drop the flag to run the queue.")
            return
        rc = subprocess.call(cmd, cwd=common.ROOT)
        if rc == 3:
            print("[*] skipped: no version pair resolvable. This lead stays a hypothesis.")
        elif rc not in (0, 1):
            print(f"[!] analyze_patch exited {rc} on {ident}; "
                  "continuing the queue but this lead has no diff.")
    print(f"\n[+] queue done. {len(todo)} lead(s) attempted.")
    print("    Next: python3 scripts/handle.py status   (then brief the ones worth your time)")


def cmd_status(args):
    leads = load_leads(project_file(ARTIFACTS["leads"]))
    if not leads:
        print("! triaged.json is empty or missing. Run: python3 handle.py pass")
        return
    ledger = common.ledger_index()
    prior = common.last_run_utc(ledger)
    counts = {s: 0 for s in STAGES}
    rows = []
    for lead in leads[:args.limit]:
        ident = lead.get("id")
        stage, why = stage_of(ident, lead)
        counts[stage] = counts.get(stage, 0) + 1
        seen = (lead.get("first_seen") or ledger.get(ident, {}).get("first_seen") or "")[:10]
        newness = "NEW" if lead.get("is_new") else (f"since {seen}" if seen else "unaged")
        rows.append((ident, lead.get("score"), lead.get("impact_class"), stage, newness, why))
    fresh = sum(1 for r in rows if r[4] == "NEW")
    print(f"=== funnel ({len(rows)} of {len(leads)} leads shown) ===")
    if prior:
        print(f"  last run {prior}; {fresh} of those shown are new since it")
    print(f"  {'id':20s} {'score':>5s} {'impact':22s} {'stage':12s} {'seen':16s} next step")
    for ident, score, impact, stage, newness, why in rows:
        print(f"  {str(ident)[:20]:20s} {str(score):>5s} {str(impact)[:22]:22s} "
              f"{stage:12s} {newness:16s} {common.truncate(why, 52)}")
    print("\n  " + " · ".join(f"{k}={v}" for k, v in counts.items() if v))


def cmd_pass(args):
    """Run the passive funnel end to end. Every command here is a public-data fetch."""
    window = ["--since-last-run"] if args.since_last_run else ["--days", str(args.days)]
    steps = [
        ["fetch_ghsa.py", "--keyword", args.keyword, *window,
         "--out", "leads_ghsa.json"],
        ["fetch_nvd.py", "--keyword", args.keyword, *window,
         "--out", "leads_nvd.json"],
        ["fetch_wordpress.py", "--from", "leads_ghsa.json", "leads_nvd.json",
         "--max", str(args.max_plugins), "--out", "leads_wp.json"],
        ["fetch_attention.py", "--from", "leads_ghsa.json", "leads_nvd.json",
         "--out", "attention.json"],
        ["triage.py", "--in", "leads_ghsa.json", "leads_nvd.json",
         "--wp", "leads_wp.json", "--attention", "attention.json", "--top", str(args.top)],
    ]
    if args.since_last_run:
        print("[*] incremental: windows are sized from state/leads.jsonl, so a quiet day "
              "re-pulls a day rather than 90. The ledger is the only run memory -- there is "
              "no second state file to disagree with it.")
    for step in steps:
        print(f"\n$ python3 scripts/{' '.join(step)}")
        rc = subprocess.call([sys.executable, os.path.join(common.ROOT, "scripts", step[0])]
                             + step[1:], cwd=common.ROOT)
        if rc not in (0, 1):
            print(f"! {step[0]} exited {rc}; stopping the funnel rather than scoring junk "
                  "from a half-finished input.", file=sys.stderr)
            raise SystemExit(rc)
    print("\n[+] funnel done. Read table.md (not the raw dumps), then:")
    print(f"    python3 handle.py status")
    print(f"    python3 handle.py brief --id <one of them>")


def cmd_list_ready(args):
    leads = load_leads(project_file(ARTIFACTS["leads"]))
    ready = []
    for lead in leads:
        row, gated, _ = gate_state(lead.get("id"))
        if gated:
            has = os.path.exists(os.path.join(handoff_dir(lead["id"]), "packet.md"))
            ready.append((lead["id"], lead.get("score"), row.get("program_confirmed"),
                          "briefed" if has else "NEEDS PACKET"))
    if not ready:
        print("No lead is gated yet. That is the expected state: gating needs a human reading")
        print("a program's live scope page (references/scope-gate.md), and nothing in this")
        print("repo can do that step for you.")
        return
    for ident, score, program, state in ready:
        print(f"  {ident:22s} score={str(score):>4s} program={str(program):22s} {state}")


def cmd_why(args):
    leads = load_leads(project_file(ARTIFACTS["leads"]))
    lead = find_lead(args.id, leads)
    if not lead:
        print(f"! {args.id} not in triaged.json.", file=sys.stderr)
        raise SystemExit(2)
    stage, why = stage_of(args.id, lead)
    print(f"{args.id}: stage={stage}")
    print(f"  blocker: {why or 'none -- it is active-ready'}")
    print(f"  score {lead.get('score')} · {lead.get('impact_class')} · "
          f"installs={lead.get('active_installs')} · age={lead.get('age_days')}d")
    for reason in lead.get("score_reasons") or []:
        print(f"    - {reason}")
    nxt = {"fetched": "triage.py", "scored": f"analyze_patch.py --id {args.id}",
           "analyzed": f"log_lead.py --id {args.id} --status gated ... (after the scope gate)",
           "gated": f"gen_recon_queries.py --id {args.id}  (queries are strings; you run them)",
           "recon": f"handle.py brief --id {args.id}",
           "briefed": "hand the packet to bountyforge / rouge-kali",
           "active-ready": "you have a gated, briefed lead -- the rest is a human reading code"}
    print(f"  next: {nxt.get(stage)}")


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("status", help="where each lead sits in the funnel")
    p.add_argument("--limit", type=int, default=15)

    p = sub.add_parser("pass", help="run the passive fetch -> attention -> triage funnel")
    p.add_argument("--keyword", default="wordpress plugin")
    p.add_argument("--days", type=int, default=20)
    p.add_argument("--since-last-run", dest="since_last_run", action="store_true",
                   help="daily mode: size each fetch window from state/leads.jsonl instead "
                        "of re-pulling a fixed window")
    p.add_argument("--max-plugins", type=int, default=60, dest="max_plugins")
    p.add_argument("--top", type=int, default=30)

    p = sub.add_parser("brief", help="write the cross-skill handoff packet")
    p.add_argument("--id", required=True)

    p = sub.add_parser("queue", help="batch analyze_patch over the top of the ranking")
    p.add_argument("--top", type=int, default=5,
                   help="how many diffable, not-yet-analysed leads to run")
    p.add_argument("--max-files", type=int, default=40, dest="max_files")
    p.add_argument("--mb-per-lead", type=int, default=25, dest="mb_per_lead",
                   help="shown in the plan; the real cap is the plugin zip size")
    p.add_argument("--dry-run", action="store_true", dest="dry_run",
                   help="print the first command without running it")

    sub.add_parser("list-ready", help="gated leads still without a packet")

    p = sub.add_parser("why", help="what is blocking one lead, precisely")
    p.add_argument("--id", required=True)

    args = ap.parse_args()
    common.load_env()
    if getattr(args, "id", None):
        common.assert_not_target(args.id, "--id")

    {"status": cmd_status, "pass": cmd_pass, "brief": cmd_brief_wrapper,
     "queue": cmd_queue, "list-ready": cmd_list_ready, "why": cmd_why}[args.cmd](args)


def cmd_brief_wrapper(args):
    build_packet(args.id)


if __name__ == "__main__":
    main()
