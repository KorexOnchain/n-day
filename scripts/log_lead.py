#!/usr/bin/env python3
"""
Step 7 — the ledger. One row per event, per lead, so the funnel is auditable.

research_log.csv is APPEND-ONLY. Every call adds a row; the current state of a lead
is its last row. That is deliberate: you keep the history ('parked 2026-10-20,
re-opened after the vendor shipped 2.3, gated under program X') instead of
overwriting it, which is the thing that stops you re-researching a CVE you already
proved was out of scope.

Nothing here authorizes anything. `program_confirmed` is a field YOU fill in only
after references/scope-gate.md has been completed in writing against the live
policy page; the tool cannot verify scope, so it records what you claim and prints
the reminder. --check will tell you which rows claim a status that requires a
program and have none.

Usage:
    python3 log_lead.py --seed-from triaged.json --top 10        # log the funnel's best leads
    python3 log_lead.py --id CVE-2026-112868 --status analyzed --notes "2 siblings open"
    python3 log_lead.py --id CVE-2026-112868 --status gated \\
        --program wordpress --asset "*.wordpress.org" --confirmed-by me
    python3 log_lead.py --list
    python3 log_lead.py --list-open
    python3 log_lead.py --check
"""
import argparse
import csv
import json
import os
import sys

import common

COLUMNS = ["date", "id", "category", "score", "status", "program_confirmed",
           "asset_pattern", "confirmed_by", "notes", "sources"]

# A lead cannot move past these without a named program and an explicit confirmation.
GATED_STATUSES = {"gated", "verified", "reported"}
ALL_STATUSES = ["new", "triaged", "analyzed", "gated", "verified", "reported",
                "parked", "dropped", "reopened"]


def log_path(out):
    return out or os.path.join(common.ROOT, "research_log.csv")


def append_row(row, path):
    new = not os.path.exists(path)
    with open(path, "a", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=COLUMNS)
        if new:
            writer.writeheader()
        writer.writerow(row)
    return path, new


def read_rows(path):
    if not os.path.exists(path):
        return []
    try:
        with open(path, newline="") as f:
            return [dict(r) for r in csv.DictReader(f)]
    except (OSError, csv.Error, UnicodeDecodeError) as exc:
        # This file is the authorization record. Reading it halfway and carrying on would
        # turn "gated" into "not gated" (or the reverse) by accident, so refuse instead.
        print(f"! {path} could not be parsed: {exc} -- refusing to read or write the scope "
              "log rather than guess at it. Repair the file (or move it aside and re-log).",
              file=sys.stderr)
        raise SystemExit(2)


def latest_by_id(rows):
    current = {}
    for row in rows:
        ident = (row.get("id") or "").strip().upper()
        if ident:
            current[ident] = row
    return current


def show(rows, title):
    print(f"=== {title} ({len(rows)}) ===")
    if not rows:
        print("  (none)")
        return
    print(f"  {'id':20s} {'status':9s} {'score':>6s} {'program':22s} notes")
    for row in rows:
        print(f"  {row['id'][:20]:20s} {row['status'][:9]:9s} "
              f"{(row['score'] or '')[:6]:>6s} {(row['program_confirmed'] or '-')[:22]:22s} "
              f"{common.truncate(row['notes'] or '', 60)}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--id", help="CVE/GHSA id the row is about")
    ap.add_argument("--status", choices=ALL_STATUSES, help="what happened to the lead")
    ap.add_argument("--category", default="", help="e.g. wordpress-plugin")
    ap.add_argument("--score", default="", help="triage score, as reported by triage.py")
    ap.add_argument("--program", default="", help="bounty program handle, once the gate is passed")
    ap.add_argument("--asset", default="", help="asset pattern from the program's scope page")
    ap.add_argument("--confirmed-by", default="", dest="confirmed_by",
                    help="who read the scope page and confirmed it (must be a human)")
    ap.add_argument("--notes", default="")
    ap.add_argument("--sources", default="", help="advisory sources that carried this lead")
    ap.add_argument("--seed-from", help="lead file (triaged.json) to log the top rows from")
    ap.add_argument("--top", type=int, default=10, help="how many rows to seed")
    ap.add_argument("--list", action="store_true", help="current state of every logged lead")
    ap.add_argument("--list-open", action="store_true",
                    help="leads still worth working (not reported/dropped/parked)")
    ap.add_argument("--check", action="store_true",
                    help="flag rows whose status claims a gate that was never recorded")
    ap.add_argument("--out", help="log path (default: ./research_log.csv)")
    args = ap.parse_args()

    common.load_env()
    path = log_path(args.out)
    rows = read_rows(path)

    seeded = 0
    if args.seed_from:
        try:
            with open(args.seed_from) as f:
                leads = json.load(f)
        except (OSError, ValueError) as e:
            print(f"! cannot read {args.seed_from}: {e}", file=sys.stderr)
            raise SystemExit(2)
        known = set(latest_by_id(rows))
        candidates = [l for l in leads[:args.top] if l.get("id") and l["id"] not in known]
        for lead in candidates:
            append_row({
                "date": common.now_utc(), "id": lead["id"],
                "category": args.category or lead.get("impact_class") or "",
                "score": lead.get("score", ""), "status": "triaged",
                "program_confirmed": "", "asset_pattern": "", "confirmed_by": "",
                "notes": common.truncate(lead.get("summary") or "", 160),
                "sources": ",".join(lead.get("sources") or []) or lead.get("source", ""),
            }, path)
            seeded += 1
        print(f"[+] logged {seeded} new lead(s) of {min(len(leads), args.top)} considered "
              f"from {args.seed_from} -> {path}"
              + (f" ({min(len(leads), args.top) - seeded} were already in the log)"
                 if seeded < min(len(leads), args.top) else ""))

    if args.list or args.list_open or args.check:
        current = list(latest_by_id(rows).values())
        if args.list:
            show(sorted(current, key=lambda r: r["date"], reverse=True), "all logged leads")
        if args.list_open:
            open_rows = [r for r in current
                         if r["status"] not in ("reported", "dropped", "parked")]
            show(sorted(open_rows, key=lambda r: -float(r["score"] or 0)),
                 "open leads (worth working)")
            if open_rows:
                print("\n* 'open' means still in your funnel, NOT authorized. A lead becomes")
                print("  actionable only at status=gated, which needs a real program + asset.")
        if args.check:
            bad = [r for r in current
                   if r["status"] in GATED_STATUSES
                   and (not r["program_confirmed"] or not r["asset_pattern"]
                        or not r["confirmed_by"])]
            if bad:
                print(f"! {len(bad)} row(s) claim a post-gate status with no gate recorded:")
                show(bad, "gate violations")
                print("  Fix by filling in --program/--asset/--confirmed-by from the live")
                print("  scope page, or move the row back to --status analyzed.")
            else:
                print("[+] no rows claim gated/verified/reported without a recorded program")
        if not (args.id and args.status):
            return

    if args.id and args.status:
        if args.status in GATED_STATUSES and args.asset and args.asset.count("*") == 0 \
                and common.find_target_like(args.asset):
            # Recording a scope pattern is documentation, not interaction, so this is a
            # warning rather than a refusal -- but a bare hostname is not a scope pattern.
            common.log_event("*", f"--asset '{args.asset}' names one machine, not a scope "
                                  "pattern. Scope pages list wildcards/CIDRs/app bundles; "
                                  "double-check you copied the program's wording.")
        if args.status in GATED_STATUSES and not (args.program and args.asset
                                                  and args.confirmed_by):
            print(f"\n! status={args.status} requires --program, --asset and --confirmed-by.\n"
                  "Those are only writable once references/scope-gate.md has been completed\n"
                  "against the program's live policy page. Until then the lead is at best\n"
                  "'analyzed'. Nothing in this tool can confirm scope for you.\n",
                  file=sys.stderr)
            raise SystemExit(2)
        prior = latest_by_id(rows).get(args.id)
        row = {
            "date": common.now_utc(), "id": args.id,
            "category": args.category or (prior or {}).get("category", ""),
            "score": args.score or (prior or {}).get("score", ""),
            "status": args.status,
            "program_confirmed": args.program or (prior or {}).get("program_confirmed", ""),
            "asset_pattern": args.asset or (prior or {}).get("asset_pattern", ""),
            "confirmed_by": args.confirmed_by or (prior or {}).get("confirmed_by", ""),
            "notes": args.notes, "sources": args.sources or (prior or {}).get("sources", ""),
        }
        append_row(row, path)
        common.log_event("+", f"{args.id} -> {args.status}"
                              + (f" under program {args.program}" if args.program else ""))
        print(f"-> {path} (last row per id is the current state)")
        return

    if not (args.seed_from or args.list or args.list_open or args.check):
        ap.print_help()
        print("\n! Nothing to do: pass --seed-from, --id with --status, --list, "
              "--list-open or --check.", file=sys.stderr)
        raise SystemExit(2)


if __name__ == "__main__":
    main()
