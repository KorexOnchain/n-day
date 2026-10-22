# Scope Gate — Mandatory Before Any Target Work

This checklist exists because a good lead (CVE + patch diff + low PoC visibility)
is **not** the same thing as an authorized target. Step 5 (recon queries) and any
version-verification against a real asset only happen after every box below is
checked, *in writing*, for a specific named program.

Do not skip this because a lead looks promising, the researcher is in a hurry,
or because "it's just a Shodan search." Recon queries themselves are usually
fine against public internet data, but what you do with the results — picking a
specific IP/company and probing it — is where authorization matters.

## Checklist (fill this in before proceeding to Step 5)

1. **Named program:** Which bug bounty program(s) could plausibly include
   software matching this CVE? (e.g. "Acme Corp — HackerOne")
2. **Scope page checked today:** Have you opened the program's *current* scope
   page (not a cached memory of it) and confirmed the asset type/domain pattern
   is in scope? Programs change scope frequently — yesterday's confirmation
   doesn't count.
3. **Exclusions checked:** Does the program explicitly exclude this asset class,
   this vulnerability class, or third-party/vendor-hosted components? (Many
   programs exclude "out of scope: third-party services" which can rule out
   exactly the self-hosted plugin/appliance category this skill favors.)
4. **Safe harbor / rules of engagement read:** Confirm the program's testing
   rules (no automated scanning beyond X requests/sec, no DoS-risk payloads,
   disclosure timeline, etc.) and that your planned verification method (Step 5)
   complies.
5. **Written record:** Log program name + asset pattern + date checked into
   `research_log.csv` *before* running any Step 5 query. If you can't fill this
   line in, you're not ready for Step 5.

## Where to check current scope

- HackerOne: public program pages list scope under "Scope" tab; some programs
  are private/invite-only and won't appear without an account.
- Bugcrowd: program briefs list scope under "Target" sections.
- Intigriti: similar structure under each program's page.
- Vendor-run programs (Microsoft, Google VRP, etc.): check the vendor's own
  security page, not aggregator sites, since terms can differ from marketplace
  defaults.

## If scope can't be confirmed

If you can't find a program that clearly covers this software/vendor, the lead
doesn't disappear — log it anyway with `program_confirmed = NO` and move to the
next lead. Testing anything without confirmed scope is not something this
skill will help prepare for, regardless of how confident you are the target
"probably" has a program.

