#!/usr/bin/env python3
"""
Read what a patch actually changed, then look for the sibling code paths it missed.

This is the step that turns "here is a CVE with a patch link" into "the fix added a
capability check to handler A, and these five handlers in the same plugin still have
none." That comparison is where n-day value lives, and it is done entirely against
the vendor's own published source -- never against a running site.

Source of truth, in order of preference:
  1. GitHub compare API -- one request returns every changed file and its patch.
  2. downloads.wordpress.org/plugin/<slug>.<version>.zip -- the plugin's exact
     vulnerable and fixed release as a zip. Two downloads and a local diff, instead
     of crawling hundreds of SVN directory listings.

Everything here is a HYPOTHESIS. A sibling handler without a check is not a finding;
per the project's rule, a finding needs a confirmed TRIGGER and a confirmed IMPACT,
so every sibling is written out as an OPEN LEAD for you to verify by reading code.

Usage:
    python3 analyze_patch.py --id CVE-2026-112868 --in triaged.json --wp leads_wp.json
    python3 analyze_patch.py --id GHSA-xxxx --in leads_ghsa.json --attention attention.json
"""
import argparse
import difflib
import io
import json
import os
import re
import sys
import zipfile

import common

ZIP_URL = "https://downloads.wordpress.org/plugin/{slug}.{version}.zip"

GUARD_RE = re.compile(
    r"\bcurrent_user_can\s*\(|\bcheck_admin_referer\s*\(|\bcheck_ajax_referer\s*\(|"
    r"\bwp_verify_nonce\s*\(|permission_callback|rest_authorization_required|"
    r"__return_false|is_user_logged_in\s*\(", re.IGNORECASE)
# Plugins routinely wrap WP's checks in their own helpers (h5p: current_user_can_edit()).
# Matching only the stock functions would flood the sibling list with already-guarded code,
# so a loose match is tracked separately and labelled rather than silently filtering.
GUARD_HELPER_RE = re.compile(
    r"(?:\$this|self|static|[A-Z_]\w*)\s*(?:->|::)\s*\w*("
    r"can|permission|authoriz|access|validate_user|check_cap)\w*\s*\(", re.IGNORECASE)
SANITIZE_RE = re.compile(
    r"\b(esc_html|esc_attr|esc_url|esc_textarea|wp_kses(?:_post)?|sanitize_text_field|"
    r"sanitize_file_name|sanitize_key|absint|wp_upload_dir|validate_file|realpath|basename|"
    r"wp_unslash)\s*\(", re.IGNORECASE)
PREPARE_RE = re.compile(r"\$wpdb\s*->\s*prepare\s*\(", re.IGNORECASE)
ARG_RE = re.compile(r"\(\s*((?:\$[A-Za-z_]\w*|[\w]+)(?:\[[^\]]+\])?)")

RE_AJAX = re.compile(
    r"add_action\s*\(\s*['\"]wp_ajax_(nopriv_)?([a-zA-Z0-9_.\-]+)['\"]\s*,\s*([^\n;]{0,160})",
    re.IGNORECASE)
RE_CALLBACK_NAME = re.compile(r"['\"]([A-Za-z_]\w*)['\"]")
RE_REST = re.compile(
    r"register_rest_route\s*\(\s*['\"]([^'\"]+)['\"]\s*,\s*['\"]([^'\"]+)['\"][^)]{0,400}?"
    r"(?:'permission_callback'\s*=>\s*['\"]?([a-z0-9_\\\\]+)|\"permission_callback\"\s*=>\s*\"?([a-z0-9_\\\\]+))?",
    re.IGNORECASE)
RE_SHORTCODE = re.compile(r"add_shortcode\s*\(\s*['\"]([a-z0-9_\-]+)['\"]", re.IGNORECASE)
RE_OPTION = re.compile(r"(?:update_option|get_option|delete_option)\s*\(\s*['\"]([a-z0-9_\-]+)['\"]",
                       re.IGNORECASE)
RE_ASSET = re.compile(r"['\"]([a-z0-9_\-./]+\.(?:js|css))['\"]", re.IGNORECASE)
RE_FUNC_DEF = re.compile(r"^\s*(?:public\s+|private\s+|static\s+)*function\s+([A-Za-z_]\w*)\s*\(")
RE_FUNC_NAMED = re.compile(r"function\s+([A-Za-z_]\w*)\s*\(")
SOURCE_EXTS = (".php", ".inc", ".js")
SKIP_NAME_RE = re.compile(r"(\.min\.|/node_modules/|/vendor/|\.pack\.js|\.map$|/svn/)", re.IGNORECASE)


def find_lead(ident, paths):
    want = ident.upper()
    for path in paths:
        try:
            with open(path) as f:
                data = json.load(f)
        except (OSError, ValueError) as e:
            print(f"! cannot read {path}: {e}", file=sys.stderr)
            continue
        for lead in data if isinstance(data, list) else []:
            ids = {str(lead.get("id") or "").upper(), str(lead.get("cve_id") or "").upper()}
            ids |= {str(i).upper() for i in (lead.get("other_ids") or [])}
            if want in ids:
                return lead, path
    return None, None


def resolve_versions(lead, wp, ident):
    """-> dict(slug, vuln_version, fixed_version, how). Fixed version may be a ladder guess."""
    cve = (lead.get("id") or ident or "").upper()
    meta = ((wp or {}).get("by_cve") or {}).get(cve) or {}
    slug = lead.get("slug") or meta.get("slug") or common.extract_wp_slug(lead)
    vuln = (lead.get("vuln_version") or meta.get("vuln_version")
            or (lead.get("version_range") or {}).get("through")
            or common.parse_advisory_versions(lead.get("summary")))
    fixed = lead.get("fixed_version_candidate") or meta.get("fixed_version_candidate")
    how = "wordpress_version_ladder"
    if not fixed:
        for entry in lead.get("patched_versions") or []:
            if isinstance(entry, dict) and entry.get("patched_version"):
                fixed, how = entry["patched_version"], "ghsa_first_patched_version"
                break
    if not fixed:
        vr = lead.get("vulnerable_version_range") or []
        for item in vr:
            m = re.search(r"(?:less than|before)\s+(\d+(?:\.\d+){1,3})", str(item), re.IGNORECASE)
            if m:
                fixed, how = m.group(1), "advisory_text"
                break
    return {"slug": slug, "vuln_version": vuln, "fixed_version": fixed,
            "resolution": how if fixed else "unresolved",
            "repo_hint": normalize_repo(lead.get("repo_hint")),
            "ladder": ((wp or {}).get("plugins") or {}).get(slug or "", {}).get("version_ladder") or []}


def _gh_ref(repo, version):
    """-> (ref or None, status). Tries the plausible tag spellings for a version number,
    and keeps 'tag does not exist' distinct from 'lookup failed'."""
    headers = {"Accept": "application/vnd.github+json"}
    token = common.env("GITHUB_TOKEN")
    if token:
        headers["Authorization"] = f"Bearer {token}"
    failures = []
    for candidate in (version, f"v{version}"):
        url = f"https://api.github.com/repos/{repo}/git/matching-refs/tags/{candidate}"
        try:
            raw, _ = common.cached_fetch(f"gh-ref:{repo}:{candidate}", url, 24 * 3600, headers=headers)
            refs = json.loads(raw.decode("utf-8", "replace"))
            for ref in refs if isinstance(refs, list) else []:
                if ref.get("ref", "").endswith(f"/tags/{candidate}"):
                    return candidate, "known"
        except common.HttpError as e:
            failures.append(f"{e.kind}{' ' + str(e.status) if e.status else ''}")
        except ValueError:
            failures.append("bad json")
    if failures:
        return None, "unknown (" + ", ".join(sorted(set(failures))) + ")"
    return None, "unknown (tag not found)"


def github_tag_refs(repo, base, head):
    """Resolve both ends of the compare, reporting which side failed and why."""
    ref_a, status_a = _gh_ref(repo, base)
    if not ref_a:
        return None, None, f"base tag for {base}: {status_a}"
    ref_b, status_b = _gh_ref(repo, head)
    if not ref_b:
        return None, None, f"head tag for {head}: {status_b}"
    return ref_a, ref_b, "known"


def github_compare(repo, base, head, token):
    """-> (compare payload or None, status). One request; every file's patch comes inline."""
    ref_a, ref_b, status = github_tag_refs(repo, base, head)
    if not (ref_a and ref_b):
        return None, status
    url = f"https://api.github.com/repos/{repo}/compare/{ref_a}...{ref_b}"
    headers = {"Accept": "application/vnd.github+json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    try:
        raw, _ = common.cached_fetch(f"gh-compare:{repo}:{ref_a}:{ref_b}", url, 24 * 3600,
                                     headers=headers)
    except common.HttpError as e:
        return None, f"unknown ({e.kind}{' ' + str(e.status) if e.status else ''})"
    try:
        data = json.loads(raw.decode("utf-8", "replace"))
    except ValueError:
        return None, "unknown (bad json)"
    if "files" not in data:
        return None, "unknown (no files in compare response)"
    return data, "known"


def normalize_repo(hint):
    """'https://github.com/owner/repo' | 'owner/repo' | 'git@...' -> 'owner/repo' or None."""
    if not hint:
        return None
    text = hint.strip().rstrip("/")
    text = re.sub(r"^(?:https?://|git@|ssh://git@)", "", text)
    text = re.sub(r"^github\.com/", "", text)
    text = re.sub(r"\.git$", "", text)
    parts = [p for p in text.split("/") if p]
    if len(parts) >= 2 and parts[0] not in ("www",):
        return f"{parts[0]}/{parts[1]}"
    return None


def unpack_zip(slug, version):
    """-> (dir, status, bytes). Cached; returns an existing unpack dir without refetching."""
    dest = os.path.join(common.CACHE_DIR, "unpacked", f"{slug}-{version}")
    if os.path.isdir(dest) and os.listdir(dest):
        return dest, "cached", 0
    url = ZIP_URL.format(slug=slug, version=version)
    try:
        raw, _ = common.cached_fetch(f"wpzip:{slug}:{version}", url, 7 * 24 * 3600)
    except common.HttpError as e:
        return None, f"unknown ({e.kind}{' ' + str(e.status) if e.status else ''})", 0
    os.makedirs(dest, exist_ok=True)
    try:
        with zipfile.ZipFile(io.BytesIO(raw)) as zf:
            members = [m for m in zf.namelist() if not m.endswith("/")]
            for member in members:
                target = os.path.realpath(os.path.join(dest, member))
                # A published zip is a third-party artifact: refuse path traversal outright.
                if not target.startswith(os.path.realpath(dest) + os.sep):
                    continue
                if member.endswith(SOURCE_EXTS):
                    os.makedirs(os.path.dirname(target), exist_ok=True)
                    with open(target, "wb") as out:
                        out.write(zf.read(member))
    except (zipfile.BadZipFile, OSError) as e:
        return None, f"unknown (bad zip: {type(e).__name__})", 0
    return dest, "known", len(raw)


def source_files(root):
    out = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in (".git", "node_modules", "vendor")]
        for name in filenames:
            path = os.path.join(dirpath, name)
            if path.endswith(SOURCE_EXTS) and not SKIP_NAME_RE.search(path):
                out.append(path)
    return sorted(out)


def read_text(path, limit=600_000):
    try:
        if os.path.getsize(path) > limit:
            return ""
        with open(path, encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError:
        return ""


def diff_trees(old_dir, new_dir, max_files):
    """Relative-path unified diff over the two extracted trees."""
    old = {os.path.relpath(p, old_dir): p for p in source_files(old_dir)}
    new = {os.path.relpath(p, new_dir): p for p in source_files(new_dir)}
    changes = {"added": sorted(set(new) - set(old)), "removed": sorted(set(old) - set(new)),
               "modified": [], "unchanged_count": 0}
    common_paths = sorted(set(old) & set(new))
    for rel in common_paths:
        a, b = read_text(old[rel]).splitlines(), read_text(new[rel]).splitlines()
        if a == b:
            changes["unchanged_count"] += 1
            continue
        patch = list(difflib.unified_diff(a, b, fromfile=f"a/{rel}", tofile=f"b/{rel}", lineterm="", n=3))
        if patch:
            changes["modified"].append({"path": rel, "patch": patch,
                                        "added": [l for l in patch if l.startswith("+") and not l.startswith("+++")],
                                        "removed": [l for l in patch if l.startswith("-") and not l.startswith("---")]})
    changes["modified"].sort(key=lambda c: -(len(c["added"]) + len(c["removed"])))
    if len(changes["modified"]) > max_files:
        changes["truncated_from"] = len(changes["modified"])
        changes["modified"] = changes["modified"][:max_files]
    changes["common_total"] = len(common_paths)
    return changes


def classify_fix(changes):
    """What kind of bug did the patch fix? Drives what the sibling scan looks for."""
    kinds, touched = {}, set()
    for change in changes["modified"]:
        body = "\n".join(change["added"])
        for label, regex in (("authorization", GUARD_RE), ("output_sanitization", SANITIZE_RE),
                             ("sql_parameterization", PREPARE_RE)):
            hits = regex.findall(body)
            if hits:
                kinds.setdefault(label, {"count": 0, "examples": []})
                kinds[label]["count"] += len(hits)
                for m in regex.finditer(body):
                    kinds[label]["examples"].append(f"{change['path']}: {m.group(0).strip()}")
                kinds[label]["examples"] = kinds[label]["examples"][:6]
        touched.update(m.group(1) for m in RE_FUNC_NAMED.finditer(body))
        for line in change["added"]:
            for m in RE_FUNC_DEF.finditer(line):
                touched.add(m.group(1))
    return kinds, touched


def function_bodies(root, limit=1500):
    """name -> (file, line, body) for every function in the tree. Cheap and crude:
    a body runs to the next function definition at the same indent, capped."""
    bodies = {}
    for path in source_files(root)[:limit]:
        lines = read_text(path).splitlines()
        rel = os.path.relpath(path, root)
        for index, line in enumerate(lines):
            m = RE_FUNC_DEF.match(line) or RE_FUNC_NAMED.match(line)
            if not m:
                continue
            name = m.group(1)
            if name in bodies:
                continue
            indent = len(line) - len(line.lstrip())
            end = index + 1
            while end < len(lines) and end - index < 260:
                cur = lines[end]
                if cur.strip() and (len(cur) - len(cur.lstrip())) <= indent and RE_FUNC_NAMED.search(cur):
                    break
                end += 1
            bodies[name] = {"file": rel, "line": index + 1,
                            "body": "\n".join(lines[index:end])}
    return bodies


def parse_callback(tail):
    """Best-effort callback name from the text after an add_action() hook name.
    Handles 'fn', array($obj,'fn'), array('Class','fn'), 'Class::fn', [$x,'fn']."""
    scoped = re.search(r"([A-Za-z_]\w*)::([A-Za-z_]\w*)", tail)
    if scoped:
        return scoped.group(2)
    quoted = RE_CALLBACK_NAME.findall(tail)
    if quoted:
        return quoted[-1]
    if tail.lstrip().startswith(("function(", "function (", "fn(", "fn (")):
        return None
    return None


def enumerate_handlers(root):
    handlers = []
    for path in source_files(root):
        rel = os.path.relpath(path, root)
        text = read_text(path)
        for index, line in enumerate(text.splitlines(), 1):
            m = RE_AJAX.search(line)
            if m:
                handlers.append({"kind": "ajax", "unauth": bool(m.group(1)),
                                 "action": m.group(2), "callback": parse_callback(m.group(3)),
                                 "file": rel, "line": index})
            for rm in RE_REST.finditer(line):
                perm = rm.group(4) or rm.group(3)
                handlers.append({"kind": "rest",
                                 "namespace": rm.group(1), "route": rm.group(2),
                                 "full_route": f"{rm.group(1).rstrip('/')}/{rm.group(2).lstrip('/')}",
                                 "permission_callback": perm,
                                 "callback": None, "file": rel, "line": index})
    return handlers


def sibling_candidates(handlers, bodies, fix_kinds, touched, changed_paths, max_items=25):
    """Registrations the patch did not touch that lack the guard the patch introduced."""
    out = []
    authorization = "authorization" in fix_kinds
    for handler in handlers:
        if handler["file"] in changed_paths:
            continue
        name = handler.get("callback") or ""
        if name in touched:
            continue
        record = bodies.get(name) or {}
        # The guard may have been added in the callback's own definition, which can
        # live in a different file from the registration.
        if record.get("file") in changed_paths:
            continue
        body = record.get("body", "") if name else ""
        guarded = bool(GUARD_RE.search(body)) if body else None
        helper = bool(GUARD_HELPER_RE.search(body)) if body else False
        if handler["kind"] == "rest" and handler.get("permission_callback"):
            guarded = handler["permission_callback"] not in ("__return_true",)
        if guarded:
            continue
        notes = []
        if helper:
            notes.append("calls a project-specific permission helper -- probably guarded, "
                         "confirm it actually enforces")
        if handler["kind"] == "ajax" and handler["unauth"]:
            notes.append("reachable while logged out")
        elif handler["kind"] == "rest" and not handler.get("permission_callback"):
            notes.append("no permission_callback argument found on this line")
        if not name:
            notes.append("callback is a closure or unresolved -- read the registration line")
        elif not body:
            notes.append("callback body not located -- read its definition")
        entry = {**handler, "has_guard": guarded, "body_seen": bool(body),
                 "permission_helper": helper, "callback_file": record.get("file")}
        if notes:
            entry["note"] = "; ".join(notes)
        out.append(entry)
    out.sort(key=lambda h: (bool(h.get("permission_helper")),
                            0 if h.get("unauth") else 1, h["kind"], h["file"]))
    for entry in out:
        if entry.get("permission_helper"):
            entry["confidence"] = "low"
        elif entry.get("has_guard") is False:
            entry["confidence"] = "medium"
        else:
            entry["confidence"] = "needs_read"
    if not authorization:
        # Fix was escaping or SQL, not authz: an unguarded handler is weaker evidence.
        for entry in out:
            entry["confidence"] = "low"
    return out[:max_items]


def extract_fingerprints(root, slug, handlers):
    text_blob = ""
    for path in source_files(root)[:400]:
        text_blob += read_text(path)
    options = sorted({m.group(1) for m in RE_OPTION.finditer(text_blob)})[:30]
    shortcodes = sorted({m.group(1) for m in RE_SHORTCODE.finditer(text_blob)})[:20]
    assets = sorted({m.group(1) for m in RE_ASSET.finditer(text_blob)})[:40]
    unauth = sorted({h["action"] for h in handlers if h["kind"] == "ajax" and h.get("unauth")})
    auth = sorted({h["action"] for h in handlers if h["kind"] == "ajax" and not h.get("unauth")})
    routes = sorted({h["full_route"] for h in handlers if h["kind"] == "rest"})
    return {
        "slug": slug,
        "asset_path": f"/wp-content/plugins/{slug}/",
        "ajax_actions_unauthenticated": unauth[:40],
        "ajax_actions_authenticated": auth[:40],
        "rest_routes": routes[:40],
        "shortcodes": shortcodes,
        "option_names": options,
        "asset_files": [a for a in assets if a.startswith((slug, "js/", "css/", "admin/", "includes/"))][:20],
        "readme_probe": f"/wp-content/plugins/{slug}/readme.txt",
    }


def report(ident, versions, fix_kinds, changed, siblings, fingerprints, sources_status,
           scan_note=None):
    lines = [f"# Variant analysis: {ident}", ""]
    lines += [f"- plugin/slug: `{versions.get('slug') or 'unknown'}`",
              f"- vulnerable through: `{versions.get('vuln_version') or 'unknown'}`",
              f"- first fixed in: `{versions.get('fixed_version') or 'unknown'}` "
              f"(resolved by: {versions.get('resolution')})",
              f"- source: {sources_status}", ""]
    lines += ["## What the patch changed", ""]
    if not changed["modified"]:
        lines += ["No modified source files were found in the diff.", ""]
    for label, info in fix_kinds.items():
        lines.append(f"- **{label}** introduced in {info['count']} place(s)")
        for example in info["examples"]:
            lines.append(f"    - `{common.truncate(example, 120)}`")
    lines.append("")
    lines.append(f"- files modified: {len(changed['modified'])}"
                 + (f" (of {changed['truncated_from']}, showing the largest)"
                    if changed.get("truncated_from") else ""))
    lines.append(f"- files added: {len(changed['added'])} | removed: {len(changed['removed'])} "
                 f"| unchanged: {changed['unchanged_count']}"
                 + (f" | non-source changes: {changed['non_source_changes']}"
                    if changed.get("non_source_changes") else ""))
    if changed["added"]:
        lines.append(f"- new files: {', '.join('`' + p + '`' for p in changed['added'][:8])}")
    for change in changed["modified"][:6]:
        lines.append(f"- `{change['path']}` (+{len(change['added'])}/-{len(change['removed'])} lines)")
    lines += ["", "## Unfixed sibling handlers (OPEN LEADS -- not findings)", ""]
    if scan_note:
        lines += [f"> {scan_note}", ""]
    if not siblings:
        lines += ([] if scan_note else
                  ["None surfaced. Either the patch touched every registration in the tree, "
                   "or the registrations live in files the diff did not modify. Read the "
                   "changed file's own handlers before concluding the class is closed off.", ""])
    else:
        lines += ["| handler | kind | callback | file:line | unauth | guard | confidence |",
                  "|---|---|---|---|---|---|---|"]
        for s in siblings:
            label = s.get("action") or s.get("full_route") or f"{s.get('namespace')}{s.get('route')}"
            lines.append(f"| `{label}` | {s['kind']} | `{s.get('callback') or '?'}` | "
                         f"`{s['file']}:{s['line']}` | "
                         f"{bool(s.get('unauth'))} | {s.get('has_guard')} | {s.get('confidence')} |")
        lines += ["", "Each row is a *hypothesis*: the patch added a guard of this class "
                  "somewhere, and this registration does not appear to have one. Confirm by "
                  "reading the callback. Nothing here is a finding until you can state both a "
                  "TRIGGER (exact request, authenticated-as-what) and an IMPACT (what you "
                  "actually gained).", ""]
    lines += ["## Passive fingerprints (for gen_recon_queries.py)", "",
              f"- asset path `{fingerprints['asset_path']}`",
              f"- unauthenticated AJAX actions: {len(fingerprints['ajax_actions_unauthenticated'])}",
              f"- REST routes: {len(fingerprints['rest_routes'])}",
              f"- shortcodes: {len(fingerprints['shortcodes'])} | options: {len(fingerprints['option_names'])}", ""]
    if fingerprints["ajax_actions_unauthenticated"]:
        lines.append("Examples: " + ", ".join(f"`{a}`"
                                              for a in fingerprints["ajax_actions_unauthenticated"][:8]))
        lines.append("")
    if fingerprints["rest_routes"]:
        lines.append("Routes: " + ", ".join(f"`{r}`" for r in fingerprints["rest_routes"][:8]))
        lines.append("")
    lines += ["---", "Derived only from the vendor's own published source and public "
              "advisories. No system was contacted for this report.", ""]
    return "\n".join(lines)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--id", required=True, help="CVE or GHSA id present in your lead files")
    ap.add_argument("--in", dest="infiles", nargs="+", default=["triaged.json"],
                    help="lead files to look the id up in")
    ap.add_argument("--wp", default="leads_wp.json", help="install/version data from fetch_wordpress.py")
    ap.add_argument("--attention", default="attention.json")
    ap.add_argument("--out-dir", default="variants")
    ap.add_argument("--max-files", type=int, default=40, help="changed files to diff in detail")
    ap.add_argument("--prefer", default="auto", choices=["auto", "github", "wordpress"],
                    help="diff source; 'github' uses the repo hint and its tags")
    ap.add_argument("--vuln", default="", help="override last vulnerable version")
    ap.add_argument("--fixed", default="", help="override first fixed version")
    ap.add_argument("--repo", default="", help="override repo hint, e.g. owner/name")
    ap.add_argument("--slug", default="", help="override plugin slug")
    args = ap.parse_args()

    common.load_env()
    lead, found_in = find_lead(args.id, args.infiles)
    if not lead:
        print(f"! {args.id} not found in: {', '.join(args.infiles)}. "
              f"Pass the file that holds it with --in.", file=sys.stderr)
        raise SystemExit(2)
    print(f"[+] lead {args.id} found in {found_in}")

    wp = None
    if args.wp and os.path.exists(args.wp):
        with open(args.wp) as f:
            wp = json.load(f)
    attention = {}
    if args.attention and os.path.exists(args.attention):
        with open(args.attention) as f:
            attention = (json.load(f) or {}).get("watched") or {}

    versions = resolve_versions(lead, wp, args.id)
    if args.vuln:
        versions["vuln_version"] = args.vuln
    if args.fixed:
        versions["fixed_version"], versions["resolution"] = args.fixed, "cli_override"
    if args.repo:
        versions["repo_hint"], versions["resolution_repo"] = args.repo, "cli_override"
    if args.slug:
        versions["slug"] = args.slug
    print(f"[*] slug={versions['slug']} vuln={versions['vuln_version']} "
          f"fixed={versions['fixed_version']} ({versions['resolution']}) repo={versions['repo_hint']}")

    if not versions["vuln_version"] or not versions["fixed_version"]:
        print("\n! Cannot diff: the advisory does not pin both a last-vulnerable and a "
              "first-fixed version, and no WordPress version ladder supplied one.\n"
              "! This lead stays a hypothesis. Options: read the advisory reference page, "
              "or pass --vuln X --fixed Y if you established them by hand. "
              "Do NOT guess a version -- a wrong diff produces confidently wrong siblings.",
              file=sys.stderr)
        raise SystemExit(3)

    workdir = os.path.join(args.out_dir, args.id)
    os.makedirs(workdir, exist_ok=True)
    changes, sources_status = None, None

    if args.prefer in ("auto", "github") and versions["repo_hint"]:
        repo = normalize_repo(versions["repo_hint"])
        if repo:
            data, status = github_compare(repo, versions["vuln_version"],
                                          versions["fixed_version"], common.env("GITHUB_TOKEN"))
        else:
            data, status = None, "skipped (repo hint is not owner/name)"
            print(f"* repo hint {versions['repo_hint']!r} unusable: {status}")
        if data:
            files = data.get("files") or []
            src = [f for f in files if (f.get("filename") or "").endswith(SOURCE_EXTS)]
            changes = {
                "added": [f["filename"] for f in src if f.get("status") == "added"],
                "removed": [f["filename"] for f in src if f.get("status") == "removed"],
                "modified": [{"path": f["filename"], "patch": (f.get("patch") or "").splitlines(),
                              "added": [l for l in (f.get("patch") or "").splitlines() if l.startswith("+")],
                              "removed": [l for l in (f.get("patch") or "").splitlines() if l.startswith("-")]}
                             for f in src if f.get("patch")],
                "unchanged_count": 0,
                "common_total": len(src),
                "compare_total_commits": int(data.get("total_commits") or 0),
                "non_source_changes": len(files) - len(src),
                "files_without_inline_patch": [f["filename"] for f in src if not f.get("patch")],
            }
            sources_status = f"github compare {repo} ({status})"
            print(f"[+] diffed via GitHub compare: {len(changes['modified'])}/{len(src)} "
                  f"source files with patches ({changes['non_source_changes']} non-source changed)")
            if len(files) >= 300:
                print("* GitHub's compare response caps at 300 files; this diff may be incomplete.",
                      file=sys.stderr)
            if changes["files_without_inline_patch"]:
                print(f"* {len(changes['files_without_inline_patch'])} source file(s) changed but "
                      f"returned no inline patch (too large): "
                      f"{common.truncate(', '.join(changes['files_without_inline_patch']), 120)}",
                      file=sys.stderr)
        else:
            print(f"[*] github compare unavailable ({status}); falling back to WordPress zips")

    if changes is None:
        if not versions["slug"]:
            print("! No slug, so no WordPress zips to diff, and GitHub compare did not yield. "
                  "Nothing to analyse.", file=sys.stderr)
            raise SystemExit(4)
        old_dir, old_status, old_bytes = unpack_zip(versions["slug"], versions["vuln_version"])
        new_dir, new_status, new_bytes = unpack_zip(versions["slug"], versions["fixed_version"])
        if not old_dir or not new_dir:
            print(f"! zip fetch failed (vuln={old_status}, fixed={new_status}). One real cause: "
                  f"the fixed version was inferred from the ladder and is not actually released.",
                  file=sys.stderr)
            raise SystemExit(5)
        fetched = (old_bytes + new_bytes) / 1e6
        print(f"[+] unpacked {versions['slug']}: {versions['vuln_version']} -> "
              f"{versions['fixed_version']} "
              f"({'from cache' if not fetched else f'{fetched:.1f} MB downloaded'})")
        changes = diff_trees(old_dir, new_dir, args.max_files)
        sources_status = (f"wordpress zips {versions['slug']} "
                          f"{versions['vuln_version']}..{versions['fixed_version']}")
        root_for_scan = new_dir
    else:
        root_for_scan = None
        if args.prefer != "github" and versions["slug"]:
            fixed_dir, zip_status, _ = unpack_zip(versions["slug"], versions["fixed_version"])
            root_for_scan = fixed_dir
            if not fixed_dir:
                print(f"* could not unpack the fixed release ({zip_status}); "
                      f"no sibling scan this run.", file=sys.stderr)

    fix_kinds, touched = classify_fix(changes)
    changed_paths = {c["path"] for c in changes["modified"]} | set(changes["added"])
    if str(sources_status).startswith("github") and root_for_scan:
        print("* Path spellings differ between the GitHub diff and the zip tree, so the "
              "'already touched by the patch' filter may under-match. Expect extra false "
              "positives in the sibling list; read each one.", file=sys.stderr)
    print(f"[+] patch introduced: "
          f"{', '.join(f'{k} x{v['count']}' for k, v in fix_kinds.items()) or 'nothing recognised'}")

    siblings, fingerprints, scan_note = [], None, None
    if root_for_scan and os.path.isdir(root_for_scan or ""):
        handlers = enumerate_handlers(root_for_scan)
        bodies = function_bodies(root_for_scan)
        siblings = sibling_candidates(handlers, bodies, fix_kinds, touched, changed_paths)
        fingerprints = extract_fingerprints(root_for_scan, versions["slug"], handlers)
        print(f"[+] scanned {len(handlers)} registrations, {len(bodies)} function bodies -> "
              f"{len(siblings)} unfixed sibling candidates")
    else:
        scan_note = ("No sibling scan this run: there was no local plugin source tree to "
                     "enumerate registrations in. " + (
                     "Re-run with --prefer wordpress (plus a valid --slug) to fetch the zip and "
                     "get siblings." if str(sources_status).startswith("github") else
                     "Check the slug and fixed version -- the release may not be published yet."))
        print("* No local source tree to scan (GitHub-only diff). Sibling candidates need the "
              "plugin zip; re-run with --prefer wordpress.", file=sys.stderr)
        fingerprints = {"slug": versions["slug"],
                        "asset_path": f"/wp-content/plugins/{versions['slug']}/",
                        "ajax_actions_unauthenticated": [], "ajax_actions_authenticated": [],
                        "rest_routes": [], "shortcodes": [], "option_names": [],
                        "asset_files": [], "readme_probe":
                            f"/wp-content/plugins/{versions['slug']}/readme.txt"}

    if len(changes["modified"]) == 0:
        print("! The diff found no changed source files -- this is the 'version bump only' "
              "case. Either the two versions are not what the advisory means, or the fix "
              "landed elsewhere.", file=sys.stderr)

    text = report(args.id, versions, fix_kinds, changes, siblings, fingerprints, sources_status,
                  scan_note)
    with open(os.path.join(workdir, "report.md"), "w") as f:
        f.write(text)
    with open(os.path.join(workdir, "fingerprint.json"), "w") as f:
        json.dump({"id": args.id,
                   "versions": {k: v for k, v in versions.items() if k != "ladder"},
                   "version_ladder_length": len(versions.get("ladder") or []),
                   "fingerprint": fingerprints,
                   "nuclei_templates": sorted({rec["nuclei_template"]
                                               for cve, rec in (attention or {}).items()
                                               if cve == (lead.get("id") or args.id).upper()
                                               and rec.get("nuclei_template")}),
                   "generated_at": common.now_utc()}, f, indent=2)
    with open(os.path.join(workdir, "diff.json"), "w") as f:
        json.dump({"status": sources_status, "fix_kinds": fix_kinds,
                   "added": changes["added"], "removed": changes["removed"],
                   "modified": [{"path": c["path"], "added": len(c["added"]),
                                 "removed": len(c["removed"]), "patch": c["patch"][:400]}
                                for c in changes["modified"]]}, f, indent=2)
    with open(os.path.join(workdir, "siblings.json"), "w") as f:
        json.dump({"id": args.id, "open_leads": siblings,
                   "note": "hypotheses only; confirm TRIGGER and IMPACT by reading the callback"},
                  f, indent=2)
    print(f"\n-> {workdir}/report.md, fingerprint.json, diff.json, siblings.json")
    print("* These are leads, not findings. Verify by reading code; touch nothing live.")


if __name__ == "__main__":
    main()
