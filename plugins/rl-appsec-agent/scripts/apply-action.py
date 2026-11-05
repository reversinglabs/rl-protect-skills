#!/usr/bin/env python3
"""apply-action.py — apply the *deterministic* mechanics of a report action, so the
watch-loop agent doesn't hand-build them (resolve findings, map categories, build the
remediate-batch payload, group profile entries, merge + validate the profile) every time.

Verbs:
  accept    Stamp finding(s) accepted_risk in the plan AND write matching rl-profile
            acceptance rules. Targets cve/policy ids (--cve), a SAFE category
            (--category), or the whole package (--all, default). --governance accepts a
            package-level governance block instead (freshness gate, etc.).
  downgrade Disable a policy's blocker via scanner-native rl-profile `overrides`. SQ and TH
            codes (CVE findings can't be overridden — accept those). Writes the profile but does
            NOT scan: the change only takes effect on the next re-scan, which the agent runs.

Both touch only plan.py (the plan interface — never the DB directly) and the validated
profile, and print a JSON result whose `summary` is a ready-to-use resolve-note skeleton.
"""
import argparse
import datetime
import json
import os
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import layout            # noqa: E402
import validator         # noqa: E402

try:
    from bridge import default_profile, fork_base, save_profile as _bridge_save_profile  # noqa: E402
except Exception:                        # pragma: no cover - bridge always importable in-repo
    def default_profile():
        return {"schema": 1}

    def fork_base(selected, project):
        raise ValueError("bridge.py is unavailable")
    _bridge_save_profile = None

PLAN_PY = HERE / "plan.py"

# A finding's catalogue category (its plan `type`, from plan.py `_violation_type`) -> the SAFE
# assessment bucket rl-profile acceptances are filed under (validator.ASSESS_CATS). Static table,
# not a metadata lookup: the relation is 1:1 (verified against every code's assessment.category)
# and the plan already records the catalogue category as each finding's `type`.
_SAFE_BUCKET = {
    "vulnerability": "vulnerabilities", "vulnerabilities": "vulnerabilities",
    "threats": "malware", "malware": "malware",
    "integrity": "tampering", "signatures": "tampering",
    "hunting": "tampering", "diff-hunting": "tampering",
    "hardening": "hardening", "containers": "hardening",
    "secrets": "secrets", "licenses": "licenses",
}


def safe_category(code, ftype=None):
    """SAFE acceptance category for a finding. CVE/GHSA ids -> 'vulnerabilities'; otherwise the
    finding's catalogue `type` mapped to its SAFE bucket; unknown -> 'tampering' (catch-all)."""
    if str(code or "").upper().startswith(("CVE", "GHSA")):
        return "vulnerabilities"
    return _SAFE_BUCKET.get(ftype, "tampering")


def _now():
    return datetime.datetime.now().astimezone().replace(microsecond=0).isoformat()


def _run_plan(*args):
    p = subprocess.run([sys.executable, str(PLAN_PY), *[str(a) for a in args]],
                       capture_output=True, text=True, encoding="utf-8")
    return p.returncode, p.stdout, p.stderr


def _profile_path(plan, override):
    if override:
        return Path(override)
    root = layout.project_root(plan) or Path(plan).parent
    canonical = layout.profile_file(root)
    for candidate in (canonical, root / "rl-profile.json"):
        if candidate.exists():
            return candidate
    return canonical


def _load_profile(path, base=None, plan=None):
    if base:
        try:
            return fork_base(base, layout.project_root(plan) or Path(plan).parent)
        except ValueError as exc:
            raise SystemExit(str(exc))
    if Path(path).exists():
        try:
            doc = json.loads(Path(path).read_text(encoding="utf-8"))
            return doc.get("rl-profile", doc)
        except Exception as exc:
            raise SystemExit(f"{path} could not be read ({exc}); fix or remove it, then try again.")
    return default_profile()


def _save_profile(inner, path, plan):
    """Write through the SHARED bridge.save_profile so we inherit its validate + atomic write **and**
    its `reload_profile_meta` — the plan's cached acceptance/threat-model snapshot is synced to the
    profile on every write (this used to be a private copy that skipped the reload, so an
    `apply-action accept` left the plan's rules stale). `confine=False` (trusted CLI writes to the
    resolved path directly), `plan=` threads our known --plan into the reload. The fallback below is
    only reached if `bridge` is unimportable (never in-repo) — it skips the reload."""
    if _bridge_save_profile is not None:
        return _bridge_save_profile(inner, override=str(path), confine=False, plan=str(plan))
    inner["schema"] = 1                                   # pragma: no cover - bridge always importable
    inner["timestamp"] = _now()
    errs = validator.validate_profile(inner)
    if errs:
        return False, errs[0] if len(errs) == 1 else f"{errs[0]} (+{len(errs) - 1} more)"
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    body = json.dumps({"rl-profile": inner}, indent=2, ensure_ascii=False)
    tmp = path.with_suffix(path.suffix + f".tmp{os.getpid()}")
    tmp.write_text(body, encoding="utf-8")
    os.replace(tmp, path)
    return True, str(path)


def _short(purl):
    return purl.split("/", 1)[-1].split("?")[0]


def _policy(inner):
    return inner.setdefault("configuration", {}).setdefault("policy", {})


def _pkg_export(plan, purl):
    """The package's full record from export (findings with gate/tier + remediation, manifest_id,
    governance), matched by canonical purl. None if not found."""
    rc, out, _ = _run_plan("export", "--plan", plan)
    if rc != 0:
        return None
    try:
        pkgs = json.loads(out).get("analysis", {}).get("packages", [])
    except Exception:
        return None
    base = (purl or "").split("?")[0]
    return next((p for p in pkgs if (p.get("purl") or "").split("?")[0] == base), None)


def _displayed(f):
    """A finding is SHOWN (and thus actionable) in the report when it's a CVE/malware finding, or its
    effective severity — worst of the post-override gate and the catalogue risk tier — is warning/fail.
    Policy checks the gate passed AND the catalogue rates 'pass' are collected only for the SAFE
    recompute and never surfaced, so we must NOT accept/triage them on the user's behalf."""
    if f.get("type") in ("vulnerability", "threats", "malware"):
        return True
    a = f.get("assessment") or {}
    return a.get("status") in ("warning", "fail") or a.get("risk_tier") in ("warning", "fail")


def cmd_accept(a):
    purl, name = a.purl, _short(a.purl)
    ts = a.timestamp or _now()
    audit = {"author": a.author, "timestamp": ts, "reason": a.reason}

    # --- governance: a package-level block, not a finding ---
    if a.governance:
        if not a.manifest:
            raise SystemExit("--manifest is required for --governance")
        rc, out, err = _run_plan("accept-governance", "--plan", a.plan, "--manifest", a.manifest,
                                 "--purl", purl, "--statement", a.statement, "--author", a.author,
                                 "--reason", a.reason, "--timestamp", ts,
                                 *[f"--entry={key}" for key in a.entry or []])
        if rc != 0:
            raise SystemExit(f"accept-governance failed: {err.strip()}")
        prof = _profile_path(a.plan, a.profile)
        inner = _load_profile(prof, a.base, a.plan)
        _policy(inner).setdefault("acceptance", {}).setdefault("governance", []).append(
            {"enabled": True, "statement": a.statement, **({"entries": a.entry} if a.entry else {}), "audit": audit})
        ok, msg = _save_profile(inner, prof, a.plan)
        summary = (f"Accepted the governance block on {name}. Wrote a governance acceptance rule to "
                   f"rl-profile.json (author {a.author}). Render-only; no re-scan.")
        print(json.dumps({"ok": ok, "purl": purl, "governance": True, "profile": msg,
                          "profile_saved": ok, "summary": summary}, indent=1))
        return 0 if ok else 1

    pkg = _pkg_export(a.plan, purl)
    findings = (pkg.get("findings") if pkg else None) or []
    mani = a.manifest or (pkg.get("manifest_id") if pkg else None)
    ppurl = pkg.get("purl") if pkg else purl   # the plan's exact purl (remediate matches on it)
    whole = not a.cve and not a.category       # a whole-package accept ALSO clears the governance block

    def remstatus(f):
        return (f.get("remediation") or {}).get("status")

    def active(f):
        return remstatus(f) not in ("accepted_risk", "resolved")

    # in_scope = the findings this accept covers. For --all/--category, include ONLY findings the report
    # DISPLAYS (effective severity warning/fail, or a CVE) — never the passing checks the scanner
    # collected but the UI hides; we don't accept on the user's behalf what they can't see. (--cve
    # honours the explicit id, which the user named from a displayed row.) Already-accepted displayed
    # findings stay in_scope so the profile rule converges.
    if a.cve:
        want = set(a.cve)
        in_scope = [f for f in findings if f.get("id") in want]
        missing = want - {f.get("id") for f in in_scope}
        if missing:
            raise SystemExit(f"ids not found on {purl}: {', '.join(sorted(missing))}")
    elif a.category:
        in_scope = [f for f in findings if remstatus(f) != "resolved" and _displayed(f)
                    and safe_category(f.get("id"), f.get("type")) == a.category]
    else:  # --all / whole package — displayed findings only
        in_scope = [f for f in findings if remstatus(f) != "resolved" and _displayed(f)]

    to_stamp = [f for f in in_scope if active(f)]
    already = [f.get("id") for f in in_scope if not active(f)]

    # (1) stamp the not-yet-accepted findings in the plan (remediate-batch nests under "remediation")
    if to_stamp:
        batch = []
        for f in to_stamp:
            fid = f.get("id")
            c = safe_category(fid, f.get("type"))
            batch.append({"manifest_id": mani, "purl": ppurl, "cve": fid,
                          "remediation": {"status": "accepted_risk", "action": "none",
                                          "summary": f"Accepted risk for {name}: {a.reason}",
                                          "acceptance": {"statement": f"Accept {c} finding {fid} on {name} — {a.statement}",
                                                         "audit": audit}}})
        rc, out, err = _run_plan("remediate-batch", "--plan", a.plan, "--data", json.dumps(batch))
        if rc != 0:
            raise SystemExit(f"remediate-batch failed: {err.strip()}")

    # (2) a whole-package accept also accepts the governance (freshness) block, if any (idempotent:
    #     only stamp a block that isn't already accepted).
    gov_accepted, gov_err, has_gov_block = False, "", False
    if whole and mani:
        blocked = [g for g in ((pkg.get("governance") if pkg else None) or [])
                   if g.get("status") == "blocked" and g.get("kind") != "ai_code_intent"]
        if blocked:
            has_gov_block = True
            if any(not g.get("acceptance") for g in blocked):   # not yet accepted -> stamp it
                rc, out, err = _run_plan("accept-governance", "--plan", a.plan, "--manifest", mani,
                                         "--purl", purl, "--statement", a.statement, "--author", a.author,
                                         "--reason", a.reason, "--timestamp", ts)
                if rc == 0:
                    gov_accepted = True
                else:
                    gov_err = err.strip()

    if not in_scope and not has_gov_block:
        if not findings and not mani:
            raise SystemExit(f"no findings for {purl}")
        summary = f"{name}: nothing to accept (no active findings or governance block)."
        print(json.dumps({"ok": True, "purl": purl, "stamped": [], "profile_added": [],
                          "governance_accepted": False, "noop": True, "summary": summary}, indent=1))
        return 0

    # (3) ensure profile rules (deduped): one per (package, category) for findings + one for governance
    cats = {}
    for f in in_scope:
        cats.setdefault(safe_category(f.get("id"), f.get("type")), []).append(f.get("id"))
    prof = _profile_path(a.plan, a.profile)
    inner = _load_profile(prof, a.base, a.plan)
    acc = _policy(inner).setdefault("acceptance", {})
    profile_added = []
    for c, ids in cats.items():
        lst = acc.setdefault(c, [])
        prefix = f"Accept {c} findings on {name} "
        if any(str(s.get("statement", "")).startswith(prefix) for s in lst):
            continue  # a rule for this package+category already exists
        lst.append({"enabled": True,
            "statement": f"Accept {c} findings on {name} ({', '.join(sorted(ids))}) — {a.statement}",
            "audit": audit})
        profile_added.append(c)
    if has_gov_block:   # ensure a durable governance rule (deduped) whenever the package is gov-blocked
        glst = acc.setdefault("governance", [])
        gpfx = f"Accept the governance block on {name}"
        if not any(str(s.get("statement", "")).startswith(gpfx) for s in glst):
            glst.append({"enabled": True, "statement": f"{gpfx} — {a.statement}", "audit": audit})
            profile_added.append("governance")
    ok, msg = _save_profile(inner, prof, a.plan)

    stamped = [f.get("id") for f in to_stamp]
    catdesc = "; ".join(f"{c}: {', '.join(sorted(ids))}" for c, ids in cats.items())
    parts = []
    if stamped:
        parts.append(f"stamped {len(stamped)} finding(s) as accepted risk")
    if already:
        parts.append(f"{len(already)} already accepted in the plan")
    if gov_accepted:
        parts.append("accepted the governance (freshness) block")
    parts.append(f"added profile rule(s) for {', '.join(profile_added)}" if profile_added
                 else "profile rules already present")
    summary = f"Accepted {name}: " + "; ".join(parts) + f" ({catdesc or 'governance'}). Author {a.author}. Render-only; no re-scan."
    print(json.dumps({"ok": ok, "purl": purl, "stamped": stamped, "already_accepted": already,
                      "governance_accepted": gov_accepted, "profile_added": profile_added,
                      "categories": cats, "profile": msg, "profile_saved": ok,
                      "noop": (not stamped and not profile_added and not gov_accepted),
                      "summary": summary}, indent=1))
    if gov_err:
        print(f"warning: governance accept skipped: {gov_err}", file=sys.stderr)
    return 0 if ok else 1


def cmd_downgrade(a):
    codes = list(a.code or [])
    if a.category:
        if not a.purl:
            raise SystemExit("--category requires --purl (to find the package's codes)")
        pkg = _pkg_export(a.plan, a.purl)   # only DISPLAYED SQ/TH codes — a passing check is already pass
        for f in ((pkg.get("findings") if pkg else None) or []):
            fid = str(f.get("id") or "")
            if fid.upper()[:2] in ("SQ", "TH") and _displayed(f) and safe_category(fid, f.get("type")) == a.category:
                codes.append(fid)
    codes = sorted(set(codes))
    if not codes:
        raise SystemExit("no codes to downgrade (use --code SQ…/TH… or --category with --purl)")
    bad = [c for c in codes if not validator._OVERRIDE_KEY_RE.match(c)]
    if bad:
        raise SystemExit(f"downgrade needs an SQ/TH policy code (CVE findings can't be overridden - accept those): {', '.join(bad)}")

    ts = a.timestamp or _now()
    audit = {"author": a.author, "timestamp": ts, "reason": a.reason}
    prof = _profile_path(a.plan, a.profile)
    inner = _load_profile(prof, a.base, a.plan)
    ov = _policy(inner).setdefault("overrides", {})
    for c in codes:
        patterns = validator.merged_patterns(ov.get(c), a.pattern or [])
        ov[c] = {"enabled": False, "blocker": a.blocker, "apply_to": ["any"], "audit": audit,
                 **({"patterns": patterns} if patterns else {})}
    ok, msg = _save_profile(inner, prof, a.plan)
    summary = (f"Downgraded {len(codes)} policy code(s) ({', '.join(codes)}): wrote disable-blocker "
               f"override(s) to rl-profile.json (author {a.author}). Takes effect on the next re-scan.")
    print(json.dumps({"ok": ok, "codes": codes, "blocker": a.blocker, "profile": msg,
                      "profile_saved": ok, "needs_rescan": True, "summary": summary}, indent=1))
    return 0 if ok else 1


def main(argv=None):
    p = argparse.ArgumentParser(description="Apply deterministic report-action mechanics (plan stamp + profile).")
    subs = p.add_subparsers(dest="cmd", required=True)

    pa = subs.add_parser("accept", help="Stamp findings accepted_risk + write profile acceptance rules")
    pa.add_argument("--plan", required=True)
    pa.add_argument("--purl", required=True)
    g = pa.add_mutually_exclusive_group()
    g.add_argument("--cve", action="append", metavar="ID",
                   help="specific finding id(s) — CVE or policy code; repeatable")
    g.add_argument("--category", help="all active findings in this SAFE category (vulnerabilities/hardening/tampering/…)")
    g.add_argument("--all", action="store_true", help="all active findings on the package (default)")
    pa.add_argument("--governance", action="store_true", help="accept the package's governance block instead of findings")
    pa.add_argument("--entry", action="append", metavar="KEY",
                    help="with --governance: only the governance entry with this key (its kind, else its reason); repeatable")
    pa.add_argument("--statement", required=True, help="what risk is accepted (the acceptance statement)")
    pa.add_argument("--reason", required=True, help="why it's accepted (audit reason)")
    pa.add_argument("--author", required=True)
    pa.add_argument("--timestamp", default=None)
    pa.add_argument("--manifest", default=None, help="manifest id (required only for --governance)")
    pa.add_argument("--profile", default=None, help="profile path override (default: project's rl-profile.json)")
    pa.add_argument("--base", default=None, help="the folder's profile choice the write starts from (minimum/baseline/hardened, portal, folder, or an absolute profile path)")
    pa.set_defaults(fn=cmd_accept)

    pd = subs.add_parser("downgrade", help="Disable a policy's blocker via profile overrides (SQ codes; needs re-scan)")
    pd.add_argument("--plan", required=True)
    pd.add_argument("--code", action="append", metavar="SQ", help="SQ policy code(s); repeatable")
    pd.add_argument("--category", help="all SQ codes of this SAFE category on --purl")
    pd.add_argument("--purl", default=None, help="package (required with --category)")
    pd.add_argument("--pattern", action="append", metavar="PURL",
                    help="scope the override to this package URL (merged into an existing scope; a code-wide override stays code-wide); repeatable")
    pd.add_argument("--blocker", default="fail", choices=sorted(validator.OVERRIDE_BLOCKERS))
    pd.add_argument("--reason", required=True)
    pd.add_argument("--author", required=True)
    pd.add_argument("--timestamp", default=None)
    pd.add_argument("--profile", default=None)
    pd.add_argument("--base", default=None, help="the folder's profile choice the write starts from (minimum/baseline/hardened, portal, folder, or an absolute profile path)")
    pd.set_defaults(fn=cmd_downgrade)

    a = p.parse_args(argv)
    return a.fn(a)


if __name__ == "__main__":
    sys.exit(main())
