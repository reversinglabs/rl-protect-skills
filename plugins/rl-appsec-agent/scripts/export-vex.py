#!/usr/bin/env python3
"""
Export triaged and accepted CVE findings from the remediation plan as an OpenVEX document.

Usage:
  export-vex.py --plan <path>              write .rl-protect/reports/rl-protect.vex.json
  export-vex.py --plan <path> --output <f> write to a specific file
  export-vex.py --plan <path> --author <s> set document author
  export-vex.py --plan <path> --product <purl>
                                           wrap all packages under one product purl
                                           (package purls become subcomponents)

Only type=vulnerability findings that have been triaged or explicitly accepted are exported.
Non-CVE findings (threats, hardening, secrets, etc.) are omitted — VEX is CVE-scoped.

Exit codes: 0 success, 1 no exportable findings, 2 file/plan error
"""

import argparse
import json
import subprocess
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import layout  # noqa: E402

OPENVEX_CONTEXT = "https://openvex.dev/ns/v0.2.0"
OPENVEX_ID_BASE = "https://openvex.dev/docs/public/"
DEFAULT_AUTHOR  = "rl-protect-skills/export-vex"
PLAN_PY         = Path(__file__).parent / "plan.py"

# VEX justification codes that plan.py reachability justifications map to 1:1
_VALID_JUSTIFICATIONS = {
    "component_not_present",
    "vulnerable_code_not_present",
    "vulnerable_code_not_in_execute_path",
    "vulnerable_code_cannot_be_controlled_by_adversary",
    "inline_mitigations_already_exist",
}


def _base(purl: str) -> str:
    """Strip artifact qualifier for base-level purl comparison."""
    return purl.split("?")[0]


# ---------------------------------------------------------------------------
# Plan loading
# ---------------------------------------------------------------------------

def load_plan(plan_path: str) -> dict:
    r = subprocess.run(
        [sys.executable, str(PLAN_PY), "export", "--plan", plan_path],
        capture_output=True, text=True,
    )
    if r.returncode != 0:
        print(f"Error: plan.py export failed: {r.stderr.strip()}", file=sys.stderr)
        sys.exit(2)
    try:
        return json.loads(r.stdout)
    except json.JSONDecodeError as e:
        print(f"Error: invalid JSON from plan.py export: {e}", file=sys.stderr)
        sys.exit(2)


# ---------------------------------------------------------------------------
# Filtering
# ---------------------------------------------------------------------------

def is_exportable(finding: dict) -> bool:
    """True for CVE findings that have a triage verdict or accepted remediation."""
    if finding.get("type") != "vulnerability":
        return False
    triage      = finding.get("triage") or {}
    remediation = finding.get("remediation") or {}
    return bool(triage.get("verdict")) or remediation.get("status") == "accepted_risk"


# ---------------------------------------------------------------------------
# Status + justification resolution
# ---------------------------------------------------------------------------

def resolve_status(finding: dict) -> "tuple[str, str | None, str | None]":
    """Return (vex_status, justification_or_None, status_notes_or_None)."""
    triage       = finding.get("triage") or {}
    assessment   = finding.get("assessment") or {}
    remediation  = finding.get("remediation") or {}
    reachability = assessment.get("reachability") or {}

    verdict      = triage.get("verdict")
    rem_status   = remediation.get("status")
    reach_state  = reachability.get("state")
    reach_just   = reachability.get("justification")

    # Accepted risk → not_affected. If the acceptance rests on a reachability verdict, use that
    # (precise) justification; otherwise treat the acceptance itself as the mitigation.
    if rem_status == "accepted_risk":
        acceptance = remediation.get("acceptance") or {}
        notes = acceptance.get("statement") or reachability.get("detail") or triage.get("notes")
        if reach_state in ("not_affected", "false_positive") and reach_just in _VALID_JUSTIFICATIONS:
            return "not_affected", reach_just, notes
        return "not_affected", "inline_mitigations_already_exist", notes

    # Resolved (upgraded/removed/code_change) → fixed
    if rem_status == "resolved":
        notes = remediation.get("summary") or remediation.get("notes")
        return "fixed", None, notes

    # Not a CVE (wrong product, wrong version range, etc.) → component_not_present
    if verdict == "NOT_CVE":
        return "not_affected", "component_not_present", triage.get("notes")

    # False positive → not_affected; prefer reachability justification
    if verdict == "FALSE_POSITIVE":
        just = reach_just if reach_just in _VALID_JUSTIFICATIONS else "vulnerable_code_not_present"
        detail = reachability.get("detail") or triage.get("notes")
        return "not_affected", just, detail

    # Assessor marked reachability not_affected / false_positive
    if reach_state in ("not_affected", "false_positive"):
        just = reach_just if reach_just in _VALID_JUSTIFICATIONS else None
        detail = reachability.get("detail")
        return "not_affected", just, detail

    # Active finding not yet remediated
    if verdict in ("CONFIRMED", "UPGRADED", "DOWNGRADED", "FIX_REVISED", "CONFIRMED_MALWARE"):
        if rem_status in (None, "blocked"):
            notes = remediation.get("blocker") or triage.get("notes")
            return "affected", None, notes
        if rem_status == "skipped" and remediation.get("deferred") == "develop_only":
            return "affected", None, remediation.get("summary") or triage.get("notes")
        if rem_status == "skipped":
            return "under_investigation", None, triage.get("notes")

    return "under_investigation", None, triage.get("notes")


# ---------------------------------------------------------------------------
# Statement builder
# ---------------------------------------------------------------------------

def make_statement(component_purl: str, finding: dict, product_purl: "str | None") -> dict:
    """Build a VEX statement. component_purl is already the resolved vulnerable component."""
    triage = finding.get("triage") or {}
    remediation = finding.get("remediation") or {}

    cve_id = finding.get("id", "")
    label  = finding.get("label") or ""

    vex_status, justification, notes = resolve_status(finding)

    if product_purl:
        product_entry: dict = {
            "@id": product_purl,
            "identifiers": {"purl": product_purl},
            "subcomponents": [{"@id": component_purl}],
        }
    else:
        product_entry = {
            "@id": component_purl,
            "identifiers": {"purl": component_purl},
        }

    # Vulnerability block
    vuln: dict = {"name": cve_id}
    if label:
        vuln["description"] = label

    aliases = [
        src["advisory_id"]
        for src in (triage.get("sources") or [])
        if src.get("advisory_id")
    ]
    if aliases:
        vuln["aliases"] = aliases

    stmt: dict = {
        "vulnerability": vuln,
        "products": [product_entry],
        "status": vex_status,
    }

    if justification:
        stmt["justification"] = justification

    if vex_status == "affected":
        action = (
            remediation.get("summary")
            or f"Update {component_purl} to resolve {cve_id}."
        )
        stmt["action_statement"] = action

    # Reachability evidence travels with the statement -- the human "why" behind the machine
    # status/justification (the call-site analysis the report's evidence browser surfaces).
    # not_affected -> impact_statement; affected -> the reachable call sites fold into status_notes.
    reachability = (finding.get("assessment") or {}).get("reachability") or {}
    call_sites   = reachability.get("call_sites") or []
    reach_detail = reachability.get("detail") or ""
    sites_str    = ", ".join(call_sites)

    if vex_status == "not_affected":
        impact = " ".join(b for b in (
            reach_detail,
            f"Reviewed call sites: {sites_str}." if call_sites else "",
        ) if b)
        if impact:
            stmt["impact_statement"] = impact
        if notes:
            stmt["status_notes"] = notes
    else:
        status_notes = " ".join(b for b in (
            notes or "",
            f"Reachable at: {sites_str}." if (vex_status == "affected" and call_sites) else "",
        ) if b)
        if status_notes:
            stmt["status_notes"] = status_notes

    # Statement timestamp: prefer remediation time, then triage time
    ts = remediation.get("remediated_at") or triage.get("triaged_at")
    if ts:
        stmt["timestamp"] = ts

    return stmt


# ---------------------------------------------------------------------------
# Document builder
# ---------------------------------------------------------------------------

def build_vex(plan: dict, author: str, product_purl: "str | None") -> "dict | None":
    packages = (plan.get("analysis") or {}).get("packages") or []

    # Pass 1: record (cve_id, base_purl) covered by DIRECT findings.
    # transitive_sources absent/None → direct (CVE found on this package itself).
    # transitive_sources == []      → orphan (transitive, source not in plan).
    # transitive_sources == [...]   → host (source package is separately in the plan).
    direct_covered: set = set()
    for pkg in packages:
        base = _base(pkg.get("purl", ""))
        for finding in pkg.get("findings") or []:
            if finding.get("type") != "vulnerability":
                continue
            sources = (finding.get("assessment") or {}).get("transitive_sources")
            if sources is None:
                direct_covered.add((finding.get("id", ""), base))

    # Pass 2: emit one statement per (cve_id, base_component_purl).
    seen: dict = {}
    for pkg in packages:
        pkg_purl = pkg.get("purl", "")
        for finding in pkg.get("findings") or []:
            if not is_exportable(finding):
                continue
            sources = (finding.get("assessment") or {}).get("transitive_sources")
            if sources is None:
                # Direct — always authoritative for this package.
                component_purl = pkg_purl
            elif sources == []:
                # Orphan — emit only if no direct finding covers (cve, base_purl).
                if (finding.get("id", ""), _base(pkg_purl)) in direct_covered:
                    continue
                component_purl = pkg_purl
            else:
                # Host — the source package has its own direct finding; skip.
                continue

            key = (finding.get("id", ""), _base(component_purl))
            if key not in seen:
                seen[key] = make_statement(component_purl, finding, product_purl)

    if not seen:
        return None

    return {
        "@context": OPENVEX_CONTEXT,
        "@id":      OPENVEX_ID_BASE + str(uuid.uuid4()),
        "author":   author,
        "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "version":  1,
        "tooling":  DEFAULT_AUTHOR,
        "statements": list(seen.values()),
    }


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main() -> None:
    parser = argparse.ArgumentParser(
        description="Export triaged and accepted CVE findings as an OpenVEX document.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    parser.add_argument("--plan",    required=True, metavar="PATH",
                        help="Path to rl-protect.remediation-plan.db")
    parser.add_argument("--output",  default=None,  metavar="PATH",
                        help="Output path (default: .rl-protect/reports/rl-protect.vex.json)")
    parser.add_argument("--author",  default=DEFAULT_AUTHOR, metavar="STRING",
                        help="Author field in the VEX document")
    parser.add_argument("--product", default=None,  metavar="PURL",
                        help="Wrap all packages under one product purl (subcomponents)")

    args = parser.parse_args()

    plan_path = Path(args.plan)
    if not plan_path.exists():
        print(f"Error: plan not found: {args.plan}", file=sys.stderr)
        sys.exit(2)

    plan = load_plan(args.plan)
    doc  = build_vex(plan, args.author, args.product)

    if doc is None:
        print("No exportable findings found (need triaged or accepted CVE findings).", file=sys.stderr)
        sys.exit(1)

    output = json.dumps(doc, indent=2)

    if args.output:
        out_path = Path(args.output)
    else:
        proj = layout.project_root(plan_path) or plan_path.parent
        out_path = layout.vex_file(proj)
        out_path.parent.mkdir(parents=True, exist_ok=True)
    try:
        out_path.write_text(output, encoding="utf-8")
        print(out_path, file=sys.stderr)
    except OSError as e:
        print(f"Error writing output: {e}", file=sys.stderr)
        sys.exit(2)


if __name__ == "__main__":
    main()
