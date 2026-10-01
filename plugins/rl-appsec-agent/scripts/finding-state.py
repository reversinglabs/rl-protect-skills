#!/usr/bin/env python3
"""
finding-state.py - the one rule for whether a recorded finding is still open work.

Every consumer that asks "does this finding still need something done" imports this module by
path instead of carrying its own copy: explore-versions.py (the --actionable survivor gate), the
desktop engine (the upgrade set's resolves check) and anything that joins them later. A finding
is OPEN unless a decision closed it; a finding NEEDS WORK when it is open and severe enough that
an upgrade clearing it is a benefit rather than churn.

Usage (importlib, no package):
    spec = importlib.util.spec_from_file_location("finding_state", ".../finding-state.py")
"""

from __future__ import annotations

CLOSED_REMEDIATION_STATUSES = ("resolved", "accepted_risk")
WORK_TIERS = ("warning", "fail")
FAMILIES_NO_UPGRADE_CLEARS = ("vulnerabilities", "repository")
_TIER_RANK = {"pass": 0, "warning": 1, "fail": 2}


def _dict(value) -> dict:
    return value if isinstance(value, dict) else {}


def finding_open(finding: dict) -> bool:
    """A remediated or accepted finding is closed; a FALSE_POSITIVE verdict closes a finding of any
    type; a vulnerability the triager cleared (not reachable, a TRIAGED roll-up, or triaged without
    an exploitable verdict) is closed; everything else - an untriaged CVE, an exploitable one, a
    NOT_CVE policy hit - is open."""
    finding = _dict(finding)
    remediation = _dict(finding.get("remediation"))
    if remediation.get("status") in CLOSED_REMEDIATION_STATUSES:
        return False
    triage = _dict(finding.get("triage"))
    if triage.get("verdict") == "FALSE_POSITIVE":
        return False
    if finding.get("type") != "vulnerability":
        return True
    assessment = _dict(finding.get("assessment"))
    reachability = _dict(assessment.get("reachability"))
    if reachability.get("state") == "not_affected":
        return False
    if "TRIAGED" in (assessment.get("exploit") or []):
        return False
    return reachability.get("state") == "exploitable" or triage.get("verdict") is None


def finding_tier(finding: dict) -> str:
    """The worst of a finding's gate status and its catalogue risk tier - the same floor the
    report's SAFE cards apply - as pass / warning / fail."""
    assessment = _dict(_dict(finding).get("assessment"))
    ranks = [_TIER_RANK.get(assessment.get("status"), 0), _TIER_RANK.get(assessment.get("risk_tier"), 0)]
    return ("pass", "warning", "fail")[max(ranks)]


def _priority_above(priority, max_priority) -> bool:
    if max_priority is None or int(max_priority) >= 3:
        return False
    return (priority if isinstance(priority, int) else 9) > int(max_priority)


def _not_affected_open(finding: dict) -> bool:
    remediation = _dict(finding.get("remediation"))
    if remediation.get("status") in CLOSED_REMEDIATION_STATUSES:
        return False
    if _dict(finding.get("triage")).get("verdict") in ("FALSE_POSITIVE", "NOT_CVE"):
        return False
    assessment = _dict(finding.get("assessment"))
    if "TRIAGED" in (assessment.get("exploit") or []):
        return False
    return _dict(assessment.get("reachability")).get("state") == "not_affected"


def finding_needs_work(finding: dict, include_not_affected: bool = False, max_priority=None) -> bool:
    """Open, and worth an upgrade: every open vulnerability, and every open policy finding at
    warning or fail tier. A pass-tier informational finding never sends a package to the explorer."""
    finding = _dict(finding)
    if include_not_affected and finding.get("type") == "vulnerability" and _not_affected_open(finding):
        return True
    if not finding_open(finding):
        return False
    if (finding.get("type") == "vulnerability" and _dict(finding.get("triage")).get("verdict") is None
            and _priority_above(finding.get("priority"), max_priority)):
        return False
    return finding.get("type") == "vulnerability" or finding_tier(finding) in WORK_TIERS


def family_open(assessment: dict) -> bool:
    """A SAFE-assessment family (secrets, hardening, ...) still needing work: its status after any
    recorded override reads warning or fail."""
    assessment = _dict(assessment)
    override = _dict(assessment.get("override"))
    status = override.get("to_status") or assessment.get("status")
    return status in WORK_TIERS


def package_needs_work(package: dict, include_not_affected: bool = False, max_priority=None) -> bool:
    """Any finding that needs work, or any SAFE family still at warning or fail, except
    vulnerabilities (its findings speak for it) and repository (a registry fact no version
    changes)."""
    package = _dict(package)
    if any(finding_needs_work(item, include_not_affected, max_priority) for item in package.get("findings") or []):
        return True
    return any(family_open(value) for name, value in _dict(package.get("safe_assessment")).items()
               if name not in FAMILIES_NO_UPGRADE_CLEARS)
