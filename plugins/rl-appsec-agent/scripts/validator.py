#!/usr/bin/env python3
"""Validator for rl-protect scan profiles (rl-profile JSON).

The single source of truth for "is this profile well-formed" -- shared by the report's
profile editor (via the bridge's Save), the rl-protect-edit-profile skill, and any
AI-driven edit, so a malformed profile can never reach disk or a scan.

Usage (CLI):
    python validator.py PATH               # exit 0 = valid, exit 1 = problems listed

Importable:
    from validator import validate_profile
    errs = validate_profile(profile_dict)  # [] means valid
"""
import json
import re
import sys
from pathlib import Path

VALID_SEV = {"pass", "warning", "fail"}
OVERRIDE_BLOCKERS = {"pass", "fail"}
ASSESS_CATS = ["secrets", "licenses", "vulnerabilities", "hardening", "tampering", "malware"]
# Acceptance can also target governance blocks (freshness gate etc.), which are package-level
# and have no assessment card — so 'governance' is a valid acceptance category but not an assessment one.
ACCEPT_CATS = ASSESS_CATS + ["governance"]
_SQ_RE = re.compile(r"^SQ\d{3,6}$", re.I)
# Override keys accept BOTH SQ and TH policy codes — the scanner honors TH overrides (verified live on
# rl-protect 1.0.6.0: a TH15104 override took the finding FAIL->PASS). Only CVE ids can't be overridden.
_OVERRIDE_KEY_RE = re.compile(r"^(SQ|TH)\d{3,6}$", re.I)
_PURL_RE = re.compile(r"^pkg:[a-z0-9][a-z0-9.+-]*/\S+$", re.I)
_TARGET_KEYS = ("python", "os", "arch", "libc", "abi", "implementation")
_TARGET_PYTHON_RE = re.compile(r"^\d+(\.\d+)?$")
_TARGET_VERSIONED_RE = re.compile(r"^\w+(:\d+(\.\d+)*)?$")
_TARGET_TAG_RE = re.compile(r"^\w+$")
_TARGET_IMPLEMENTATIONS = {"cp", "pp", "jy", "ip", "py"}


def _has_bad_severity(node) -> bool:
    if isinstance(node, dict):
        return any(_has_bad_severity(v) for v in node.values())
    if isinstance(node, str):
        return node not in VALID_SEV
    return False


def _is_int(v) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def _is_number(v) -> bool:
    return isinstance(v, (int, float)) and not isinstance(v, bool)


def _target_value_ok(key, value) -> bool:
    if key == "python":
        return _is_number(value) or (isinstance(value, str) and bool(_TARGET_PYTHON_RE.match(value)))
    if not isinstance(value, str):
        return False
    if key in ("os", "libc"):
        return bool(_TARGET_VERSIONED_RE.match(value))
    if key == "implementation":
        return value.lower() in _TARGET_IMPLEMENTATIONS
    return bool(_TARGET_TAG_RE.match(value))


def _target_errors(target) -> "list[str]":
    if not isinstance(target, dict):
        return ["configuration.target must be an object"]
    errs = []
    for key, value in target.items():
        if key not in _TARGET_KEYS:
            errs.append(f"unknown configuration.target field: {key}")
        elif value is not None and not _target_value_ok(key, value):
            errs.append(f"configuration.target.{key} '{value}' is not a valid value")
    present = {key for key in _TARGET_KEYS if target.get(key) is not None}
    if present - {"python"} and "python" not in present:
        errs.append("configuration.target.python is required when another target field is set")
    if len(present & {"os", "arch"}) == 1 or ("libc" in present and len(present & {"os", "arch"}) < 2):
        errs.append("configuration.target.os and configuration.target.arch must be set together")
    return errs


def merged_patterns(existing, patterns):
    if existing is not None and "patterns" not in existing:
        return None
    merged = list((existing or {}).get("patterns") or [])
    merged.extend(p for p in patterns if p not in merged)
    return merged or None


def _environment_errors(environment) -> "list[str]":
    if not isinstance(environment, dict):
        return ["configuration.environment must be an object"]
    return [f"configuration.environment.{name} must be a string or a number"
            for name, value in environment.items() if not (isinstance(value, str) or _is_number(value))]


def _pattern_errors(rid, patterns) -> "list[str]":
    if not isinstance(patterns, list) or not patterns:
        return [f"override {rid} patterns must be a non-empty list of package URLs"]
    return [f"override {rid} pattern '{pat}' is not a valid package URL (e.g. pkg:npm/lodash@4.17.20)"
            for pat in patterns if not (isinstance(pat, str) and _PURL_RE.match(pat))]


def validate_profile(profile) -> "list[str]":
    """Comprehensive structural + value validation for an rl-profile. Returns a list of
    human-readable problems ([] means valid). Accepts both the wrapped
    ({"rl-profile": {...}}) and unwrapped forms; optional sections may be omitted
    (a bare profile is valid)."""
    if not isinstance(profile, dict):
        return ["profile must be a JSON object"]
    inner = profile["rl-profile"] if isinstance(profile.get("rl-profile"), dict) else profile
    errs: "list[str]" = []

    if inner.get("schema") not in (1, "1"):
        errs.append("schema must be 1")
    cfg = inner.get("configuration")
    if not isinstance(cfg, dict):
        return errs + ["configuration must be an object"]
    pol = cfg.get("policy")
    if not isinstance(pol, dict):
        return errs + ["configuration.policy must be an object"]

    for k in ("min_catalogue", "rl_scan_level"):
        if k in pol and not (_is_int(pol[k]) and 1 <= pol[k] <= 10):
            errs.append(f"{k} must be an integer 1-10")
    if "rl_auto_approval" in pol and not isinstance(pol["rl_auto_approval"], bool):
        errs.append("rl_auto_approval must be true or false")
    if pol.get("ai_code_intent") is not None and not isinstance(pol["ai_code_intent"], bool):
        errs.append("ai_code_intent must be true or false")

    # Assessments -- a bare {"ignored": ...} category is valid; any severity leaf must
    # be pass/warning/fail, and not all six may be ignored.
    assessments = pol.get("assessments")
    if assessments is not None:
        if not isinstance(assessments, dict):
            errs.append("assessments must be an object")
        else:
            for cat, node in assessments.items():
                if cat not in ASSESS_CATS:
                    errs.append(f"unknown assessment category: {cat}")
                if not isinstance(node, dict):
                    errs.append(f"assessments.{cat} must be an object")
                elif "ignored" in node and not isinstance(node["ignored"], bool):
                    errs.append(f"assessments.{cat}.ignored must be true or false")
            if _has_bad_severity(assessments):
                errs.append("assessment severities must each be one of pass / warning / fail")
            if assessments and all((assessments.get(c) or {}).get("ignored") for c in ASSESS_CATS):
                errs.append("cannot ignore all six assessments -- every package would pass")

    gov = (pol.get("governance") or {}).get("community")
    if gov is not None and not isinstance(gov, dict):
        errs.append("governance.community must be an object")
    elif isinstance(gov, dict):
        for k in ("min_package_age", "min_version_age"):
            if k in gov and not (_is_int(gov[k]) and gov[k] >= 0):
                errs.append(f"governance.community.{k} must be a non-negative integer")
        for kind in ("allow", "block", "private"):
            lst = gov.get(kind)
            if lst is None:
                continue
            if not isinstance(lst, list):
                errs.append(f"governance.community.{kind} must be a list")
                continue
            for i, rule in enumerate(lst):
                if not isinstance(rule, dict):
                    errs.append(f"{kind}[{i}] must be an object")
                    continue
                pat = str(rule.get("pattern") or "").strip()
                if not pat:
                    errs.append(f"a {kind} rule is missing its package pattern")
                elif not _PURL_RE.match(pat):
                    errs.append(f"{kind} pattern '{pat}' is not a valid package URL (e.g. pkg:pypi/requests@*)")
                if not str((rule.get("audit") or {}).get("author") or "").strip():
                    errs.append(f"{kind} rule '{pat or i}' needs an author")

    acc = pol.get("acceptance")
    if acc is not None and not isinstance(acc, dict):
        errs.append("acceptance must be an object")
    elif isinstance(acc, dict):
        for cat, lst in acc.items():
            if cat not in ACCEPT_CATS:
                errs.append(f"unknown acceptance category: {cat}")
            if not isinstance(lst, list):
                errs.append(f"acceptance.{cat} must be a list")
                continue
            for i, st in enumerate(lst):
                if not isinstance(st, dict):
                    errs.append(f"acceptance.{cat}[{i}] must be an object")
                    continue
                if not str(st.get("statement") or "").strip():
                    errs.append(f"an acceptance statement in {cat} is empty")
                if not str((st.get("audit") or {}).get("author") or "").strip():
                    errs.append(f"an acceptance statement in {cat} needs an author")

    # Threat model (general judgment context) — a single free-text prose string. An absent or
    # empty value is valid (the default: no threat model). It is not a rule set, so there is
    # nothing structural to check beyond the type.
    mdl = pol.get("modeling")
    if mdl is not None and not isinstance(mdl, str):
        errs.append("modeling must be a string (free-text threat model)")

    ov = pol.get("overrides")
    if ov is not None and not isinstance(ov, dict):
        errs.append("overrides must be an object")
    elif isinstance(ov, dict):
        for rid, o in ov.items():
            if not _OVERRIDE_KEY_RE.match(str(rid)):
                errs.append(f"override '{rid}' is not a valid policy code (e.g. SQ14101 or TH15104)")
            if not isinstance(o, dict):
                errs.append(f"override {rid} must be an object")
                continue
            if "enabled" in o and not isinstance(o["enabled"], bool):
                errs.append(f"override {rid} enabled must be true or false")
            if o.get("blocker") is not None and o["blocker"] not in OVERRIDE_BLOCKERS:
                errs.append(f"override {rid} blocker must be pass or fail")
            audit = o.get("audit") or {}
            if not str(audit.get("reason") or "").strip():
                errs.append(f"override {rid} needs a reason")
            if not str(audit.get("author") or "").strip():
                errs.append(f"override {rid} needs an author")
            if "patterns" in o:
                errs.extend(_pattern_errors(rid, o["patterns"]))

    if "target" in cfg:
        errs.extend(_target_errors(cfg["target"]))
    if "environment" in cfg:
        errs.extend(_environment_errors(cfg["environment"]))

    return errs


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if len(argv) != 1:
        print("usage: validator.py PROFILE.json", file=sys.stderr)
        return 2
    try:
        doc = json.loads(Path(argv[0]).read_text(encoding="utf-8"))
    except Exception as exc:
        print(f"could not read profile: {exc}", file=sys.stderr)
        return 2
    errs = validate_profile(doc)
    if errs:
        print(f"INVALID profile ({len(errs)} problem(s)):", file=sys.stderr)
        for e in errs:
            print(f"  - {e}", file=sys.stderr)
        return 1
    print("profile is valid")
    return 0


if __name__ == "__main__":
    sys.exit(main())
