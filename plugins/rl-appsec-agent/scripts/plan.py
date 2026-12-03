#!/usr/bin/env python3
"""
plan.py — manages rl-protect remediation plan

Reads rl-protect.report.json and creates a structured remediation plan that each
appsec agent (assessor, triager, remediator) enriches in turn.

The plan is stored as a SQLite database (rl-protect.remediation-plan.db).
Multiple agents can write to it concurrently — SQLite serializes writers natively
via WAL mode, so no external locking is required.

Subcommands:
  create          --report <path> --manifest-id <uuid> [--manifest <name>] [--profile <path>] [--portal]
                  [--check-deps <scope>] [--transitive-depth <N>] [--target-json <json>] [--target-from profile]
                  (scan recipe, for an identical re-scan)
  set-target      --plan <path> --target-json <json>        (durable artifact-selection override)
  target-flags    --plan <path> [--profile <path>] [--json] (recipe target -> rl-protect scan flags; none under a profile platform)
  tasks           --plan <path> [--limit <n>] [--offset <n>]
  assess          --plan <path> --manifest <uuid> --purl <purl> --cve <id> --state <state>
                  [--justification <j>] [--detail <s>] [--call-site <f:l> ...] [--notes <s>]
  assess-batch    --plan <path> (--data '<json-array>' | --data-file <path>)
                  (each entry: {manifest_id, purl, cve, assessment:{state, justification, detail, call_sites, notes?}};
                   an entry without cve names ONE package exactly and covers every vulnerability finding of it
                   whose reachability is still in_triage; an entry with a cve wins over it)
  triage-fast-bucket --plan <path>
                  (writes the triager's Step 5 verdict on every priority 2/3 finding that owes one and
                   whose reachability is settled: CONFIRMED, DOWNGRADED iff not_affected, the fixed note)
  triage-lookup   --plan <path> --manifest <uuid> --purl <purl> --cve <id>
                  (fetches NVD/OSV/GitHub/EPSS, extracts structured fields, writes sources)
  triage          --plan <path> --manifest <uuid> --purl <purl> --cve <id>
                  --verdict <v> --severity-adjustment <a>
                  [--cvss-score <f> --cvss-version <i> --cvss-vector <s>]
                  [--epss-score <f> --epss-percentile <f>]
                  [--exploit <flag> ...] [--affected-range <s>]
                  [--fix-version <s>] [--fix-version-revised <s>] [--notes <s>]
  triage-batch    --plan <path> (--data '<json-array>' | --data-file <path>)
                  (each entry must include manifest_id)
  remediate       --plan <path> --manifest <uuid> --purl <purl> --cve <id>
                  --status <s> --action <a>
                  [--old-version <s>] [--new-version <s>] [--blocker <s>]
                  [--compensating-control <s> ...] [--rescan-recommendation <r>]
                  [--diff <json>] [--diff-file <path>] [--notes <s>] [--remediated-at <iso>]
  remediate-batch --plan <path> (--data '<json-array>' | --data-file <path>)
                  (each entry must include manifest_id)
  revert          --plan <path> --manifest <uuid> --purl <purl> --cve <id>
                  (clear a finding's accepted_risk overlay - render-only, no re-scan)
  accept-governance --plan <path> --manifest <uuid> --purl <purl> [--entry <key> ...]
                  --statement <s> --author <s> --reason <s> [--timestamp <iso>] | --clear
  implement       --plan <path> [--file <path:change> ...]
                  [--suite <s>] [--passed <n>] [--failed <n>] [--test-notes <s>]
  investigate     --plan <path> --manifest <uuid> --purl <purl> --cve <id>
                  [--infected-file <path> ...] [--call-site <f:l> ...] [--indicator <i> ...] [--exposure <s>] [--notes <s>]
  findings        --plan <path> [--untriaged] [--unresolved] [--uninvestigated] [--purl <purl>]
                  [--manifest <uuid>]
  finding         --plan <path> --manifest <uuid> --purl <purl> --cve <id>
  export          --plan <path> [--output <path>]
                  (export plan as JSON to stdout, or to --output file)
  indicators      --plan <path> --purl <purl>
                  (print behavioral indicators JSON for a package; substring match)
  drop-manifest   --plan <path> --manifest <uuid>
                  (remove all findings, packages, and metadata for one manifest)
  acceptance      --plan <path>
                  (print risk-acceptance rules stored in the plan as JSON)
  locate          (print absolute paths of all companion scripts as JSON)
                  keys: plan, lookup_policy, find_malicious_files, summarize, interpret, deptree, diff_behavior

Exit codes:
  0  Success
  1  Validation error or missing finding
  2  File not found or invalid JSON
"""

from __future__ import annotations

import argparse
import copy
import json
import os
import re
import random
import sqlite3
import sys
import time
import urllib.parse
import urllib.request
import urllib.error
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import layout  # noqa: E402
import cvss_calc  # noqa: E402

sys.stdout.reconfigure(encoding="utf-8", errors="replace")

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

TRIAGE_VERDICTS = {"CONFIRMED", "UPGRADED", "DOWNGRADED", "FIX_REVISED", "FALSE_POSITIVE", "NOT_CVE", "CONFIRMED_MALWARE"}
SEVERITY_ADJUSTMENTS = {"UPGRADED", "DOWNGRADED", "UNCHANGED"}
REMEDIATE_STATUSES = {"resolved", "blocked", "accepted_risk", "skipped"}
REMEDIATE_ACTIONS = {"upgrade", "override", "remove", "code_change", "none"}
REMEDIATE_DEFERRALS = {"develop_only": "Development only"}
DEVELOP_ONLY_PRIORITY_FLOOR = 2

TRIAGE_ALLOWED = {
    "triaged_at", "verdict", "severity_adjustment", "cvss", "epss", "exploit",
    "affected_range", "fix_version", "fix_version_revised", "sources", "notes",
    "env_metrics",
}
SOURCE_ALLOWED   = {"name", "url", "advisory_id", "cvss", "epss", "severity", "affected_range", "fix_version", "error", "references", "git_fix_commits"}
CVSS_ALLOWED     = {"version", "score", "vector"}
SOURCE_NAMES     = {"nvd", "osv", "github"}
SEVERITY_ALLOWED = {"critical", "high", "medium", "low", None}
MALWARE_INDICATORS = {
    "network_communication", "credential_access", "data_exfiltration",
    "file_system_access", "process_execution", "persistence",
    "obfuscation", "code_injection", "malware_download", "supply_chain_staging",
}


def _validate_sources(sources) -> str | None:
    """Return an error message if sources is malformed, else None."""
    if not isinstance(sources, list):
        return (
            "triage.sources must be a JSON array of objects — "
            "never collapse source data into a dict of strings"
        )
    for i, src in enumerate(sources):
        if not isinstance(src, dict):
            return f"triage.sources[{i}] must be an object"
        if "name" not in src:
            return f"triage.sources[{i}] missing required field 'name'"
        if src["name"] not in SOURCE_NAMES:
            return (
                f"triage.sources[{i}].name must be one of {sorted(SOURCE_NAMES)} — "
                f"got {src['name']!r}. Use lowercase exact values."
            )
        bad = set(src) - SOURCE_ALLOWED
        if bad:
            return f"triage.sources[{i}] has unknown fields {sorted(bad)} — allowed: {sorted(SOURCE_ALLOWED)}"
        if src.get("severity") not in SEVERITY_ALLOWED:
            return (
                f"triage.sources[{i}].severity must be one of {sorted(str(s) for s in SEVERITY_ALLOWED)} or null — "
                f"got {src['severity']!r}. Do not store error messages in this field."
            )
        fv = src.get("fix_version")
        if fv is not None and " " in str(fv):
            return (
                f"triage.sources[{i}].fix_version must be a bare version string (e.g. '2.13.6') — "
                f"got {fv!r}. Do not include package names, parentheticals, or 'or' expressions."
            )
        if src.get("cvss") is not None:
            cvss = src["cvss"]
            if not isinstance(cvss, dict):
                return f"triage.sources[{i}].cvss must be an object or null"
            bad_cvss = set(cvss) - CVSS_ALLOWED
            if bad_cvss:
                return (
                    f"triage.sources[{i}].cvss has unknown fields {sorted(bad_cvss)} — "
                    f"allowed: {sorted(CVSS_ALLOWED)}. "
                    f"Source attribution belongs in sources[{i}].name, not inside cvss"
                )
    return None


REACHABILITY_STATES = {
    "exploitable", "not_affected", "in_triage", "false_positive", "resolved",
}
REACHABILITY_JUSTIFICATIONS = {
    "component_not_present",
    "vulnerable_code_not_in_execute_path",
    "inline_mitigations_already_exist",
    "no_tainted_dataflow_to_sink",
    "vulnerable_code_cannot_be_controlled_by_adversary",
    "vulnerable_code_not_present",
}
REACHABILITY_CONFIDENCE = {"heuristic", "taint_confirmed"}
# The most-untrusted actor taint-check.py --trace-callers reached the sink from; drives the
# reachability-derived CVSS environmental metrics (cvss_calc._ACTOR_RULES).
ENTRY_ACTORS = cvss_calc.ENTRY_ACTORS
_TAINT_STEP_ROLES = {"source", "step", "sink"}
REMEDIATE_ALLOWED = {
    "remediated_at", "status", "action", "old_version", "new_version",
    "blocker", "compensating_controls", "rescan", "diff", "notes", "summary",
    "acceptance", "deferred",
}

MANIFEST_CANDIDATES = [
    "requirements.txt", "pyproject.toml", "setup.cfg",
    "package.json", "package-lock.json", "yarn.lock", "pnpm-lock.yaml",
    "Gemfile", "gemspec",
]


# ---------------------------------------------------------------------------
# Utilities
# ---------------------------------------------------------------------------

def _now_iso() -> str:
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


def _load_json(path: Path) -> dict:
    """Load a JSON file (used for rl-protect report files, not the plan)."""
    if not path.exists():
        print(f"Error: file not found: {path}", file=sys.stderr)
        sys.exit(2)
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        print(f"Error: invalid JSON in {path}: {exc}", file=sys.stderr)
        sys.exit(2)


_PACKAGE_LATE_COLUMNS: tuple[tuple[str, str], ...] = (
    ("version_options", "TEXT"),
    ("op_risk",         "TEXT"),
    ("provenance",      "TEXT"),
    ("target_miss",     "INTEGER"),
    ("artifact",        "TEXT"),
    ("scenarios",       "TEXT"),
    ("ai_code_intent",  "TEXT"),
)


def _ensure_package_columns(conn: sqlite3.Connection) -> None:
    """Idempotent migration: add any missing late `packages` columns to an existing plan."""
    existing = {r["name"] for r in conn.execute("PRAGMA table_info(packages)")}
    if not existing:
        return
    added = False
    for name, decl in _PACKAGE_LATE_COLUMNS:
        if name not in existing:
            conn.execute(f"ALTER TABLE packages ADD COLUMN {name} {decl}")
            added = True
    if added:
        conn.commit()


def _ensure_manifest_columns(conn: sqlite3.Connection) -> None:
    """Idempotent migration: add the late `source` column (paired source manifest for a scanned lock
    file) to an existing plan's `manifests` table."""
    existing = {r["name"] for r in conn.execute("PRAGMA table_info(manifests)")}
    if not existing:
        return
    if "source" not in existing:
        conn.execute("ALTER TABLE manifests ADD COLUMN source TEXT")
        conn.commit()


def _ensure_manifest_warnings(conn: sqlite3.Connection) -> None:
    conn.execute("CREATE TABLE IF NOT EXISTS manifest_warnings (manifest_id TEXT, text TEXT)")


def _qualified_like(purl: str) -> str:
    """The LIKE pattern for "this purl, carrying a ?qualifier": the purl's own `%`, `_` and `\\` are
    literal (`my_pkg` must never match `myXpkg`); pair it with ESCAPE '\\'."""
    return purl.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "?%"


def _package_row_by_purl(conn: sqlite3.Connection, manifest_id: str, purl: str, columns: str) -> "sqlite3.Row | None":
    base = purl.split("?")[0]
    return conn.execute(
        f"SELECT {columns} FROM packages WHERE manifest_id=? AND (purl=? OR instr(purl,?)>0) "
        "ORDER BY CASE WHEN purl=? THEN 0 WHEN purl LIKE ? ESCAPE '\\' THEN 1 ELSE 2 END LIMIT 1",
        (manifest_id, purl, base, purl, _qualified_like(base))).fetchone()


def _open_db(path: Path) -> sqlite3.Connection:
    """Open an existing plan database with WAL mode."""
    if not path.exists():
        print(f"Error: file not found: {path}", file=sys.stderr)
        sys.exit(2)
    conn = sqlite3.connect(str(path))
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    conn.row_factory = sqlite3.Row
    _ensure_package_columns(conn)
    _ensure_manifest_columns(conn)
    _ensure_manifest_warnings(conn)
    return conn


def _init_db(path: Path) -> sqlite3.Connection:
    """Create or open a plan database and ensure the schema exists."""
    conn = sqlite3.connect(str(path))
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    conn.row_factory = sqlite3.Row
    conn.executescript("""
        CREATE TABLE IF NOT EXISTS plan_meta (
            key   TEXT PRIMARY KEY,
            value TEXT
        );
        CREATE TABLE IF NOT EXISTS manifests (
            id          TEXT PRIMARY KEY,
            file        TEXT,
            report      TEXT,
            assessed_at TEXT,
            source      TEXT
        );
        CREATE TABLE IF NOT EXISTS packages (
            manifest_id      TEXT,
            purl             TEXT,
            recommendation   TEXT,
            effective_status TEXT,
            license          TEXT,
            published        TEXT,
            removed          INTEGER DEFAULT 0,
            quarantined      INTEGER DEFAULT 0,
            report_url       TEXT,
            dependencies     TEXT,
            governance       TEXT,
            classifications  TEXT,
            overrides        TEXT,
            safe_assessment  TEXT,
            policy_violations TEXT,
            indicators        TEXT,
            version_options  TEXT,
            op_risk          TEXT,
            provenance       TEXT,
            target_miss      INTEGER,
            artifact         TEXT,
            scenarios        TEXT,
            ai_code_intent   TEXT,
            PRIMARY KEY (manifest_id, purl)
        );
        CREATE TABLE IF NOT EXISTS findings (
            manifest_id   TEXT,
            purl          TEXT,
            id            TEXT,
            type          TEXT,
            priority      INTEGER,
            label         TEXT,
            assessment    TEXT,
            triage        TEXT,
            remediation   TEXT,
            investigation TEXT,
            PRIMARY KEY (manifest_id, purl, id)
        );
    """)
    _ensure_manifest_columns(conn)
    _ensure_package_columns(conn)
    _ensure_manifest_warnings(conn)
    return conn


def _get_finding_row(conn: sqlite3.Connection, manifest_id: str, purl: str, cve: str) -> sqlite3.Row:
    """Return the findings row matching (manifest_id, purl_pattern, cve), the exact purl before a
    qualified one before a substring match. Exits 1 on miss."""
    row = conn.execute("""
        SELECT * FROM findings
        WHERE manifest_id = ?
          AND (purl = ? OR purl LIKE ? ESCAPE '\\' OR instr(purl, ?) > 0)
          AND id = ?
        ORDER BY CASE WHEN purl = ? THEN 0 WHEN purl LIKE ? ESCAPE '\\' THEN 1 ELSE 2 END
        LIMIT 1
    """, (manifest_id, purl, _qualified_like(purl), purl, cve, purl, _qualified_like(purl))).fetchone()
    if row is None:
        print(
            f"Error: finding '{cve}' not found in manifest '{manifest_id}' package matching '{purl}'",
            file=sys.stderr,
        )
        sys.exit(1)
    return row


def _recompute_effective_statuses_db(conn: sqlite3.Connection, manifest_id: str, purl: str) -> None:
    """Recompute effective_status for packages matching (manifest_id, purl_pattern), AND re-propagate
    the installed version's decisions onto each package's alternate-version cards so every version
    stays evaluated by the same rules (see apply_installed_decisions_to_card)."""
    pkg_rows = conn.execute("""
        SELECT manifest_id, purl, recommendation, governance, version_options FROM packages
        WHERE manifest_id = ?
          AND (purl = ? OR purl LIKE ? ESCAPE '\\' OR instr(purl, ?) > 0)
    """, (manifest_id, purl, _qualified_like(purl), purl)).fetchall()
    for pkg_row in pkg_rows:
        finding_rows = conn.execute(
            "SELECT id, type, assessment, triage, remediation FROM findings WHERE manifest_id=? AND purl=?",
            (pkg_row["manifest_id"], pkg_row["purl"]),
        ).fetchall()
        findings = [
            {
                # type is required: _compute_pkg_effective_status filters the untriaged fallback on it
                "id":          fr["id"],
                "type":        fr["type"],
                "assessment":  json.loads(fr["assessment"]),
                "triage":      json.loads(fr["triage"])      if fr["triage"]      else None,
                "remediation": json.loads(fr["remediation"]) if fr["remediation"] else None,
            }
            for fr in finding_rows
        ]
        pkg = {
            "recommendation": pkg_row["recommendation"],
            "governance":     json.loads(pkg_row["governance"] or "[]"),
            "findings":       findings,
        }
        status = _compute_pkg_effective_status(pkg)
        conn.execute(
            "UPDATE packages SET effective_status=? WHERE manifest_id=? AND purl=?",
            (status, pkg_row["manifest_id"], pkg_row["purl"]),
        )
        vo_raw = pkg_row["version_options"]
        if vo_raw:
            vo = json.loads(vo_raw)
            touched = False
            for cand in vo.get("candidates", []):
                card = cand.get("card")
                if card:
                    apply_installed_decisions_to_card(card, findings)
                    touched = True
            if touched:
                conn.execute(
                    "UPDATE packages SET version_options=? WHERE manifest_id=? AND purl=?",
                    (json.dumps(vo), pkg_row["manifest_id"], pkg_row["purl"]),
                )


def _parse_data(raw: str) -> dict:
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        print(f"Error: invalid JSON in --data: {exc}", file=sys.stderr)
        sys.exit(1)
    if not isinstance(data, dict):
        print("Error: --data must be a JSON object", file=sys.stderr)
        sys.exit(1)
    return data


def _priority(exploit: list, base_score: float) -> int:
    if "MANDATE" in exploit:
        return 0
    if "MALWARE" in exploit and "EXISTS" in exploit:
        return 0
    if "EXISTS" in exploit or base_score >= 9.0:
        return 1
    if base_score >= 7.0:
        return 2
    return 3


def _develop_only(scenarios: object) -> bool:
    return scenarios == ["develop"]


def _vulnerability_priority(exploit: list, base_score: float, scenarios: object) -> int:
    priority = _priority(exploit, base_score)
    if _develop_only(scenarios):
        return max(priority, DEVELOP_ONLY_PRIORITY_FLOOR)
    return priority


_SCRIPTS_DIR    = Path(__file__).parent
_REPO_ROOT      = _SCRIPTS_DIR.parent.parent.parent
_INTERPRET_DIR  = _REPO_ROOT / "plugins" / "rl-protect-interpret" / "skills" / "rl-protect-interpret" / "scripts"

COMPANION_SCRIPTS: dict[str, Path] = {
    "plan":                  _SCRIPTS_DIR  / "plan.py",

    "lookup_policy":         _SCRIPTS_DIR  / "lookup-policy.py",
    "validator":             _SCRIPTS_DIR  / "validator.py",
    "find_malicious_files":  _SCRIPTS_DIR  / "find-malicious-files.py",
    "make_report":           _SCRIPTS_DIR  / "make-report.py",
    "apply_action":          _SCRIPTS_DIR  / "apply-action.py",
    "edit_profile":          _SCRIPTS_DIR  / "edit-profile.py",
    "find_manifests":        _SCRIPTS_DIR  / "find-manifests.py",
    "explore_versions":      _SCRIPTS_DIR  / "explore-versions.py",
    "taint_check":           _SCRIPTS_DIR  / "taint-check.py",
    "export_vex":            _SCRIPTS_DIR  / "export-vex.py",
    "summarize":             _INTERPRET_DIR / "summarize.py",
    "interpret":             _INTERPRET_DIR / "interpret.py",
    "deptree":               _INTERPRET_DIR / "deptree.py",
    "diff_behavior":         _INTERPRET_DIR / "diff-behavior.py",
}

_CATALOGUE_PATH = Path(__file__).parent.parent / "data" / "rl-scanner-metadata" / "catalogue.json"


def _build_code_ranges() -> list[tuple[str, int, int, str]]:
    """Parse catalogue.json → sorted list of (prefix, id_first, id_last, category)."""
    try:
        catalogue = json.loads(_CATALOGUE_PATH.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return []
    entries = []
    for issue in catalogue.get("ui-display", {}).get("issues", []):
        category = issue.get("category", "")
        prefix = issue.get("enumeration", {}).get("prefix", "")
        for r in issue.get("enumeration", {}).get("ranges", []):
            entries.append((prefix, int(r["id-first"]), int(r["id-last"]), category))
    return sorted(entries, key=lambda x: (x[0], x[1]))


_CODE_RANGES: list[tuple[str, int, int, str]] = _build_code_ranges()


VIOLATION_PRIORITY: dict[str, int] = {
    "threats":      0,
    "integrity":    0,
    "secrets":      1,
    "licenses":     1,
    "signatures":   1,
    "hardening":    2,
    "containers":   2,
    "hunting":      3,
    "diff-hunting": 3,
}


def _violation_type(code: str) -> str:
    """Map a policy code (e.g. SQ14125, TH17101) to its catalogue category name."""
    i = 0
    while i < len(code) and code[i].isalpha():
        i += 1
    prefix = code[:i]
    try:
        num = int(code[i:])
    except ValueError:
        return "indicator"
    for p, first, last, category in _CODE_RANGES:
        if p == prefix and first <= num <= last:
            return category
    return "indicator"


def _load_code_risk_tiers() -> "dict[str, str]":
    """Map policy code -> catalogue assessment.status (its inherent risk tier:
    fail/warning/pass). Read from the per-category metadata JSONs. Codes with no
    assessment.status are omitted, so a missing lookup means 'no risk tier'.

    Snapshotted into each finding at create time — a report is a point-in-time
    record, so later catalogue edits intentionally do not change an existing plan.
    """
    tiers: "dict[str, str]" = {}
    data_dir = _CATALOGUE_PATH.parent
    try:
        for path in data_dir.glob("*.json"):
            if path.stem == "catalogue":
                continue
            with path.open(encoding="utf-8") as f:
                for code, entry in json.load(f).items():
                    status = (entry.get("assessment") or {}).get("status")
                    if status is not None:
                        tiers[code] = status
    except Exception:
        pass
    return tiers


_CODE_RISK_TIERS: "dict[str, str]" = _load_code_risk_tiers()


def _code_risk_tier(code: str) -> "str | None":
    """Inherent risk tier (catalogue assessment.status) for a policy code, or None."""
    return _CODE_RISK_TIERS.get(code)


def _detect_manifest(directory: Path) -> str:
    for name in MANIFEST_CANDIDATES:
        if (directory / name).exists():
            return name
    return "unknown"



def _pkg_name_from_purl(purl: str) -> "str | None":
    """pkg:pypi/requests@2.33.1?... → 'requests'; bare name → itself."""
    if "/" not in purl:
        return purl or None
    tail = purl.split("/")[-1]
    name = tail.split("@")[0].split("?")[0]
    return name or None


def _advisory_pkg_name(purl: str) -> "str | None":
    ecosystem, name, _version = _parse_purl(purl)
    name = urllib.parse.unquote(name)
    if ecosystem != "maven":
        return name or None
    group, _, artifact = name.rpartition("/")
    return f"{group}:{artifact}" if group and artifact else None


def _advisory_name_key(ecosystem: str, name: str) -> str:
    key = (name or "").strip().lower()
    if ecosystem == "pypi":
        return re.sub(r"[-_.]+", "-", key)
    return key


_ADVISORY_ECOSYSTEMS = {
    "pypi":  {"pypi", "pip"},
    "npm":   {"npm"},
    "gem":   {"rubygems"},
    "maven": {"maven"},
    "nuget": {"nuget"},
}


def _advisory_names_package(package: dict, pkg_name: "str | None", ecosystem: str) -> bool:
    if not pkg_name or not isinstance(package, dict):
        return False
    ecosystem = (ecosystem or "").lower()
    spellings = _ADVISORY_ECOSYSTEMS.get(ecosystem, {ecosystem} if ecosystem else None)
    if spellings and (package.get("ecosystem") or "").lower() not in spellings:
        return False
    return _advisory_name_key(ecosystem, package.get("name")) == _advisory_name_key(ecosystem, pkg_name)


def _ecosystem_from_purl(purl: str) -> str:
    """pkg:pypi/... → 'pypi'; pkg:npm/... → 'npm'."""
    if ":" not in purl:
        return "unknown"
    return purl.split(":")[1].split("/")[0]


# ---------------------------------------------------------------------------
# External API fetching for triage-lookup
# ---------------------------------------------------------------------------

_RETRY_ON = {429, 503}
_NVD_API_HOST = "services.nvd.nist.gov"
_MAX_RETRIES = 3
_BACKOFF_BASE = 1.5


_GITHUB_TOKEN_UNSET = object()
_github_token_cache: object = _GITHUB_TOKEN_UNSET


def _github_token() -> "str | None":
    """GITHUB_TOKEN, GH_TOKEN, or the GitHub CLI's own login (LOCAL PATCH)."""
    global _github_token_cache
    if _github_token_cache is _GITHUB_TOKEN_UNSET:
        token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
        if not token:
            try:
                import subprocess
                done = subprocess.run(["gh", "auth", "token", "--hostname", "github.com"], capture_output=True, text=True,
                                      stdin=subprocess.DEVNULL, timeout=5)
                token = done.stdout.strip() if done.returncode == 0 else None
            except (OSError, subprocess.SubprocessError):
                token = None
        _github_token_cache = token or None
    return _github_token_cache  # type: ignore[return-value]


def _http_get(url: str, extra_headers: "dict | None" = None) -> "tuple[dict | list | None, str | None]":
    """GET url with exponential backoff on 429/503.

    Returns (parsed_json, None) on success or (None, error_str) on failure.
    Retries up to _MAX_RETRIES times on transient errors, honouring
    Retry-After headers when present.
    """
    headers = {
        "Accept": "application/vnd.github+json, application/json",
        "User-Agent": "rl-protect-plan/1.0",
    }
    host = urllib.parse.urlparse(url).hostname
    # LOCAL PATCH: an NVD request is never retried; each one takes its own slot of the shared budget.
    retry_on = frozenset() if host == _NVD_API_HOST else _RETRY_ON
    # SECURITY: the GitHub credential goes to GitHub only (LOCAL PATCH).
    if host == "api.github.com":
        token = _github_token()
        if token:
            headers["Authorization"] = f"Bearer {token}"
    if extra_headers:
        headers.update(extra_headers)

    delay = _BACKOFF_BASE
    for attempt in range(_MAX_RETRIES + 1):
        try:
            req = urllib.request.Request(url, headers=headers)
            with urllib.request.urlopen(req, timeout=15) as resp:
                return json.loads(resp.read().decode("utf-8")), None
        except urllib.error.HTTPError as exc:
            if exc.code in retry_on and attempt < _MAX_RETRIES:
                retry_after = exc.headers.get("Retry-After", "")
                # A Retry-After may lengthen the wait, never shorten it below the backoff (LOCAL PATCH).
                wait = delay + random.uniform(0.0, 0.5)
                try:
                    wait = max(wait, float(retry_after))
                except (ValueError, TypeError):
                    pass
                print(
                    f"  HTTP {exc.code} from {url[:70]} — "
                    f"retry {attempt + 1}/{_MAX_RETRIES} in {wait:.1f}s",
                    file=sys.stderr,
                )
                time.sleep(wait)
                delay = min(delay * 2, 30.0)
                continue
            return None, f"HTTP {exc.code}"
        except urllib.error.URLError:
            return None, "connection error"
        except TimeoutError:
            return None, "timeout"
        except Exception:
            return None, "error"

    # Unreachable; must not reference exc, which is unbound after the except block
    return None, "HTTP error (max retries exceeded)"


# LOCAL PATCH: every triage-lookup process of a project shares one NVD budget, its 429 pause and a day-long answer cache; nothing here may fail a lookup.

_NVD_WINDOW_SECONDS = 30.0
_NVD_LIMIT_ANONYMOUS = 5
_NVD_LIMIT_WITH_KEY = 50
_NVD_MAX_WAIT_SECONDS = 45.0
_ADVISORY_CACHE_TTL_SECONDS = 24 * 3600
_STATE_LOCK_TIMEOUT_SECONDS = 30.0
_CLOCK_SLACK_SECONDS = 1.0
_NVD_SKIPPED_ANONYMOUS = "skipped: NVD rate limit (set NVD_API_KEY for 50 requests per 30 s)"
_NVD_SKIPPED_WITH_KEY = "skipped: NVD rate limit (50 requests per 30 s with NVD_API_KEY)"
_NVD_SKIPPED_UNUSABLE = "skipped: the shared NVD request budget could not be read or locked"
_NVD_SKIPPED_OPT_IN = "skipped: NVD is opt-in; set NVD_API_KEY to include it"


def _scored_cvss(cvss) -> "dict | None":
    """A source's cvss with a score, or None. A vector-only entry (OSV) gets its 3.x base score
    computed from the vector; one we can't score (4.0, 2.0, malformed) is not usable as a score."""
    if not isinstance(cvss, dict):
        return None
    if cvss.get("score") is not None:
        return cvss
    computed = cvss_calc.base_score(cvss_calc.parse_vector(cvss.get("vector")))
    return {**cvss, "score": computed} if computed is not None else None


def _advisory_state_dir(plan_path: Path) -> Path:
    """<project>/.rl-protect/cache/advisories for a plan at <project>/.rl-protect/plan/*.db."""
    plan_dir = plan_path.resolve().parent
    root = plan_dir.parent if plan_dir.name == "plan" else plan_dir
    return root / "cache" / "advisories"


def _lock_first_byte(handle) -> None:
    handle.seek(0)
    if os.name == "nt":
        import msvcrt
        msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
    else:
        import fcntl
        fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)


def _unlock_first_byte(handle) -> None:
    handle.seek(0)
    if os.name == "nt":
        import msvcrt
        msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
    else:
        import fcntl
        fcntl.flock(handle.fileno(), fcntl.LOCK_UN)


class _StateLock:
    """A cross-process OS file lock; the OS releases it when its holder exits or dies."""

    def __init__(self, directory: Path):
        self.path = directory / "nvd-requests.lock"
        self.handle = None

    def __enter__(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        handle = open(self.path, "a+b")
        deadline = time.monotonic() + _STATE_LOCK_TIMEOUT_SECONDS
        while True:
            try:
                _lock_first_byte(handle)
                self.handle = handle
                return self
            except OSError:
                if time.monotonic() > deadline:
                    handle.close()
                    raise TimeoutError("advisory request lock is held")
            time.sleep(0.05)

    def __exit__(self, *exc):
        try:
            _unlock_first_byte(self.handle)
        except OSError:
            pass  # closing the handle below releases the lock anyway
        finally:
            self.handle.close()
        return False


def _load_state_json(path: Path, default):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return default


def _store_state_json(path: Path, value) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f"{path.name}.{os.getpid()}.{random.getrandbits(32):08x}.tmp")
    try:
        temporary.write_text(json.dumps(value), encoding="utf-8")
        os.replace(temporary, path)
    except OSError:
        temporary.unlink(missing_ok=True)
        raise


def _nvd_state(state_file: Path, now: float) -> "tuple[list, float]":
    """The requests sent in the current window and the pause; stamps from a clock moved backwards are dropped."""
    state = _load_state_json(state_file, {})
    if not isinstance(state, dict):
        state = {}
    sent = [stamp for stamp in state.get("sent", [])
            if isinstance(stamp, (int, float)) and 0 <= now - stamp < _NVD_WINDOW_SECONDS
            or isinstance(stamp, (int, float)) and now < stamp <= now + _CLOCK_SLACK_SECONDS]
    try:
        paused_until = float(state.get("paused_until") or 0)
    except (TypeError, ValueError):
        paused_until = 0.0
    if paused_until > now + _NVD_WINDOW_SECONDS + _CLOCK_SLACK_SECONDS:
        paused_until = 0.0
    return sent, paused_until


def _nvd_slot(state_dir: Path, keyed: bool, max_wait: float = _NVD_MAX_WAIT_SECONDS) -> "str | None":
    """None once a request may be sent (and is counted); otherwise the reason NVD is skipped."""
    limit = _NVD_LIMIT_WITH_KEY if keyed else _NVD_LIMIT_ANONYMOUS
    state_file = state_dir / "nvd-requests.json"
    started = time.monotonic()
    while True:
        try:
            with _StateLock(state_dir):
                now = time.time()
                sent, paused_until = _nvd_state(state_file, now)
                if now >= paused_until and len(sent) < limit:
                    sent.append(now)
                    _store_state_json(state_file, {"sent": sent, "paused_until": paused_until})
                    return None
                wait = max(paused_until - now, (min(sent) + _NVD_WINDOW_SECONDS - now) if len(sent) >= limit else 0.0)
        except (TimeoutError, OSError):
            return _NVD_SKIPPED_UNUSABLE
        wait = max(wait, 0.05)
        if time.monotonic() - started + wait > max_wait:
            return _NVD_SKIPPED_WITH_KEY if keyed else _NVD_SKIPPED_ANONYMOUS
        time.sleep(wait)


def _pause_nvd(state_dir: Path) -> None:
    """NVD refused a request: no process sends another until the window has passed."""
    try:
        with _StateLock(state_dir):
            state_file = state_dir / "nvd-requests.json"
            now = time.time()
            sent, paused_until = _nvd_state(state_file, now)
            _store_state_json(state_file, {"sent": sent, "paused_until": max(paused_until, now + _NVD_WINDOW_SECONDS)})
    except (TimeoutError, OSError):
        pass  # an unrecorded pause only lets the next lookup try NVD and be refused


def _nvd_get(state_dir: Path, url: str, headers: "dict | None") -> "tuple[dict | list | None, str | None]":
    skipped = _nvd_slot(state_dir, keyed=bool(headers))
    if skipped:
        return None, skipped
    data, err = _http_get(url, headers)
    if err == "HTTP 429":
        _pause_nvd(state_dir)
    return data, err


def _is_empty_advisory_answer(data) -> bool:
    """A 200 that says "no record yet"; never cached, so a record published later the same day is seen."""
    if data in ([], {}, None):
        return True
    if isinstance(data, dict):
        for field in ("vulnerabilities", "data"):
            if field in data and not data[field]:
                return True
    return False


def _cache_entry_age(entry, url: str) -> "float | None":
    if not isinstance(entry, dict) or entry.get("url") != url:
        return None
    try:
        return time.time() - float(entry.get("at") or 0)
    except (TypeError, ValueError):
        return None


def _cached_get(state_dir: Path, url: str, fetch) -> "tuple[dict | list | None, str | None]":
    """A day-long cache keyed by URL only, never by credential; failures and empty answers are not cached."""
    import hashlib
    entry_path = state_dir / "responses" / (hashlib.sha256(url.encode("utf-8")).hexdigest()[:40] + ".json")
    entry = _load_state_json(entry_path, None)
    age = _cache_entry_age(entry, url)
    if age is not None and 0 <= age < _ADVISORY_CACHE_TTL_SECONDS:
        return entry.get("data"), None
    data, err = fetch()
    if err is None and not _is_empty_advisory_answer(data):
        try:
            _store_state_json(entry_path, {"url": url, "at": time.time(), "data": data})
        except OSError:
            pass  # an answer that cannot be cached is still returned
    return data, err


_NVD_TAG_MAP = {
    "Exploit":         "exploit",
    "Patch":           "patch",
    "Vendor Advisory": "vendor_advisory",
    "Mitigation":      "mitigation",
    "Release Notes":   "patch",
}
_OSV_TYPE_MAP = {
    "FIX":      "patch",
    "GIT":      "patch",
    "ADVISORY": "vendor_advisory",
    "EVIDENCE": "exploit",
    "ARTICLE":  "article",
}

_URL_HEURISTICS: list[tuple[str, str]] = [
    ("exploit-db.com/",                 "exploit"),
    ("packetstormsecurity.com/",        "exploit"),
    ("vulhub.org/",                     "exploit"),
    ("seclists.org/fulldisclosure/",    "article"),
    ("/commit/",                        "patch"),
    ("/pull/",                          "patch"),
    ("git.kernel.org/",                 "patch"),
    ("access.redhat.com/errata/",       "vendor_advisory"),
    ("access.redhat.com/security/",     "vendor_advisory"),
    ("ubuntu.com/security/",            "vendor_advisory"),
    ("ubuntu.com/usn/",                 "vendor_advisory"),
    ("security-tracker.debian.org/",    "vendor_advisory"),
    ("msrc.microsoft.com/",             "vendor_advisory"),
    ("security.apple.com/",             "vendor_advisory"),
    ("security.netapp.com/advisory/",   "vendor_advisory"),
    ("cisa.gov/",                       "vendor_advisory"),
]


def _nvd_ref_type(tags: list) -> str:
    for tag in tags:
        t = _NVD_TAG_MAP.get(tag)
        if t:
            return t
    return "other"


def _osv_ref_type(osv_type: str) -> str:
    return _OSV_TYPE_MAP.get(osv_type, "other")


def _classify_ref_by_url(url: str) -> str:
    """URL-based fallback classifier. Applied when source tags/types yield 'other'."""
    url_lower = url.lower()
    for pattern, rtype in _URL_HEURISTICS:
        if pattern in url_lower:
            return rtype
    return "other"


def _empty_source(name: str, url: "str | None") -> dict:
    return {"name": name, "url": url, "advisory_id": None, "cvss": None,
            "epss": None, "severity": None, "affected_range": None, "fix_version": None,
            "error": None, "references": []}


def _extract_nvd(data: "dict | None", cve_id: str) -> dict:
    src = _empty_source("nvd", f"https://nvd.nist.gov/vuln/detail/{cve_id}")
    if not isinstance(data, dict):
        return src
    vulns = data.get("vulnerabilities") or []
    if not vulns:
        return src
    cve = vulns[0].get("cve", {})
    metrics = cve.get("metrics", {})
    # NVD lists its own score as type "Primary" and a CNA's (often GitHub's) as "Secondary".
    # Prefer NVD's own across EVERY version before any CNA score, so the source stays
    # independent; within a type prefer 3.x (what the scan and the environmental re-score use)
    # over 4.0, then 2.0.
    order = [("cvssMetricV31", 3), ("cvssMetricV30", 3), ("cvssMetricV40", 4), ("cvssMetricV2", 2)]
    for want_primary in (True, False):
        for key, ver in order:
            for entry in metrics.get(key, []):
                if (entry.get("type") == "Primary") != want_primary:
                    continue
                d = entry.get("cvssData", {})
                score = d.get("baseScore")
                if score is not None:
                    sev = (d.get("baseSeverity") or entry.get("baseSeverity") or "").lower()
                    src["cvss"] = {"version": ver, "score": float(score), "vector": d.get("vectorString")}
                    src["severity"] = sev if sev in ("critical", "high", "medium", "low") else None
                    break
            if src["cvss"]:
                break
        if src["cvss"]:
            break
    for ref in cve.get("references") or []:
        url = ref.get("url")
        if url:
            rtype = _nvd_ref_type(ref.get("tags") or [])
            if rtype == "other":
                rtype = _classify_ref_by_url(url)
            src["references"].append({"url": url, "type": rtype})
    return src


def _compare_versions(left: str, right: str, ecosystem: str) -> "int | None":
    mr = _make_report_module()
    if mr is None:
        return None
    left_key, right_key = mr._version_sort_key(left, ecosystem), mr._version_sort_key(right, ecosystem)
    if left_key == (0,) or right_key == (0,):
        return None
    if ecosystem == "maven":
        left_key, right_key = left_key[:-1], right_key[:-1]
    return (left_key > right_key) - (left_key < right_key)


_RANGE_CLAUSE = re.compile(r"^\s*(>=|<=|>|<|=)?\s*(\S+)\s*$")
_RANGE_TESTS = {
    ">=": lambda comparison: comparison >= 0,
    ">":  lambda comparison: comparison > 0,
    "<=": lambda comparison: comparison <= 0,
    "<":  lambda comparison: comparison < 0,
    "=":  lambda comparison: comparison == 0,
}


def _range_holds(range_text: "str | None", version: str, ecosystem: str) -> "bool | None":
    for clause in str(range_text or "").split(","):
        match = _RANGE_CLAUSE.match(clause)
        if not match:
            return None
        comparison = _compare_versions(version, match.group(2), ecosystem)
        if comparison is None:
            return None
        if not _RANGE_TESTS[match.group(1) or "="](comparison):
            return False
    return True


_OSV_RANGE_CLOSERS = (("fixed", "<", True), ("last_affected", "<=", False), ("limit", "<", False))


def _osv_intervals(aff: dict) -> "list[tuple[str | None, str | None]]":
    intervals = []
    for rng in aff.get("ranges") or []:
        if rng.get("type") not in ("SEMVER", "ECOSYSTEM"):
            continue
        start, open_interval = None, False
        for event in rng.get("events") or []:
            if "introduced" in event:
                start = None if event["introduced"] == "0" else event["introduced"]
                open_interval = True
                continue
            closer = next((c for c in _OSV_RANGE_CLOSERS if c[0] in event), None)
            if not open_interval or closer is None:
                continue
            key, operator, fixes = closer
            bound = f"{operator} {event[key]}"
            intervals.append((f">= {start}, {bound}" if start else bound, event[key] if fixes else None))
            open_interval = False
        if open_interval:
            intervals.append((f">= {start}" if start else None, None))
    return intervals


def _interval_verdict(range_text: "str | None", installed: str, ecosystem: str) -> "bool | None":
    return True if range_text is None else _range_holds(range_text, installed, ecosystem)


def _pick_holding(items: list, range_of, installed: "str | None", ecosystem: str, fallback):
    if installed is not None:
        verdicts = [(item, _interval_verdict(range_of(item), installed, ecosystem)) for item in items]
        held = next((item for item, verdict in verdicts if verdict), None)
        if held is not None or not any(verdict is None for _item, verdict in verdicts):
            return held
    return fallback(items)


def _parse_osv_ranges(affected: list, pkg_name: "str | None", ecosystem: str = "",
                      installed: "str | None" = None) -> "tuple[str|None, str|None]":
    """Return (affected_range, fix_version) of the named entry's interval holding `installed`."""
    candidates = [a for a in affected if _advisory_names_package(a.get("package"), pkg_name, ecosystem)]
    intervals = [interval for aff in candidates for interval in _osv_intervals(aff)]
    picked = _pick_holding(intervals, lambda interval: interval[0], installed, ecosystem,
                           lambda items: next((interval for interval in items if interval[1]), None))
    return picked or (None, None)


def _parse_purl(purl: str) -> "tuple[str, str, str | None]":
    """(ecosystem, name, version|None) from a purl; handles npm scopes and ?qualifiers."""
    p = (purl or "").split("?", 1)[0]
    if p.startswith("pkg:"):
        p = p[4:]
    eco, _, rest = p.partition("/")
    at = rest.rfind("@")
    if at <= 0 or at < rest.rfind("/"):
        return eco.lower(), rest, None
    return eco.lower(), rest[:at], rest[at + 1:] or None


def _extract_osv(data: "dict | None", cve_id: str, pkg_name: "str | None", ecosystem: str = "",
                 installed: "str | None" = None) -> dict:
    src = _empty_source("osv", f"https://osv.dev/vulnerability/{cve_id}")
    if not isinstance(data, dict) or data.get("code"):
        return src
    if cve_id.upper().startswith("GHSA-"):
        src["advisory_id"] = cve_id
    else:
        src["advisory_id"] = next((a for a in data.get("aliases", []) if a.startswith("GHSA-")), None)
    sev = (data.get("database_specific") or {}).get("severity", "").lower()
    src["severity"] = sev if sev in ("critical", "high", "medium", "low") else None
    # OSV publishes vectors only. Keep a 3.x vector over a 4.0 one when both are present: a 3.x
    # vector can be scored (_scored_cvss) and matches what the scan and re-score use.
    by_type = {}
    for sev_entry in data.get("severity") or []:
        if sev_entry.get("score"):
            by_type.setdefault(sev_entry.get("type", ""), sev_entry["score"])
    for sev_type, ver in (("CVSS_V3", 3), ("CVSS_V4", 4), ("CVSS_V2", 2)):
        if sev_type in by_type:
            src["cvss"] = {"version": ver, "score": None, "vector": by_type[sev_type]}
            break
    src["affected_range"], src["fix_version"] = _parse_osv_ranges(data.get("affected") or [], pkg_name, ecosystem, installed)
    if not src["fix_version"]:
        git_commits: list[str] = []
        for aff in data.get("affected") or []:
            if aff.get("package") and not _advisory_names_package(aff.get("package"), pkg_name, ecosystem):
                continue
            for rng in aff.get("ranges") or []:
                if rng.get("type") == "GIT":
                    for ev in rng.get("events") or []:
                        if "fixed" in ev:
                            git_commits.append(ev["fixed"])
        if git_commits:
            src["git_fix_commits"] = list(dict.fromkeys(git_commits))
    for ref in data.get("references") or []:
        url = ref.get("url") if isinstance(ref, dict) else str(ref)
        rtype = _osv_ref_type(ref.get("type", "") if isinstance(ref, dict) else "")
        if rtype == "other" and url:
            rtype = _classify_ref_by_url(url)
        if url:
            src["references"].append({"url": url, "type": rtype})
    return src


def _follow_osv_ghsa_aliases(src: dict, data: dict, pkg_name: "str | None", fetch, ecosystem: str = "",
                             installed: "str | None" = None) -> None:
    aliases = [a for a in data.get("aliases") or []
               if isinstance(a, str) and re.fullmatch(r"GHSA(?:-[0-9a-z]{4}){3}", a, re.I)]
    for alias in aliases[:3]:
        alias_data, _err = fetch(f"https://api.osv.dev/v1/vulns/{alias}")
        if not isinstance(alias_data, dict) or alias_data.get("code"):
            continue
        affected_range, fix_version = _parse_osv_ranges(alias_data.get("affected") or [], pkg_name, ecosystem, installed)
        if fix_version:
            src["affected_range"], src["fix_version"] = affected_range, fix_version
            return


def _gh_named_rows(vulns: list, pkg_name: "str | None", ecosystem: str) -> list:
    return [v for v in vulns if isinstance(v, dict) and _advisory_names_package(v.get("package"), pkg_name, ecosystem)]


def _gh_package_match(vulns: list, pkg_name: "str | None", ecosystem: str,
                      installed: "str | None" = None) -> "dict | None":
    return _pick_holding(_gh_named_rows(vulns, pkg_name, ecosystem), lambda row: row.get("vulnerable_version_range"),
                         installed, ecosystem, lambda rows: next(iter(rows), None))


def _extract_github(data: "list | dict | None", cve_id: str, pkg_name: "str | None", ecosystem: str = "",
                    installed: "str | None" = None) -> dict:
    src = _empty_source("github", None)
    if isinstance(data, dict):
        adv = data
    elif isinstance(data, list):
        advisories = [a for a in data if isinstance(a, dict)]
        adv = next((a for a in advisories if _gh_package_match(a.get("vulnerabilities") or [], pkg_name, ecosystem, installed)),
                   next((a for a in advisories if _gh_named_rows(a.get("vulnerabilities") or [], pkg_name, ecosystem)), None))
        if adv is None:
            return src
    else:
        return src
    ghsa = adv.get("ghsa_id")
    src["advisory_id"] = ghsa
    src["url"] = f"https://github.com/advisories/{ghsa}" if ghsa else None
    sev = (adv.get("severity") or "").lower()
    src["severity"] = sev if sev in ("critical", "high", "medium", "low") else None
    cvss_raw = adv.get("cvss") or {}
    if cvss_raw.get("score") is not None:
        vector = cvss_raw.get("vector_string")
        version = 3
        if vector and vector.startswith("CVSS:"):
            try:
                version = int(float(vector.split("/")[0][len("CVSS:"):]))
            except (ValueError, IndexError):
                version = 3
        src["cvss"] = {"version": version, "score": float(cvss_raw["score"]), "vector": vector}
    vulns = adv.get("vulnerabilities") or []
    match = _gh_package_match(vulns, pkg_name, ecosystem, installed)
    if match:
        src["affected_range"] = match.get("vulnerable_version_range")
        src["fix_version"] = match.get("first_patched_version") or None
    for ref in adv.get("references") or []:
        if isinstance(ref, str):
            url = ref
        elif isinstance(ref, dict):
            url = ref.get("url")
        else:
            url = None
        if url:
            src["references"].append({"url": url, "type": _classify_ref_by_url(url)})
    return src


def _extract_epss(data: "dict | None", cve_id: str) -> "tuple[float|None, float|None]":
    """Return (score, percentile) as 0-1 floats, or (None, None)."""
    if not isinstance(data, dict):
        return None, None
    for entry in data.get("data", []):
        if (entry.get("cve") or "").upper() == cve_id.upper():
            score = entry.get("epss")
            pct   = entry.get("percentile")
            return (
                round(float(score), 6) if score is not None else None,
                round(float(pct), 5)   if pct   is not None else None,
            )
    return None, None


# ---------------------------------------------------------------------------
# triage-lookup
# ---------------------------------------------------------------------------

def _installed_version(purl: str) -> "str | None":
    return urllib.parse.unquote(_parse_purl(purl)[2] or "") or None


def _source_answered(error: "str | None") -> bool:
    return error is None or error == "HTTP 404"


def _apply_derived_fix(triage: dict, sources: tuple, answered: bool) -> None:
    fixing = next((s for s in sources if s.get("fix_version")), None)
    ranging = fixing if fixing and fixing.get("affected_range") else next((s for s in sources if s.get("affected_range")), None)
    for key, source in (("fix_version", fixing), ("affected_range", ranging)):
        if source:
            triage[key] = source[key]
        elif answered:
            triage.pop(key, None)


_PLAIN_VERSION = re.compile(r"^v?\d+(?:\.\d+)*(?:[-.]?[0-9A-Za-z]+(?:[.-][0-9A-Za-z]+)*)?(?:\+[0-9A-Za-z.-]+)?$")
_COMMIT_HASH = re.compile(r"^[0-9a-f]{7,40}$")


def _is_plain_version(value: object) -> bool:
    return isinstance(value, str) and bool(_PLAIN_VERSION.match(value)) and not _COMMIT_HASH.match(value)


def _drop_unreachable_fix(triage: dict, purl: str) -> None:
    installed = _installed_version(purl)
    if not _is_plain_version(installed):
        return
    ecosystem = _ecosystem_from_purl(purl).lower()
    fix = triage.get("fix_version")
    comparison = _compare_versions(fix, installed, ecosystem) if _is_plain_version(fix) else None
    if comparison is not None and comparison <= 0:
        print(f"Dropped fix_version {fix}: it is not newer than the installed {installed}.", file=sys.stderr)
        triage.pop("fix_version")
    if isinstance(triage.get("affected_range"), str) and _range_holds(triage["affected_range"], installed, ecosystem) is False:
        print(f"Dropped affected_range {triage['affected_range']}: it does not hold the installed {installed}.", file=sys.stderr)
        triage.pop("affected_range")


def cmd_triage_lookup(args) -> int:
    db_path  = Path(args.plan)
    conn     = _open_db(db_path)
    cve_id   = args.cve
    row      = _get_finding_row(conn, args.manifest, args.purl, cve_id)
    pkg_name  = _advisory_pkg_name(row["purl"])
    ecosystem = _ecosystem_from_purl(row["purl"]).lower()
    installed = _installed_version(row["purl"])
    is_ghsa  = cve_id.upper().startswith("GHSA-")

    nvd_url = f"https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={cve_id}"
    nvd_api_key = os.environ.get("NVD_API_KEY")
    nvd_headers = {"apiKey": nvd_api_key} if nvd_api_key else None
    # NVD is opt-in: without a key its 5-requests-per-30-s budget stalls whole triage runs, and
    # the scanner now supplies the CVSS vector. OSV + GitHub still give ranges, fixes and refs.
    use_nvd = bool(nvd_api_key) and not is_ghsa

    gh_url = (
        f"https://api.github.com/advisories/{cve_id}"
        if is_ghsa else
        f"https://api.github.com/advisories?cve_id={cve_id}"
    )

    if is_ghsa:
        fetch_sources = "GitHub Advisory / OSV"
    elif use_nvd:
        fetch_sources = "NVD / OSV / GitHub Advisory / FIRST EPSS"
    else:
        fetch_sources = "OSV / GitHub Advisory / FIRST EPSS (NVD skipped: set NVD_API_KEY to include it)"
    print(f"Fetching {cve_id} from {fetch_sources} ...", file=sys.stderr)

    state_dir = _advisory_state_dir(db_path)

    def cached(url, fetch=None):
        return _cached_get(state_dir, url, fetch or (lambda: _http_get(url)))

    with ThreadPoolExecutor(max_workers=4) as pool:
        osv_f  = pool.submit(cached, f"https://api.osv.dev/v1/vulns/{cve_id}")
        gh_f   = pool.submit(cached, gh_url)
        nvd_f  = pool.submit(cached, nvd_url, lambda: _nvd_get(state_dir, nvd_url, nvd_headers)) if use_nvd else None
        epss_f = None if is_ghsa else pool.submit(cached, f"https://api.first.org/data/v1/epss?cve={cve_id}")

    if nvd_f:
        nvd_data, nvd_err = nvd_f.result()
    else:
        nvd_data, nvd_err = None, ("not applicable for GHSA advisories" if is_ghsa else _NVD_SKIPPED_OPT_IN)
    osv_data,  osv_err  = osv_f.result()
    gh_data,   gh_err   = gh_f.result()
    epss_data, epss_err = epss_f.result() if epss_f else (None, None)
    epss_score, epss_pct = _extract_epss(epss_data, cve_id)

    nvd_src    = _extract_nvd(nvd_data, cve_id)
    osv_src    = _extract_osv(osv_data, cve_id, pkg_name, ecosystem, installed)
    if not osv_src["fix_version"] and isinstance(osv_data, dict) and not osv_data.get("code"):
        _follow_osv_ghsa_aliases(osv_src, osv_data, pkg_name, cached, ecosystem, installed)
    github_src = _extract_github(gh_data, cve_id, pkg_name, ecosystem=ecosystem, installed=installed)

    if nvd_err:  nvd_src["error"]    = nvd_err
    if osv_err:  osv_src["error"]    = osv_err
    if gh_err:   github_src["error"] = gh_err

    triage = json.loads(row["triage"]) if row["triage"] else {}
    triage["sources"] = [nvd_src, osv_src, github_src]

    # The first source with a SCORE wins. OSV publishes vectors only, so a 3.x vector gets its
    # score computed; a 4.0-only OSV entry stays unscored and is skipped, so it can never leave
    # `triage.cvss.score` empty while another source (or the scanner) has one.
    for src in (nvd_src, github_src, osv_src):
        cvss = _scored_cvss(src.get("cvss"))
        if cvss:
            # setdefault keeps an earlier lookup's score; an empty one (written by an older
            # version from a vector-only source) is replaced.
            if (triage.get("cvss") or {}).get("score") is None:
                triage["cvss"] = cvss
            break

    if epss_score is not None:
        triage["epss"] = {"score": epss_score, "percentile": epss_pct}

    _apply_derived_fix(triage, (github_src, osv_src), answered=_source_answered(osv_err) and _source_answered(gh_err))

    if "triaged_at" not in triage:
        triage["triaged_at"] = _now_iso()

    conn.execute(
        "UPDATE findings SET triage=? WHERE manifest_id=? AND purl=? AND id=?",
        (json.dumps(triage), args.manifest, row["purl"], cve_id),
    )
    conn.execute("UPDATE plan_meta SET value=? WHERE key='triaged_at'", (_now_iso(),))
    conn.commit()
    conn.close()

    cvss = triage.get("cvss") or {}
    epss = triage.get("epss") or {}
    # The scanner's own vector, PRINTED (never written into triage.cvss) when no lookup source
    # had one, so the triager always sees what the score is made of.
    scan_cvss = (json.loads(row["assessment"] or "{}").get("cvss") or {})
    vector, vector_from = cvss.get("vector"), ""
    if not vector and scan_cvss.get("vector"):
        vector, vector_from = scan_cvss["vector"], "  (from the rl-protect scan)"
    print(f"cve:            {cve_id}")
    print(f"purl:           {args.purl}")
    print(f"cvss_score:     {cvss.get('score')}")
    print(f"cvss_vector:    {vector}{vector_from}")
    if scan_cvss.get("vector_mismatch"):
        print("cvss_warning:   the scan's vector does not produce the scan's base score; trust neither blindly")
    print(f"epss_score:     {epss.get('score')}  (percentile {epss.get('percentile')})")
    print(f"affected_range: {triage.get('affected_range')}")
    print(f"fix_version:    {triage.get('fix_version')}")
    print(f"osv_advisory:   {osv_src.get('advisory_id')}")
    print(f"gh_advisory:    {github_src.get('advisory_id')}  severity={github_src.get('severity')}")
    git_commits = osv_src.get("git_fix_commits") or []
    if git_commits and not triage.get("fix_version"):
        short = "  ".join(c[:12] for c in git_commits)
        print(f"git_fix_commits: {short}  (upstream C library commits; no PyPI/npm version mapping available)")
    if nvd_err or osv_err or gh_err or epss_err:
        print(f"lookup_errors:  nvd={nvd_err}  osv={osv_err}  github={gh_err}  epss={epss_err}")

    all_refs: list[tuple[str, str, str]] = []
    for src_obj in (nvd_src, osv_src, github_src):
        for ref in src_obj.get("references") or []:
            all_refs.append((src_obj["name"], ref["url"], ref["type"]))
    seen_urls: set[str] = set()
    unique_refs: list[tuple[str, str, str]] = []
    for sname, url, rtype in all_refs:
        if url not in seen_urls:
            seen_urls.add(url)
            unique_refs.append((sname, url, rtype))
    _TYPE_PRIORITY = {"exploit": 0, "vendor_advisory": 1, "patch": 2, "mitigation": 3, "article": 4, "other": 5}
    unique_refs.sort(key=lambda x: _TYPE_PRIORITY.get(x[2], 5))
    has_notable = any(r[2] in ("exploit", "vendor_advisory", "patch", "mitigation") for r in unique_refs)
    printed_refs = 0
    for rtype in ("exploit", "vendor_advisory", "patch", "mitigation", "article", "other"):
        if rtype in ("article", "other") and has_notable:
            continue
        group = [(n, u) for n, u, t in unique_refs if t == rtype]
        if not group:
            continue
        print(f"references ({rtype}):")
        for sname, url in group[:5]:
            print(f"  [{sname}] {url}")
            printed_refs += 1
            if printed_refs >= 10:
                break
        if printed_refs >= 10:
            break

    print()
    print("Source data written. Now record verdict:")
    print(f"  python plan.py triage --plan {db_path} --manifest {args.manifest}")
    print(f"    --purl {args.purl!r} --cve {cve_id}")
    print("    --verdict <CONFIRMED|UPGRADED|DOWNGRADED|FIX_REVISED|FALSE_POSITIVE|NOT_CVE|CONFIRMED_MALWARE>")
    print("    --severity-adjustment <UPGRADED|DOWNGRADED|UNCHANGED>")
    print("    --notes <reasoning>")
    return 0


def _reach_is_component_fixed(reach: "dict | None") -> bool:
    """True for the strongest, graph-backed not_affected resolution: the vulnerable component version
    is not in the build (component_fixed). It is a graph FACT, not a heuristic — so a later
    import-reachability or re-triage pass must not silently downgrade it to a weaker not_affected
    reason (component_not_present) or back to in_triage. Guards `cmd_assess`/`cmd_assess_batch`."""
    r = reach or {}
    return r.get("state") == "not_affected" and r.get("justification") == "vulnerable_code_not_present"


_LOCK_BASENAMES: "set[str] | None" = None
_FIND_MANIFESTS_MODULE = None


def _find_manifests_module():
    """find-manifests.py loaded once by path (the single source of truth for lock files and their paired sources); None when the import fails."""
    global _FIND_MANIFESTS_MODULE
    if _FIND_MANIFESTS_MODULE is None:
        try:
            import importlib.util
            spec = importlib.util.spec_from_file_location(
                "_fm_for_provenance", str(COMPANION_SCRIPTS["find_manifests"]))
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            _FIND_MANIFESTS_MODULE = mod
        except Exception:
            _FIND_MANIFESTS_MODULE = False
    return _FIND_MANIFESTS_MODULE or None


_MAKE_REPORT_MODULE = None


def _make_report_module():
    global _MAKE_REPORT_MODULE
    if _MAKE_REPORT_MODULE is None:
        try:
            import importlib.util
            spec = importlib.util.spec_from_file_location("_mr_for_versions", str(COMPANION_SCRIPTS["make_report"]))
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            _MAKE_REPORT_MODULE = mod
        except Exception:
            _MAKE_REPORT_MODULE = False
    return _MAKE_REPORT_MODULE or None


def _lock_basenames() -> "set[str]":
    """The set of lock-file basenames the scanner parses, IMPORTED from find-manifests.py's
    `_LOCK_INDEX` (the single source of truth for scan-target selection) rather than re-listed here.
    Cached; falls back to an empty set if the import fails (fail-open -> nothing is forced to `lock`)."""
    global _LOCK_BASENAMES
    if _LOCK_BASENAMES is None:
        mod = _find_manifests_module()
        _LOCK_BASENAMES = set(mod._LOCK_INDEX.keys()) if mod else set()
    return _LOCK_BASENAMES


def _purl_package_name(purl: str) -> str:
    body = urllib.parse.unquote(str(purl or "").split("?")[0].split("#")[0])
    if body.startswith("pkg:"):
        body = body[4:]
    body = body.split("/", 1)[1] if "/" in body else body
    return body.rsplit("@", 1)[0] if body.rfind("@") > 0 else body


def _declared_names_from_report(path: "str | None") -> "set[str] | None":
    """The package names in a declared-only rl-protect report (the lock's source manifests scanned without transitives); None when absent, unreadable or empty - then the lock's own edges decide."""
    if not path:
        return None
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        packages = ((data.get("analysis") or {}).get("report") or {}).get("packages") or []
    except (OSError, ValueError, AttributeError):
        return None
    names = {_purl_package_name(str(pkg.get("purl") or "")) for pkg in packages if isinstance(pkg, dict)}
    names.discard("")
    return names or None


# ---------------------------------------------------------------------------
# scan target (artifact selection, rl-protect >= 1.1.0.0)
# ---------------------------------------------------------------------------

_TARGET_REQUIRED = ("python", "os", "arch")
_TARGET_FIELDS = ("python", "implementation", "abi", "os", "arch", "libc", "source", "evidence")
_TARGET_OS = ("linux", "macos", "windows")
_TARGET_ARCH = ("x86_64", "arm64", "x86")
_TARGET_LIBC = ("glibc", "musl", "none")
_TARGET_IMPL = ("cp", "pp", "jy", "ip", "py")
_TARGET_SOURCE = {"user", "detected", "fallback"}
TARGET_CHOICES = {"os": _TARGET_OS, "arch": _TARGET_ARCH, "libc": _TARGET_LIBC, "implementation": _TARGET_IMPL}
_TARGET_FROM = ("profile",)


def parse_target(raw, *, source: "str | None" = None) -> "dict | None":
    """Validate a scan-target object (dict or JSON text) -> normalized dict; None when empty.

    A HARD gate, never a warning: a partial target does not under-select, it selects the developer's
    own platform, so refusing is strictly safer than emitting one. Raises ValueError when invalid."""
    if raw in (None, "", {}, b""):
        return None
    try:
        target = json.loads(raw) if isinstance(raw, (str, bytes)) else dict(raw)
    except (json.JSONDecodeError, TypeError, ValueError) as exc:
        raise ValueError(f"not a JSON object ({exc})") from None
    if not isinstance(target, dict):
        raise ValueError("target must be a JSON object")
    unknown = sorted(set(target) - set(_TARGET_FIELDS))
    if unknown:
        hint = " (assemble the target from os/arch/libc)" if "platform" in unknown else ""
        raise ValueError(f"unknown field(s): {', '.join(unknown)}{hint}")
    missing = [f for f in _TARGET_REQUIRED if not target.get(f)]
    if missing:
        raise ValueError(f"missing required field(s): {', '.join(missing)} -- python, os and arch are "
                         "all required (a partial target silently selects the host platform)")

    out: dict = {"python": str(target["python"]).strip()}
    for key, allowed in (("os", _TARGET_OS), ("arch", _TARGET_ARCH), ("libc", _TARGET_LIBC),
                         ("implementation", _TARGET_IMPL)):
        value = target.get(key)
        if value in (None, ""):
            continue
        value = str(value).strip()
        base = value.split(":", 1)[0] if key in ("os", "libc") else value
        if base not in allowed:
            raise ValueError(f"{key}: {base!r} is not one of {', '.join(sorted(allowed))}")
        out[key] = value
    abi = target.get("abi")
    if abi:
        out["abi"] = [str(a).strip() for a in ([abi] if isinstance(abi, str) else list(abi)) if str(a).strip()]
    src = source or target.get("source")
    if src:
        if src not in _TARGET_SOURCE:
            raise ValueError(f"source: {src!r} is not one of {', '.join(sorted(_TARGET_SOURCE))}")
        out["source"] = src
    if target.get("evidence"):
        out["evidence"] = str(target["evidence"])
    return out


def target_flags(target: "dict | None") -> list:
    """rl-protect scan flags for a validated target; empty list when there is no target.

    The single place flags are assembled -- `explore-versions.py` imports this so a plan scan and an
    explorer scan can never drift onto different artifacts."""
    if not target:
        return []
    flags = [f"--target-python={target['python']}",
             f"--target-os={target['os']}",
             f"--target-arch={target['arch']}"]
    if target.get("implementation"):
        flags.append(f"--target-implementation={target['implementation']}")
    if target.get("libc"):
        flags.append(f"--target-libc={target['libc']}")
    flags += [f"--target-abi={a}" for a in target.get("abi") or []]
    return flags


def _recipe_of(conn) -> dict:
    row = conn.execute("SELECT value FROM plan_meta WHERE key='recipe'").fetchone()
    try:
        return json.loads(row[0]) if row and row[0] else {}
    except (json.JSONDecodeError, TypeError):
        return {}


def profile_target(profile) -> "dict | None":
    candidate = Path(str(profile or ""))
    if not profile or not candidate.is_file():
        return None
    try:
        document = json.loads(candidate.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    root = document.get("rl-profile") if isinstance(document, dict) else None
    configuration = root.get("configuration") if isinstance(root, dict) else None
    target = configuration.get("target") if isinstance(configuration, dict) else None
    if isinstance(target, dict) and any(value not in (None, "") for value in target.values()):
        return dict(target)
    return None


def _configured_target(recipe: dict) -> "dict | None":
    if recipe.get("targetFrom") == "profile":
        return {"targetFrom": "profile"}
    return recipe.get("target")


def _stamp_target_miss_db(conn, manifest_id: str, target: "dict | None") -> None:
    """Stamp `packages.target_miss` for one manifest's packages.

    Measured rule: an unsatisfiable target is NOT an error -- the scan succeeds (exit 0) and the purl
    comes back WITHOUT its `?artifact=` qualifier, silently describing the scanner's default artifact
    instead. So under a configured target, a bare PyPI purl IS the miss signal; the findings on that
    package describe a file the project may never install. Selection is PyPI-only, so other
    ecosystems are left NULL (not applicable), and with no target nothing is stamped at all
    (fail-open, exactly like the provenance stamp)."""
    if not target:
        return
    for row in conn.execute("SELECT purl FROM packages WHERE manifest_id=?", (manifest_id,)).fetchall():
        purl = row["purl"] or ""
        if not purl.startswith("pkg:pypi/"):
            continue
        conn.execute("UPDATE packages SET target_miss=? WHERE manifest_id=? AND purl=?",
                     (0 if "artifact=" in purl else 1, manifest_id, purl))


def _compute_provenance(packages: list, *, lock_sourced: bool, declared: "set[str] | None" = None) -> dict:
    """Return {purl -> {level, reason}} for ONE manifest's package set.

    A lock-sourced scan with `declared` = the package names rl-protect reports for its source
    manifests is decided by declaration: a declared entry is `lock` (editable there), any other `transitive`.
    Otherwise the plan's resolved graph decides, the same `build_reverse_deps` rule the report's
    dep-tree uses: the edges are registry METADATA, so they answer only the BINARY question "does
    anything in the scan claim this package?" and are never walked to name a fix-parent; a graph
    root is `lock` / `direct`, an entry with an inbound edge `transitive`, and a report with no
    graph at all is `unknown` (FAIL-OPEN so working flows never regress)."""
    reverse: "dict[str, list]" = {}
    graph_has_edges = False
    for p in packages:
        parent = (p.get("purl") or "").split("?")[0]
        for dep in (p.get("dependencies") or []):
            graph_has_edges = True
            reverse.setdefault(dep.split("?")[0], []).append(parent)
    out: dict = {}
    names = declared if (lock_sourced and declared) else None
    for p in packages:
        purl = p.get("purl") or ""
        base = purl.split("?")[0]
        if names is not None:
            if _purl_package_name(base) in names:
                out[purl] = {"level": "lock",
                             "reason": "lock-sourced scan: declared in the source manifest, editable there"}
            else:
                out[purl] = {"level": "transitive",
                             "reason": "lock-sourced scan: not declared in the source manifest; another package introduces it"}
        elif lock_sourced and graph_has_edges and reverse.get(base):
            out[purl] = {"level": "transitive",
                         "reason": "lock-sourced scan: another package in the lock lists it as a dependency; not declared in the source manifest"}
        elif lock_sourced:
            out[purl] = {"level": "lock",
                         "reason": "lock-sourced scan: a lock root, editable via its source manifest"}
        elif not graph_has_edges:
            out[purl] = {"level": "unknown",
                         "reason": "the scan report carries no dependency graph; actionability cannot be proven"}
        elif reverse.get(base):
            out[purl] = {"level": "transitive",
                         "reason": "another package in the scan lists it as a dependency; not declared in the selected manifest"}
        else:
            out[purl] = {"level": "direct",
                         "reason": "no package in the scan lists it as a dependency"}
    return out


def _lock_sourced_manifest(conn, manifest_id: str) -> bool:
    src_row = conn.execute("SELECT file, source FROM manifests WHERE id=?", (manifest_id,)).fetchone()
    if not src_row:
        return False
    return bool(src_row["source"]) or Path((src_row["file"] or "")).name in _lock_basenames()


def _stamp_provenance_db(conn, manifest_id: str, declared_report: "str | None" = None) -> None:
    """(Re)compute and store `packages.provenance` for every package in a manifest from the plan's own
    graph. Idempotent — called by `create` (fresh import) and `refresh-package` (a single-package
    re-scan can shift edges). Lock-sourced is KNOWN, not sniffed: the manifest's `source` column is set
    when the scan targeted a lock file (via `--source-manifest`); the fallback classifies the manifest
    `file` basename through the imported find-manifests lock table. `declared_report` is the caller's
    declared-only rl-protect report of the lock's source manifests; no manifest is ever read here."""
    lock_sourced = _lock_sourced_manifest(conn, manifest_id)
    declared = _declared_names_from_report(declared_report) if lock_sourced else None
    rows = [{"purl": r["purl"], "dependencies": json.loads(r["dependencies"] or "[]")}
            for r in conn.execute(
                "SELECT purl, dependencies FROM packages WHERE manifest_id=?", (manifest_id,))]
    prov = _compute_provenance(rows, lock_sourced=lock_sourced, declared=declared)
    for purl, pv in prov.items():
        conn.execute("UPDATE packages SET provenance=? WHERE manifest_id=? AND purl=?",
                     (json.dumps(pv), manifest_id, purl))


def _component_resolve_structural(db_path: Path, cve: str) -> dict:
    """Report-structural component-check (no OSV, no network): a **read-only remediation aid** that
    names the transitive dependency to PIN for a rolled-up CVE the host upgrade can't clear, using ONLY
    the plan's resolved graph (packages.dependencies) + which node carries the CVE (findings).

    It deliberately does NOT decide "the vulnerable version is already out of the build" -- that is
    rl-protect's call, not ours: the scanner marks an inactive rolled-up finding with the `TRIAGED`
    exploit flag (the finding's embedded dependency was updated to a fixed version) and the report
    already treats it as closed. A CVE the scanner keeps flagged on a host by dependency RANGE is a
    real finding; whether it is reachable is the triager's reachability call. Reconstructing an
    "is the dep clean in the build" verdict here would resolve findings rl-protect intentionally kept.

    Two recommendations:
      affected -- a LEAF carrier (a no-dependency node that carries the CVE, so an unambiguous native
                  owner: nothing can roll UP into a leaf) is a transitive dependency of a host. That
                  leaf is the dependency to pin -- the fix VERSION comes from the explorer, not here.
      unknown  -- no such distinct vulnerable dependency; trust the scanner attribution / reachability.
    """
    conn = _open_db(db_path)
    carriers = sorted({r["purl"].split("?")[0] for r in conn.execute(
        "SELECT purl FROM findings WHERE id=? AND type='vulnerability'", (cve,))})
    deps_of: "dict[str, list]" = {}
    for r in conn.execute("SELECT purl, dependencies FROM packages"):
        deps_of[r["purl"].split("?")[0]] = [d.split("?")[0]
                                            for d in json.loads(r["dependencies"] or "[]")]
    conn.close()

    result = {"cve": cve, "host_purl": None, "recommendation": "unknown", "reason": "",
              "carriers": carriers, "fix_targets": [], "graph_matches": []}
    if not carriers:
        result["reason"] = "CVE not present in the plan"
        return result

    def _subtree(root: str) -> set:
        seen: "set[str]" = set()
        stack = list(deps_of.get(root, []))
        while stack:
            n = stack.pop()
            if n in seen:
                continue
            seen.add(n)
            stack.extend(deps_of.get(n, []))
        return seen

    all_sub = set().union(*(_subtree(c) for c in carriers))
    leaf_owners = sorted(n for n in carriers if not deps_of.get(n) and n in all_sub)
    if leaf_owners:
        result["recommendation"] = "affected"
        result["fix_targets"]   = [{"purl": n} for n in leaf_owners]
        result["graph_matches"] = [{"purl": n, "name": _parse_purl(n)[1],
                                    "version": _parse_purl(n)[2], "status": "vulnerable"}
                                   for n in leaf_owners]
        result["reason"] = ("the affected dependency is present in the resolved graph at a vulnerable "
                            "version; pin/upgrade it (fix version resolved by the explorer)")
        return result

    result["reason"] = ("no distinct vulnerable dependency to pin -- trust the scanner attribution "
                        "(rl-protect's TRIAGED clears an embedded-dep-updated finding; otherwise the "
                        "triager's reachability decides)")
    return result


def cmd_component_check(args) -> int:
    """Read-only remediation aid (report-structural, no OSV, no stamping): for a rolled-up CVE the host
    upgrade can't clear, name the transitive dependency to PIN.

      - affected : `fix_targets` names the vulnerable leaf dependency to pin (the fix version comes from
                   the explorer's version_options). A *transitive* fix -- the host is not upgraded.
      - unknown  : no distinct vulnerable dependency -- trust the scanner attribution; let the triager's
                   reachability decide, and honour rl-protect's own TRIAGED clearance where present.

    It never stamps a finding: whether a rolled-up vuln is inactive is rl-protect's call (TRIAGED) or a
    reachability determination, not something to synthesise across hosts.
    """
    result = _component_resolve_structural(Path(args.plan), args.cve)
    result["host_purl"] = args.purl
    print(json.dumps(result, indent=2))
    return 0


def cmd_actionability(args) -> int:
    """Read-only actionability lookup (for the Electron preflight and any caller that needs to know
    whether a package's Fix/Upgrade is eligible). Returns the stored provenance level and an `eligible`
    flag; a transitive package is not directly editable so it is ineligible, everything else fails open
    (direct/lock editable; unknown -> the NO_CHANGES backstop decides). `found:false` doubles as the
    staleness signal — a queued action naming a package no longer in the plan."""
    conn = _open_db(Path(args.plan))
    want = args.purl.split("?")[0]
    rows = [r for r in conn.execute("SELECT manifest_id, purl, provenance FROM packages")
            if r["purl"].split("?")[0] == want
            and (not args.manifest or r["manifest_id"] == args.manifest)]
    conn.close()
    if not rows:
        print(json.dumps({"ok": True, "found": False, "purl": args.purl, "eligible": False,
                          "reason": "package not in the plan (stale or removed)"}))
        return 0
    def _lvl(r):
        return (json.loads(r["provenance"] or "null") or {}).get("level", "unknown")
    rows.sort(key=lambda r: (_lvl(r) == "transitive", r["manifest_id"]))
    r = rows[0]
    prov = json.loads(r["provenance"] or "null") or {"level": "unknown", "reason": "no provenance recorded"}
    level = prov.get("level", "unknown")
    print(json.dumps({"ok": True, "found": True, "purl": r["purl"], "manifest_id": r["manifest_id"],
                      "level": level, "reason": prov.get("reason", ""),
                      "eligible": level != "transitive"}))
    return 0


def cmd_set_target(args) -> int:
    """Set the plan's scan target explicitly (the durable user override)."""
    try:
        target = parse_target(args.target_json, source="user")
    except ValueError as exc:
        print(f"Error: --target-json: {exc}", file=sys.stderr)
        return 2
    if not target:
        print("Error: --target-json is empty", file=sys.stderr)
        return 2
    conn = _open_db(Path(args.plan))
    recipe = _recipe_of(conn)
    previous = recipe.get("target")
    recipe["target"] = target
    conn.execute("INSERT OR REPLACE INTO plan_meta VALUES ('recipe', ?)", (json.dumps(recipe),))
    conn.commit()
    conn.close()
    # No target_miss re-stamp here: the stored purls came from the previous target's scan
    print(json.dumps({"ok": True, "target": target, "changed": previous != target,
                      "note": ("target recorded; re-scan with --reset to re-import against it "
                               "(the stored findings still describe the previous target's artifacts)")
                      if previous != target else "target unchanged"}))
    return 0


def cmd_target_flags(args) -> int:
    """Print a scan target as rl-protect flags -- what an agent pastes into its scan command.

    Two inputs, one implementation (so flag assembly can never drift between them): `--plan` for a
    re-scan that must resolve the same artifacts the plan was built from, and `--target-json` for the
    FIRST scan of a run, which happens before any plan exists (the assessor pipes
    `find-manifests.py detect-target` straight in). Empty output when there is no target."""
    target_from = None
    if args.target_json:
        try:
            target = parse_target(args.target_json)
        except ValueError as exc:
            print(f"Error: --target-json: {exc}", file=sys.stderr)
            return 2
    elif args.plan:
        conn = _open_db(Path(args.plan))
        recipe = _recipe_of(conn)
        conn.close()
        target_from = recipe.get("targetFrom") if recipe.get("targetFrom") in _TARGET_FROM else None
        if profile_target(getattr(args, "profile", None)):
            target_from = "profile"
        target = None if target_from else recipe.get("target")
    else:
        print("Error: pass --plan or --target-json", file=sys.stderr)
        return 2
    flags = target_flags(target)
    if getattr(args, "json", False):
        print(json.dumps({"ok": True, "target": target, "flags": flags, "targetFrom": target_from}))
    else:
        print(" ".join(flags))
    return 0


# ---------------------------------------------------------------------------
# create helpers
# ---------------------------------------------------------------------------

AI_CODE_INTENT_KIND = "ai_code_intent"
_AI_CODE_INTENT_REJECT_REASON = "Package rejected by AI code review"


def _reported_list(value: object) -> list | None:
    return [item for item in value if isinstance(item, str)] if isinstance(value, list) else None


def _reported_text(value: object) -> str | None:
    return value if isinstance(value, str) and value else None


def _ai_code_intent_governance(verdict: str | None) -> list[dict]:
    if verdict != "REJECT":
        return []
    return [{"status": "blocked", "kind": AI_CODE_INTENT_KIND, "reason": _AI_CODE_INTENT_REJECT_REASON}]


def _governance_key(value: object) -> str:
    return re.sub(r"published \d+ day", "published # day", str(value or ""))


def _governance_entry_key(entry: dict) -> str:
    return _governance_key(entry.get("kind") or entry.get("reason"))


def _carry_governance_acceptance(previous: list, current: list) -> list:
    accepted = {_governance_entry_key(g): g["acceptance"] for g in previous
                if isinstance(g, dict) and g.get("acceptance")}
    for g in current:
        if g.get("status") == "blocked" and _governance_entry_key(g) in accepted:
            g["acceptance"] = accepted[_governance_entry_key(g)]
    return current


def _import_cvss(raw) -> dict:
    """The plan's assessment.cvss from a report's `cvss` object: {version, score, vector}, plus
    `vector_mismatch: True` when the vector's computed 3.x base score differs from the reported
    one by more than 0.1. Fail-open on every field: the report is external input, so a missing,
    malformed or non-numeric value never crashes `create`. The vector's own prefix wins over a
    disagreeing `version`; the reported score is kept as the displayed score either way."""
    raw = raw if isinstance(raw, dict) else {}
    try:
        reported = raw.get("baseScore")
        score = round(float(reported), 1) if reported is not None else None
    except (TypeError, ValueError):
        score = None
    if score is None:   # no usable reported score: use the vector's computed one, else 0.0
        score = cvss_calc.base_score(cvss_calc.parse_vector(raw.get("vector"))) or 0.0
    try:
        version = int(float(raw.get("version", 3)))
    except (TypeError, ValueError):
        version = 3
    parsed, mismatch = cvss_calc.check_base(raw.get("vector"), score)
    if parsed:
        version = cvss_calc.vector_major(parsed)
    out = {"version": version, "score": score, "vector": parsed["vector"] if parsed else None}
    if mismatch:
        out["vector_mismatch"] = True
    return out


def _build_packages(packages_raw: list, manifest_id: str) -> list:
    packages = []
    for pkg in packages_raw:
        purl = pkg.get("purl", "")
        pkg_analysis = pkg.get("analysis", {})
        recommendation = pkg_analysis.get("recommendation", "APPROVE")
        assessment_cats = pkg_analysis.get("assessment", {})
        policy_violations = pkg_analysis.get("policy", {}).get("violations", {})
        scenarios = _reported_list(pkg.get("scenarios"))

        findings: list = []

        for cve_id, cve_data in pkg_analysis.get("vulnerabilities", {}).items():
            cvss = _import_cvss(cve_data.get("cvss"))
            score = cvss["score"]
            exploit = cve_data.get("exploit", [])
            assessment = {
                "status": "fail",
                "cvss": cvss,
                "exploit": exploit,
                "reachability": {
                    "state": "in_triage",
                    "justification": None,
                    "detail": "",
                    "call_sites": [],
                    "confidence": "heuristic",
                    "taint_path": [],
                },
            }
            affects = _reported_list(cve_data.get("affects"))
            if affects is not None:
                assessment["affects"] = affects
            findings.append({
                "id": cve_id,
                "type": "vulnerability",
                "priority": _vulnerability_priority(exploit, score, scenarios),
                "label": cve_data.get("summary", ""),
                "assessment": assessment,
                "triage": None,
                "remediation": None,
                "investigation": None,
            })

        for code, viol in policy_violations.items():
            gate = viol.get("status")
            ftype = _violation_type(code)
            if ftype == "vulnerabilities":
                continue
            tier = _code_risk_tier(code)
            if gate not in ("fail", "warning") and tier is None:
                continue
            findings.append({
                "id": code,
                "type": ftype,
                "priority": VIOLATION_PRIORITY.get(ftype, 3),
                "label": viol.get("description", ""),
                "assessment": {
                    "status": gate,
                    "risk_tier": tier,
                    "cvss": None,
                    "exploit": [],
                    "reachability": None,
                },
                "triage": None,
                "remediation": None,
                "investigation": None,
            })

        classifications = [
            {"result": c.get("result", ""), "status": c.get("status", ""), "hashes": dict(c.get("hashes") or [])}
            for c in (pkg_analysis.get("classifications") or [])
            if c.get("status") in ("Malicious", "Suspicious")
        ]

        overrides = []
        for cat, cat_data in assessment_cats.items():
            ov = cat_data.get("override")
            if ov:
                audit = ov.get("audit") or {}
                overrides.append({
                    "type": "assessment",
                    "category": cat,
                    "to_status": ov.get("to_status"),
                    "author": audit.get("author"),
                    "reason": audit.get("reason"),
                    "timestamp": audit.get("timestamp"),
                })
        for code, viol in policy_violations.items():
            ov = viol.get("override")
            if ov:
                audit = ov.get("audit") or {}
                overrides.append({
                    "type": "policy",
                    "id": code,
                    "to_status": ov.get("to_status"),
                    "author": audit.get("author"),
                    "reason": audit.get("reason"),
                    "timestamp": audit.get("timestamp"),
                })

        ai_code_intent = _reported_text(pkg_analysis.get("ai_code_intent"))
        governance = [
            {"status": g.get("status", ""), "reason": g.get("reason", "")}
            for g in (pkg_analysis.get("policy", {}).get("governance") or [])
        ] + _ai_code_intent_governance(ai_code_intent)

        policy_violations_raw = pkg_analysis.get("policy", {}).get("violations", {})
        policy_violations = {
            code: {
                "status":      v.get("status", "pass"),
                "description": v.get("description", ""),
                "violations":  v.get("violations", 0),
                "override":    v.get("override"),
            }
            for code, v in policy_violations_raw.items()
        }
        indicators = pkg_analysis.get("indicators") or []

        packages.append({
            "purl": purl,
            "manifest_id": manifest_id,
            "recommendation": recommendation,
            "effective_status": recommendation,
            "license": pkg.get("license", ""),
            "published": pkg.get("published"),
            "removed": pkg.get("removed") or False,
            "quarantined": pkg.get("quarantined") or False,
            "report_url": pkg_analysis.get("report", ""),
            "artifact": (pkg.get("artifact") or {}).get("name") or "",
            "dependencies": pkg_analysis.get("dependencies") or pkg.get("dependencies") or [],
            "governance": governance,
            "classifications": classifications,
            "overrides": overrides,
            "safe_assessment": assessment_cats,
            "policy_violations": policy_violations,
            "indicators": indicators,
            "scenarios": scenarios,
            "ai_code_intent": ai_code_intent,
            "findings": findings,
        })
    return packages


def _is_component_fixed(f: dict) -> bool:
    """A CVE cleared because the affected component resolves in the graph only at fixed
    versions (component-check -> not_affected / vulnerable_code_not_present): the vulnerable
    version isn't in the build, so the risk is genuinely resolved. Treat it as *closed* for
    the package badge, exactly like remediation resolved/accepted -- it must not hold the
    package at WARN. (Distinct from the other STRUCTURAL not_affected reasons -- component_not_present,
    vulnerable_code_not_in_execute_path -- which also close the badge via _is_not_reachable but render
    NOT REACHABLE/grey rather than FIXED/green; and distinct again from the UNPROVEN reason
    no_tainted_dataflow_to_sink, which does NOT close -- see _is_unproven_reachability. component_fixed
    is the stronger, genuinely-resolved subset.)"""
    r = (f.get("assessment") or {}).get("reachability") or {}
    return r.get("state") == "not_affected" and r.get("justification") == "vulnerable_code_not_present"


_UNPROVEN_REACH_JUSTIFICATIONS = frozenset({"no_tainted_dataflow_to_sink"})


def _is_not_reachable(f: dict) -> bool:
    """A finding cleared as not_affected by a determination trustworthy enough to CLOSE the package
    badge (-> APPROVE): reachability not_affected with a *provable/structural or evidence-backed*
    justification -- package not imported (component_not_present), vulnerable code never called
    (vulnerable_code_not_in_execute_path), fixed version already in the build
    (vulnerable_code_not_present), an evidence-backed inline sanitizer, or a threat-model trust
    boundary. The report is app-centric: a genuinely unused/unreachable dependency has no attack
    surface, so it does not hold the package at WARN. EXCLUDES the *unproven* reasons
    (`_UNPROVEN_REACH_JUSTIFICATIONS` -- opengrep's intraprocedurally-blind no-dataflow result),
    which stay a soft WARN residual (see `_is_unproven_reachability`). Mirrored by
    `_summary_finding_active`; the render side caps the unproven residual at a warning-tier SAFE card
    so the badge and card agree. (`_is_component_fixed` is the stronger subset that also renders
    FIXED/green rather than merely NOT REACHABLE.)"""
    r = (f.get("assessment") or {}).get("reachability") or {}
    return r.get("state") == "not_affected" and r.get("justification") not in _UNPROVEN_REACH_JUSTIFICATIONS


def _is_unproven_reachability(f: dict) -> bool:
    """A not_affected verdict resting on an UNPROVEN reason (opengrep found no tainted dataflow to the
    sink, but taint analysis is intraprocedural, so a cross-function flow is invisible -- absence of a
    hit is not proof). It does NOT close the badge (see `_is_not_reachable`); it holds the package at a
    soft WARN residual and, on the report, renders an amber vulnerabilities SAFE card + an
    'unproven -- review' note, so the badge and card agree that non-reachability was not proven."""
    r = (f.get("assessment") or {}).get("reachability") or {}
    return r.get("state") == "not_affected" and r.get("justification") in _UNPROVEN_REACH_JUSTIFICATIONS


def _is_triaged_rollup(f: dict) -> bool:
    """rl-protect's pre-attributed transitive roll-up flag (`TRIAGED` in assessment.exploit): the CVE
    is surfaced (and REJECTs) on its SOURCE package, and hidden on THIS host across every report
    surface -- the CVE table, the SAFE cards, `_summary_finding_active`, and `_still_open_untriaged`
    all exclude it. So it must not hold this host's badge either: otherwise the host renders WARN with
    an empty card (no finding the user can see explains the warning). The exploitable->REJECT loop
    deliberately does NOT skip it -- when the source package is absent from the plan a TRIAGED +
    exploitable roll-up is the only signal of a real risk, so it still escalates (the F5 design call)."""
    return "TRIAGED" in ((f.get("assessment") or {}).get("exploit") or [])


def _gov_blocking_plan(pkg: dict) -> bool:
    """True if the package has an UNACCEPTED governance block (blocked, no acceptance overlay). The
    plan-side twin of make-report's `_gov_blocking`: governance is a supply-chain gate that wins the
    badge regardless of findings. `_compute_pkg_effective_status` / `_compute_summary` used to ignore
    it, so once triage cleared a gov-blocked package's CVEs the recompute dropped it to APPROVE while
    the report still rendered REJECT (and the export summary under-counted rejects)."""
    return any(g.get("status") == "blocked" and not g.get("acceptance")
               for g in (pkg.get("governance") or []))


def _still_open_untriaged(f: dict) -> bool:
    """A vulnerability finding that is genuinely still an OPEN question: untriaged (verdict None) AND
    not already closed by remediation (resolved/accepted_risk), by reachability (not_affected --
    reachability was determined, so it is no longer an open question), or by rl-protect's own TRIAGED
    roll-up flag. This is what the recompute fallback keys on. An untriaged-but-closed finding must
    NOT force the raw-recommendation fallback -- that over-reach is why component-check had to
    force-fill a verdict just so the badge could leave WARN, and it is also why an assessor-stamped
    not_affected/component_not_present package (verdict still None between the assess and triage
    stages) would otherwise render the raw REJECT while every card is green."""
    if f.get("type") != "vulnerability":
        return False
    if (f.get("triage") or {}).get("verdict") is not None:
        return False
    if (f.get("remediation") or {}).get("status") in ("resolved", "accepted_risk"):
        return False
    if _is_not_reachable(f):
        return False
    if _is_triaged_rollup(f):
        return False
    return True


def _compute_pkg_effective_status(pkg: dict) -> str:
    """
    Derive post-triage package status (REJECT/WARN/APPROVE) from finding verdicts,
    reachability and remediation. An unaccepted governance block wins (REJECT). Otherwise
    falls back to the raw scan recommendation when an OPEN CVE finding is still untriaged.

    Closed findings (remediation accepted_risk / resolved) are no longer active risks:
    they neither escalate to REJECT (exploitable loop) nor hold the package at WARN. A
    not_affected (NOT REACHABLE) finding is likewise closed for the badge -- the report is
    about how the *application* works, and an unused/unreachable dependency has no attack
    surface, so it does not hold the package at WARN (see _is_not_reachable). It can still be
    NOT REACHABLE in the CVE row; only the badge relaxes.
    A NOT_CVE policy finding only pins the recommendation when its risk_tier is "fail";
    warning/informational policy residual is surfaced by the report's SAFE-residual
    badge instead, not by escalating effective_status here.
    """
    findings = pkg.get("findings", [])
    recommendation = pkg.get("recommendation", "APPROVE")
    if _gov_blocking_plan(pkg):
        return "REJECT"
    if not findings:
        return recommendation
    if any(_still_open_untriaged(f) for f in findings):
        return recommendation
    for f in findings:
        verdict = (f.get("triage") or {}).get("verdict")
        if verdict not in ("CONFIRMED", "UPGRADED", "FIX_REVISED"):
            continue
        if (f.get("remediation") or {}).get("status") in ("resolved", "accepted_risk") or _is_component_fixed(f):
            continue
        if ((f.get("assessment") or {}).get("reachability") or {}).get("state") == "exploitable":
            return "REJECT"
    if any(
        (
            (f.get("triage") or {}).get("verdict") == "CONFIRMED_MALWARE"
            or (
                (f.get("triage") or {}).get("verdict") == "NOT_CVE"
                and (f.get("assessment") or {}).get("risk_tier") == "fail"
            )
        )
        and (f.get("remediation") or {}).get("status") not in ("accepted_risk", "resolved")
        for f in findings
    ):
        return recommendation
    for f in findings:
        verdict = (f.get("triage") or {}).get("verdict")
        if (f.get("remediation") or {}).get("status") in ("resolved", "accepted_risk") \
                or _is_not_reachable(f) or _is_triaged_rollup(f):
            continue
        if verdict in ("CONFIRMED", "UPGRADED", "FIX_REVISED", "DOWNGRADED"):
            return "WARN"
    return "APPROVE"


_PKG_NOT_IMPORTED_JUSTIFICATION = "component_not_present"


def apply_installed_decisions_to_card(card: dict, installed_findings: list) -> dict:
    """Propagate the INSTALLED version's user decisions onto an alternate-version card so EVERY
    version is judged by the same rules -- otherwise a package we triaged to WARN shows its
    candidates as a raw scanner REJECT and the user can't compare them. This is the single source of
    truth for that transfer, called (a) when the explorer builds a card and (b) after any decision
    mutation (via _recompute_effective_statuses_db) so candidate cards never go stale -- i.e. every
    user decision applies to all versions equally and stays fresh. It mutates `card` in place and
    returns it. Idempotent.

    The transferred decisions are all version-independent or CVE-keyed, hence SOUND across versions:
      - component_not_present is PACKAGE-level: if the package isn't imported, no version's findings
        are reachable -> clears the whole candidate, including its brand-new CVEs.
      - same-id inheritance: a candidate finding for a CVE/code we already triaged or accepted on the
        installed version inherits that exact verdict + remediation (same id -> same code path / same
        risk decision -- covers reachability, acceptance and downgrade alike).
      - a resolved-by-upgrade merge row is left untouched (this very upgrade fixes it).
      - a genuinely-new finding with no installed match goes to `needs_triage`: function-level
        reachability can only be re-derived, not transferred, so it renders raw until triaged.
    Then the card's effective_status is recomputed from the transferred findings."""
    try:
        name = (card.get("purl") or "").split("/")[-1].split("@")[0]
    except Exception:
        name = ""
    not_imported = any(
        f.get("type") == "vulnerability"
        and ((f.get("assessment") or {}).get("reachability") or {}).get("justification")
        == _PKG_NOT_IMPORTED_JUSTIFICATION
        for f in installed_findings
    )
    by_id = {f.get("id"): f for f in installed_findings if f.get("id")}
    needs_triage: list = []
    for cf in card.get("findings", []):
        if cf.get("type") != "vulnerability":
            continue
        rem = cf.get("remediation") or {}
        if rem.get("action") == "upgrade" and rem.get("status") == "resolved":
            continue
        src = by_id.get(cf.get("id"))
        if src is not None:
            if src.get("triage") is not None:
                cf["triage"] = copy.deepcopy(src["triage"])
            if src.get("remediation") is not None:
                cf["remediation"] = copy.deepcopy(src["remediation"])
            src_reach = (src.get("assessment") or {}).get("reachability")
            if src_reach:
                cf.setdefault("assessment", {})["reachability"] = copy.deepcopy(src_reach)
        elif not_imported:
            cf.setdefault("assessment", {})["reachability"] = {
                "state": "not_affected", "justification": _PKG_NOT_IMPORTED_JUSTIFICATION,
                "confidence": "heuristic",
                "detail": f"{name} not imported in project source (propagated from the installed version)"}
        else:
            reach = (cf.get("assessment") or {}).get("reachability") or {}
            if reach.get("source") != "candidate_triage":
                needs_triage.append(cf.get("id"))
    card["needs_triage"] = needs_triage
    card["effective_status"] = _compute_pkg_effective_status(card)
    return card


def _summary_finding_active(f: dict) -> bool:
    """Whether a finding still counts as an OPEN risk for the headline histogram — mirrors the
    report's _cve_active/_policy_active_for 'fixed' lens so the summary can't count a finding the
    per-package effective status already cleared (FALSE_POSITIVE / not-reachable / component-fixed /
    accepted / resolved). NOT_CVE stays active (a real policy residual)."""
    if (f.get("remediation") or {}).get("status") in ("accepted_risk", "resolved"):
        return False
    if (f.get("triage") or {}).get("verdict") == "FALSE_POSITIVE":
        return False
    a = f.get("assessment") or {}
    if (a.get("reachability") or {}).get("state") == "not_affected":
        return False
    if "TRIAGED" in (a.get("exploit") or []):
        return False
    return True


def _compute_summary(packages: list) -> dict:
    rec_counts = {"approve": 0, "warn": 0, "reject": 0}
    finding_counts = {"0": 0, "1": 0, "2": 0, "3": 0}
    overall = "APPROVE"
    for pkg in packages:
        if _gov_blocking_plan(pkg):
            status = "REJECT"
        else:
            status = pkg.get("effective_status") or pkg.get("recommendation", "APPROVE")
        active = [f for f in pkg.get("findings", []) if _summary_finding_active(f)]
        if status == "REJECT":
            rec_counts["reject"] += 1
            overall = "REJECT"
        elif status == "WARN" or active:
            rec_counts["warn"] += 1
            if overall == "APPROVE":
                overall = "WARN"
        else:
            rec_counts["approve"] += 1
        for f in active:
            p = str(f.get("priority", 3))
            if p in finding_counts:
                finding_counts[p] += 1
    return {
        "packages": len(packages),
        "recommendations": rec_counts,
        "findings": finding_counts,
        "overall": overall,
    }


# ---------------------------------------------------------------------------
# create
# ---------------------------------------------------------------------------

def cmd_create(args) -> int:
    try:
        cli_target = parse_target(getattr(args, "target_json", None))
    except ValueError as exc:
        print(f"Error: --target-json: {exc}", file=sys.stderr)
        return 2

    report_path = Path(args.report).resolve()
    report = _load_json(report_path)

    raw = report.get("analysis", {})
    scan_ts = raw.get("timestamp", _now_iso())
    packages_raw = raw.get("report", {}).get("packages", [])

    manifest_file = args.manifest or _detect_manifest(report_path.parent)
    manifest_id = args.manifest_id
    source_manifest = getattr(args, "source_manifest", None)

    new_packages = _build_packages(packages_raw, manifest_id)
    derived_root = layout.project_root(report_path)
    project = derived_root or report_path.parent
    db_path = layout.plan_db(project)
    db_path.parent.mkdir(parents=True, exist_ok=True)

    preserved_meta = {}
    carried_target = None
    carried_from = None
    if getattr(args, "reset", False):
        if db_path.exists():
            old = sqlite3.connect(str(db_path))
            try:
                if not args.profile:
                    for key in ("acceptance_rules", "threat_model"):
                        row = old.execute("SELECT value FROM plan_meta WHERE key=?", (key,)).fetchone()
                        if row and row[0] is not None:
                            preserved_meta[key] = row[0]
                row = old.execute("SELECT value FROM plan_meta WHERE key='triage_scope'").fetchone()
                if row and row[0] is not None:
                    preserved_meta["triage_scope"] = row[0]
                row = old.execute("SELECT value FROM plan_meta WHERE key='recipe'").fetchone()
                if row and row[0]:
                    carried_recipe = json.loads(row[0]) or {}
                    carried_target = carried_recipe.get("target")
                    carried_from = carried_recipe.get("targetFrom")
            except (sqlite3.Error, json.JSONDecodeError):
                preserved_meta = {}
                carried_target = None
                carried_from = None
            finally:
                old.close()
        for p in (db_path, db_path.with_name(db_path.name + "-wal"), db_path.with_name(db_path.name + "-shm")):
            p.unlink(missing_ok=True)

    conn = _init_db(db_path)
    for key, value in preserved_meta.items():
        conn.execute("INSERT OR REPLACE INTO plan_meta VALUES (?, ?)", (key, value))

    if not conn.execute("SELECT value FROM plan_meta WHERE key='project'").fetchone():
        conn.execute("INSERT INTO plan_meta VALUES ('project', ?)", (str(project),))
        conn.execute("INSERT INTO plan_meta VALUES ('schema_version', '2')")
        conn.execute("INSERT INTO plan_meta VALUES ('triaged_at', NULL)")
        conn.execute("INSERT INTO plan_meta VALUES ('remediated_at', NULL)")
        recipe = {
            "check_deps": args.check_deps or "release",
            "transitive_depth": args.transitive_depth,
        }
        if cli_target or carried_target:
            recipe["target"] = cli_target or carried_target
        if carried_from in _TARGET_FROM and not cli_target:
            recipe["targetFrom"] = carried_from
        conn.execute("INSERT INTO plan_meta VALUES ('recipe', ?)", (json.dumps(recipe),))
    elif derived_root is not None:
        conn.execute("INSERT OR REPLACE INTO plan_meta VALUES ('project', ?)", (str(derived_root),))
    if getattr(args, "target_from", None) in _TARGET_FROM:
        conn.execute("INSERT OR REPLACE INTO plan_meta VALUES ('recipe', ?)",
                     (json.dumps({**_recipe_of(conn), "targetFrom": args.target_from}),))

    conn.execute("INSERT OR IGNORE INTO manifests (id, file, report, assessed_at, source) VALUES (?, ?, ?, ?, ?)",
                 (manifest_id, manifest_file, report_path.name, scan_ts, source_manifest))
    warnings = _reported_list(raw.get("report", {}).get("warnings")) or []
    conn.execute("DELETE FROM manifest_warnings WHERE manifest_id=?", (manifest_id,))
    conn.executemany("INSERT INTO manifest_warnings (manifest_id, text) VALUES (?, ?)",
                     [(manifest_id, text) for text in warnings if text])

    for pkg in new_packages:
        conn.execute("""
            INSERT OR IGNORE INTO packages
            (manifest_id, purl, recommendation, effective_status, license, published,
             removed, quarantined, report_url, dependencies, governance, classifications, overrides,
             safe_assessment, policy_violations, indicators, artifact, scenarios, ai_code_intent)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
        """, (
            pkg["manifest_id"], pkg["purl"], pkg["recommendation"], pkg["effective_status"],
            pkg.get("license") or "", pkg.get("published"),
            int(pkg.get("removed") or False), int(pkg.get("quarantined") or False),
            pkg.get("report_url") or "",
            json.dumps(pkg.get("dependencies") or []),
            json.dumps(pkg.get("governance") or []),
            json.dumps(pkg.get("classifications") or []),
            json.dumps(pkg.get("overrides") or []),
            json.dumps(pkg.get("safe_assessment") or {}),
            json.dumps(pkg.get("policy_violations") or {}),
            json.dumps(pkg.get("indicators") or []),
            pkg.get("artifact") or "",
            None if pkg.get("scenarios") is None else json.dumps(pkg["scenarios"]),
            pkg.get("ai_code_intent"),
        ))
        for finding in pkg.get("findings", []):
            conn.execute("""
                INSERT OR IGNORE INTO findings
                (manifest_id, purl, id, type, priority, label, assessment, triage, remediation, investigation)
                VALUES (?,?,?,?,?,?,?,NULL,NULL,NULL)
            """, (
                pkg["manifest_id"], pkg["purl"], finding["id"], finding["type"],
                finding["priority"], finding["label"], json.dumps(finding["assessment"]),
            ))

    _annotate_transitive_sources(conn)
    _stamp_provenance_db(conn, manifest_id, args.declared_report)
    _stamp_target_miss_db(conn, manifest_id, _configured_target(_recipe_of(conn)))

    profile_meta = dict(raw.get("profile") or {})
    portal = bool(getattr(args, "portal", False))
    if portal:
        profile_meta["portal"] = True
    if args.profile:
        profile_path = Path(args.profile)
        if not profile_path.exists():
            print(f"Warning: profile not found: {profile_path}", file=sys.stderr)
        else:
            try:
                profile_doc = _load_json(profile_path)
                inner = profile_doc.get("rl-profile") or profile_doc
                if portal:
                    n_acc, has_tm = _sync_acceptance_meta(conn, inner)
                else:
                    profile_meta["path"] = str(profile_path)
                    profile_meta["content"] = inner
                    n_acc, has_tm = _sync_profile_meta(conn, inner)
                if n_acc:
                    print(f"Acceptance rules loaded from {profile_path}", file=sys.stderr)
                if has_tm:
                    print(f"Threat model loaded from {profile_path}", file=sys.stderr)
            except Exception as exc:
                print(f"Warning: could not load profile content: {exc}", file=sys.stderr)
    if profile_meta:
        conn.execute("INSERT OR REPLACE INTO plan_meta VALUES ('profile', ?)", (json.dumps(profile_meta),))
        print(f"Profile recorded: {profile_meta.get('name') or profile_meta.get('path') or '(unnamed)'}",
              file=sys.stderr)

    conn.commit()
    conn.close()

    print(f"Plan saved: {db_path}", file=sys.stderr)
    return 0


def cmd_refresh_package(args) -> int:
    """Re-scan ONE package (from a fresh single-purl rl-protect report) and merge it back into the
    plan -- the "Fetch again" action for a package whose scan came back unavailable (e.g. it
    was just published and the backend had not ingested it yet: "Package unavailable, check later").

    Preserves any triage / remediation / reachability we already recorded, keyed by finding id, so a
    retry never discards decisions. Prints a JSON result; exits non-zero when the re-scan still does
    not resolve the package (so the caller can surface "still unavailable, try later")."""
    db_path  = Path(args.plan)
    report   = _load_json(Path(args.report))
    raw_pkgs = report.get("analysis", {}).get("report", {}).get("packages", [])
    built    = _build_packages(raw_pkgs, args.manifest)
    want_base = args.purl.split("?")[0]
    new_pkg  = next((p for p in built if p["purl"].split("?")[0] == want_base), None)
    if new_pkg is None:
        print(json.dumps({"ok": False, "purl": args.purl,
                          "reason": "the re-scan did not resolve this package (still unavailable) -- try again later"}))
        return 1

    conn = _open_db(db_path)
    old_row = _package_row_by_purl(conn, args.manifest, args.purl, "purl, provenance, governance, scenarios, ai_code_intent")
    if old_row is None:
        conn.close()
        print(json.dumps({"ok": False, "purl": args.purl, "reason": "package not found in plan"}))
        return 1
    old_purl = old_row["purl"]
    old_provenance = old_row["provenance"]
    stored_scenarios = json.loads(old_row["scenarios"]) if old_row["scenarios"] else None
    new_pkg = next(p for p in _build_packages([{**raw, "scenarios": stored_scenarios} for raw in raw_pkgs], args.manifest)
                   if p["purl"] == new_pkg["purl"])

    preserved = {}
    for r in conn.execute(
        "SELECT id, triage, remediation, assessment FROM findings WHERE manifest_id=? AND purl=?",
        (args.manifest, old_purl),
    ):
        preserved[r["id"]] = {
            "triage":       r["triage"],
            "remediation":  r["remediation"],
            "reachability": (json.loads(r["assessment"]).get("reachability") if r["assessment"] else None),
        }

    repo = (new_pkg.get("safe_assessment") or {}).get("repository") or {}
    still_unavailable = "unavailable" in (repo.get("label", "") or "").lower()
    new_purl = new_pkg["purl"]
    ai_code_intent = new_pkg["ai_code_intent"] or old_row["ai_code_intent"]
    governance = new_pkg["governance"]
    if new_pkg["ai_code_intent"] is None:
        governance = governance + _ai_code_intent_governance(ai_code_intent)
    governance = _carry_governance_acceptance(json.loads(old_row["governance"] or "[]"), governance)

    conn.execute("DELETE FROM findings WHERE manifest_id=? AND purl=?", (args.manifest, old_purl))
    conn.execute("DELETE FROM packages WHERE manifest_id=? AND purl=?", (args.manifest, old_purl))
    conn.execute("""
        INSERT INTO packages
        (manifest_id, purl, recommendation, effective_status, license, published,
         removed, quarantined, report_url, dependencies, governance, classifications, overrides,
         safe_assessment, policy_violations, indicators, artifact, scenarios, ai_code_intent)
        VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
    """, (
        args.manifest, new_purl, new_pkg["recommendation"], new_pkg["effective_status"],
        new_pkg.get("license") or "", new_pkg.get("published"),
        int(new_pkg.get("removed") or False), int(new_pkg.get("quarantined") or False),
        new_pkg.get("report_url") or "",
        json.dumps(new_pkg.get("dependencies") or []),
        json.dumps(governance),
        json.dumps(new_pkg.get("classifications") or []),
        json.dumps(new_pkg.get("overrides") or []),
        json.dumps(new_pkg.get("safe_assessment") or {}),
        json.dumps(new_pkg.get("policy_violations") or {}),
        json.dumps(new_pkg.get("indicators") or []),
        new_pkg.get("artifact") or "",
        old_row["scenarios"],
        ai_code_intent,
    ))
    carried = 0
    for f in new_pkg.get("findings", []):
        keep = preserved.get(f["id"])
        assessment = f["assessment"]
        triage = remediation = None
        if keep:
            if keep["reachability"]:
                assessment = {**assessment, "reachability": keep["reachability"]}
            triage, remediation = keep["triage"], keep["remediation"]
            if triage or remediation:
                carried += 1
        conn.execute("""
            INSERT INTO findings
            (manifest_id, purl, id, type, priority, label, assessment, triage, remediation, investigation)
            VALUES (?,?,?,?,?,?,?,?,?,NULL)
        """, (
            args.manifest, new_purl, f["id"], f["type"], f["priority"], f["label"],
            json.dumps(assessment), triage, remediation,
        ))
    _annotate_transitive_sources(conn)
    if _lock_sourced_manifest(conn, args.manifest) and not args.declared_report:
        conn.execute("UPDATE packages SET provenance=? WHERE manifest_id=? AND purl=?",
                     (old_provenance, args.manifest, new_purl))
    else:
        _stamp_provenance_db(conn, args.manifest, args.declared_report)
    _stamp_target_miss_db(conn, args.manifest, _configured_target(_recipe_of(conn)))
    conn.commit()
    conn.close()

    conn2 = _open_db(db_path)
    _recompute_effective_statuses_db(conn2, args.manifest, new_purl)
    conn2.commit()
    conn2.close()

    print(json.dumps({
        "ok": True, "available": not still_unavailable, "purl": new_purl,
        "recommendation": new_pkg["recommendation"], "findings": len(new_pkg.get("findings", [])),
        "decisions_carried": carried,
    }))
    return 0


def _annotate_transitive_sources(conn) -> None:
    """Mark findings whose CVE comes from a dependency.

    Two signals, evaluated in order:
    - Case A — plan cross-reference: same CVE appears on a package in the
      dependency list. Source is positively identified.
    - Case B — all-TRIAGED heuristic: every CVE finding on the package carries
      the TRIAGED exploit flag AND Case A did not fire. This means rl-protect
      attributed all findings to dependencies, but the source was not included
      in this scan (or appears only at greater transitive depth). When scanned
      deeper the source package's self-reference causes Case A to fire instead,
      so Case B is only a fallback for shallower scans.

    transitive_sources absent    → normal finding.
    transitive_sources = []      → dependency finding, source not in this plan.
    transitive_sources = [...]   → dependency finding, source identified.
    """
    base_cves: dict[str, set] = {}
    for row in conn.execute("SELECT purl, id FROM findings"):
        base = row["purl"].split("?")[0]
        base_cves.setdefault(base, set()).add(row["id"])

    pkg_deps: dict[str, list] = {}
    for row in conn.execute("SELECT purl, dependencies FROM packages"):
        pkg_deps[row["purl"]] = json.loads(row["dependencies"] or "[]")

    case_a: set[tuple] = set()
    updates = []
    for row in conn.execute("SELECT manifest_id, purl, id, assessment FROM findings"):
        assessment = json.loads(row["assessment"])
        deps    = pkg_deps.get(row["purl"], [])
        sources = [dep for dep in deps if row["id"] in base_cves.get(dep, set())]
        if sources:
            assessment["transitive_sources"] = sources
            updates.append((json.dumps(assessment), row["manifest_id"], row["purl"], row["id"]))
            case_a.add(row["purl"])

    pkg_exploits: dict[str, list[set]] = {}
    for row in conn.execute("SELECT purl, id, assessment FROM findings WHERE type='vulnerability'"):
        exploit = json.loads(row["assessment"]).get("exploit") or []
        pkg_exploits.setdefault(row["purl"], []).append(set(exploit))

    for purl, exploit_sets in pkg_exploits.items():
        if purl in case_a:
            continue
        if all("TRIAGED" in flags for flags in exploit_sets):
            for row in conn.execute(
                "SELECT manifest_id, purl, id, assessment FROM findings WHERE purl=? AND type='vulnerability'",
                (purl,),
            ):
                assessment = json.loads(row["assessment"])
                if "transitive_sources" not in assessment:
                    assessment["transitive_sources"] = []
                    updates.append((json.dumps(assessment), row["manifest_id"], row["purl"], row["id"]))

    for new_assessment, manifest_id, purl, cve_id in updates:
        conn.execute(
            "UPDATE findings SET assessment=? WHERE manifest_id=? AND purl=? AND id=?",
            (new_assessment, manifest_id, purl, cve_id),
        )


# ---------------------------------------------------------------------------
# tasks
# ---------------------------------------------------------------------------

def cmd_tasks(args) -> int:
    db_path = Path(args.plan)
    conn = _open_db(db_path)

    policy_codes: set[str] = set()
    reachability_traces: list[dict] = []
    malware_checks: list[dict] = []
    non_cve_findings: list[dict] = []
    cve_count = 0

    for pkg_row in conn.execute("SELECT manifest_id, purl, classifications FROM packages"):
        classifications = json.loads(pkg_row["classifications"] or "[]")
        if classifications:
            malware_checks.append({
                "manifest_id": pkg_row["manifest_id"],
                "purl":        pkg_row["purl"],
                "name":        _pkg_name_from_purl(pkg_row["purl"]),
                "ecosystem":   _ecosystem_from_purl(pkg_row["purl"]),
            })

    for f_row in conn.execute("SELECT manifest_id, purl, id, type, priority, label, assessment FROM findings"):
        fid   = f_row["id"]
        ftype = f_row["type"]
        assessment = json.loads(f_row["assessment"])

        if ftype == "vulnerability":
            cve_count += 1
            exploit = assessment.get("exploit") or []
            if any(x in exploit for x in ("EXISTS", "MALWARE", "MANDATE")):
                reachability_traces.append({
                    "manifest_id": f_row["manifest_id"],
                    "purl":        f_row["purl"],
                    "cve":         fid,
                    "label":       f_row["label"],
                    "exploit":     exploit,
                    "cvss":        (assessment.get("cvss") or {}).get("score"),
                    "priority":    f_row["priority"],
                })
        elif ftype not in ("threats", "malware"):
            policy_codes.add(fid)
            non_cve_findings.append({
                "manifest_id": f_row["manifest_id"],
                "purl":        f_row["purl"],
                "id":          fid,
                "type":        ftype,
            })

    conn.close()

    all_policy  = sorted(policy_codes)
    all_reach   = reachability_traces
    all_malware = malware_checks
    all_non_cve = non_cve_findings

    limit  = args.limit
    offset = args.offset

    if limit is not None:
        end = offset + limit
        page_policy   = all_policy[offset:end]
        page_reach    = all_reach[offset:end]
        page_malware  = all_malware[offset:end]
        page_non_cve  = all_non_cve[offset:end]
        has_more = (
            len(all_policy)  > end or
            len(all_reach)   > end or
            len(all_malware) > end or
            len(all_non_cve) > end
        )
        out: dict = {
            "policy_lookups":           page_policy,
            "reachability_traces":      page_reach,
            "malware_installed_checks": page_malware,
            "non_cve_findings":         page_non_cve,
            "cve_count":                cve_count,
            "non_cve_count":            len(all_non_cve),
            "offset":                   offset,
            "limit":                    limit,
            "has_more":                 has_more,
        }
    else:
        out = {
            "policy_lookups":           all_policy,
            "reachability_traces":      all_reach,
            "malware_installed_checks": all_malware,
            "non_cve_findings":         all_non_cve,
            "cve_count":                cve_count,
            "non_cve_count":            len(all_non_cve),
        }

    print(json.dumps(out, indent=2))
    return 0


def _priority_above(priority, max_priority) -> bool:
    if max_priority is None or max_priority >= 3:
        return False
    return (priority if priority is not None else 9) > max_priority


def _json_or_none(raw):
    try:
        value = json.loads(raw) if raw else None
    except (TypeError, ValueError):
        return None
    return value if isinstance(value, dict) else None


def _read_triage_scope(conn):
    row = conn.execute("SELECT value FROM plan_meta WHERE key='triage_scope'").fetchone()
    try:
        scope = json.loads(row[0]) if row and row[0] else None
    except (TypeError, ValueError):
        return None
    max_priority = scope.get("max_priority") if isinstance(scope, dict) else None
    return max_priority if isinstance(max_priority, int) and not isinstance(max_priority, bool) else None


def _plan_source_findings(conn, max_priority=None) -> set:
    return {(r["purl"].split("?")[0], r["id"]) for r in conn.execute("SELECT purl, id, type, priority, assessment, triage FROM findings")
            if not ((json.loads(r["assessment"] or "{}") or {}).get("transitive_sources") or [])
            and not (r["type"] == "vulnerability" and not (json.loads(r["triage"] or "{}") or {}).get("verdict")
                     and _priority_above(r["priority"], max_priority))}


def _finding_owes_verdict(ftype, assessment: dict, triage, cve: str, source_findings: set, priority=None, max_priority=None) -> bool:
    if ftype not in ("vulnerability", "threats", "malware"):
        return False
    if (triage or {}).get("verdict"):
        return False
    if "TRIAGED" in (assessment.get("exploit") or []):
        return False
    if ftype == "vulnerability" and _priority_above(priority, max_priority):
        return False
    sources = assessment.get("transitive_sources") or []
    return not any((str(s).split("?")[0], cve) in source_findings for s in sources)


def cmd_stages(args) -> int:
    """Live pipeline-stage counts at PACKAGE granularity for the report's progress chips — a user
    asking to triage/remediate thinks in **packages**, not individual CVE rows. The SAME judgment
    `make-report._pkg_judgment_counts` bakes in at generation, but read fresh from the plan so the
    bridge can serve it mid-run (a triager/remediator commits verdicts in batches). A package needs
    judgment if it has any CVE/malware/threats finding; it's triaged when NO such finding still owes a
    verdict (_finding_owes_verdict), closed when EVERY one is no longer open work (a CVE that is
    FALSE_POSITIVE / NOT_CVE or not reachable, a FALSE_POSITIVE malware finding) or carries ANY
    remediation status, blocked included; cve_pkg_total / cve_pkg_triaged count the packages holding a
    vulnerability finding, the triager's own scope. Cheap: group a few JSON columns by (manifest_id, purl)."""
    important = getattr(args, "scope", "all") == "important"
    conn = _open_db(Path(args.plan))
    by_pkg: dict = {}
    max_priority = _read_triage_scope(conn)
    source_findings = _plan_source_findings(conn, max_priority)
    above_count = 0
    for row in conn.execute(
        "SELECT manifest_id, purl, id, type, priority, assessment, triage, remediation FROM findings "
        "WHERE type IN ('vulnerability','threats','malware')"
    ):
        assessment = json.loads(row["assessment"] or "{}") or {}
        if "TRIAGED" in (assessment.get("exploit") or []):
            continue
        triage     = json.loads(row["triage"] or "{}") or {}
        verdict    = triage.get("verdict")
        rem_status = (json.loads(row["remediation"] or "{}") or {}).get("status")
        above = row["type"] == "vulnerability" and not verdict and _priority_above(row["priority"], max_priority)
        if above:
            above_count += 1
        st = by_pkg.setdefault((row["manifest_id"], row["purl"]),
                               {"triaged": True, "closed": True, "blocked": False, "pending_important": False,
                                "cve": False, "cve_triaged": True, "scoped": False})
        if not above:
            st["scoped"] = True
        if row["type"] == "vulnerability" and not above:
            st["cve"] = True
        if _finding_owes_verdict(row["type"], assessment, triage, row["id"], source_findings, row["priority"], max_priority):
            st["triaged"] = False
            if row["type"] == "vulnerability":
                st["cve_triaged"] = False
            if (row["priority"] if row["priority"] is not None else 9) <= 1:
                st["pending_important"] = True
        cleared = (verdict in ("FALSE_POSITIVE", "NOT_CVE")
                   or (assessment.get("reachability") or {}).get("state") == "not_affected") \
            if row["type"] == "vulnerability" else verdict == "FALSE_POSITIVE"
        if not (cleared or rem_status):
            st["closed"] = False
        if rem_status == "blocked":
            st["blocked"] = True
    conn.close()
    total   = len(by_pkg)
    triage_total = sum(1 for st in by_pkg.values() if st["scoped"])
    triaged = sum(1 for st in by_pkg.values() if st["scoped"] and st["triaged"])
    closed  = sum(1 for st in by_pkg.values() if st["closed"])
    def _pending(st):
        return st["pending_important"] if important else not st["triaged"]
    def _unfinished(st):
        return not st["closed"] or st["blocked"]

    current = ""
    for (_mid, purl), st in by_pkg.items():
        if _pending(st):
            current = purl.split("?")[0]
            break
    if not current and not important:
        for (_mid, purl), st in by_pkg.items():
            if _unfinished(st):
                current = purl.split("?")[0]
                break
    if not important:
        reported = _read_working_on(Path(args.plan))
        if reported:
            open_purls = {purl.split("?")[0] for (_mid, purl), st in by_pkg.items() if _unfinished(st)}
            if reported in open_purls:
                current = reported
    cve_total   = sum(1 for st in by_pkg.values() if st["cve"])
    cve_triaged = sum(1 for st in by_pkg.values() if st["cve"] and st["cve_triaged"])
    print(json.dumps({"pkg_total": total, "pkg_triaged": triaged, "pkg_closed": closed, "current": current,
                      "cve_pkg_total": cve_total, "cve_pkg_triaged": cve_triaged,
                      "pkg_triage_total": triage_total, "cve_findings_above": above_count}))
    return 0


def cmd_triage_scope(args) -> int:
    conn = _open_db(Path(args.plan))
    scope = {"max_priority": int(args.max_priority), "label": str(args.label or "")}
    conn.execute("INSERT OR REPLACE INTO plan_meta VALUES ('triage_scope', ?)", (json.dumps(scope),))
    conn.commit()
    conn.close()
    print(json.dumps(scope))
    return 0


def _working_on_path(plan: Path) -> Path:
    return plan.parent / "working-on"


def _read_working_on(plan: Path):
    try:
        text = _working_on_path(plan).read_text(encoding="utf-8").strip()
    except OSError:
        return None
    return text.split("?")[0] or None


def cmd_working_on(args) -> int:
    """Record (or clear) which package a run-stage agent is on RIGHT NOW. The report's ribbon shows
    it as "Working on <purl>"; without a marker the ribbon falls back to a table-order guess that is
    wrong whenever the agent works out of table order (the remediator always may). Written at each
    package-loop start, cleared when the run ends; the ?artifact= qualifier is stripped exactly like
    `stages` strips it, so the two can never disagree on identity."""
    path = _working_on_path(Path(args.plan))
    if args.clear:
        path.unlink(missing_ok=True)
        return 0
    purl = (args.purl or "").split("?")[0].strip()
    if not purl:
        print("working-on needs --purl (or --clear)", file=sys.stderr)
        return 2
    tmp = path.with_suffix(".tmp")
    tmp.write_text(purl + "\n", encoding="utf-8")
    os.replace(tmp, path)   # atomic: a /stages poll never reads a half-written marker
    return 0


# ---------------------------------------------------------------------------
# assess
# ---------------------------------------------------------------------------

def _validate_taint_path(steps):
    """Validate a taint_path value (a dataflow trace). Returns an error string, or None if valid.
    Each step must be an object with exactly role/file/line/label; role in _TAINT_STEP_ROLES,
    file a non-empty string, line a positive int, label a string."""
    if not isinstance(steps, list):
        return "taint_path must be a list"
    for i, step in enumerate(steps):
        if not isinstance(step, dict):
            return f"taint_path[{i}] must be an object"
        extra = set(step) - {"role", "file", "line", "label"}
        if extra:
            return f"taint_path[{i}] has unexpected keys: {sorted(extra)}"
        if step.get("role") not in _TAINT_STEP_ROLES:
            return f"taint_path[{i}].role must be one of {sorted(_TAINT_STEP_ROLES)}"
        if not isinstance(step.get("file"), str) or not step["file"]:
            return f"taint_path[{i}].file must be a non-empty string"
        line = step.get("line")
        if not isinstance(line, int) or isinstance(line, bool) or line <= 0:
            return f"taint_path[{i}].line must be a positive integer"
        if not isinstance(step.get("label"), str):
            return f"taint_path[{i}].label must be a string"
    return None


def _parse_taint_steps(raw_steps):
    """Parse repeatable --taint-step 'ROLE:FILE:LINE:LABEL' CLI strings into taint_path step
    objects. Splits on ':' with maxsplit=3 so LABEL may itself contain colons. Returns
    (steps, error): error is a string on the first malformed entry, else None."""
    steps = []
    for raw in raw_steps:
        parts = raw.split(":", 3)
        if len(parts) < 3:
            return [], f"--taint-step {raw!r} must be ROLE:FILE:LINE[:LABEL]"
        role, file, line_s = parts[0], parts[1], parts[2]
        label = parts[3] if len(parts) == 4 else ""
        if role not in _TAINT_STEP_ROLES:
            return [], f"--taint-step {raw!r}: role must be one of {sorted(_TAINT_STEP_ROLES)}"
        try:
            line = int(line_s)
        except ValueError:
            return [], f"--taint-step {raw!r}: line must be an integer"
        steps.append({"role": role, "file": file, "line": line, "label": label})
    err = _validate_taint_path(steps)
    return (steps, err) if err else (steps, None)


def cmd_assess(args) -> int:
    if args.state not in REACHABILITY_STATES:
        print(f"Error: invalid --state '{args.state}' — must be one of: {sorted(REACHABILITY_STATES)}", file=sys.stderr)
        sys.exit(1)
    if args.state == "not_affected" and not args.justification:
        print("Error: --justification is required when --state is not_affected", file=sys.stderr)
        sys.exit(1)
    if args.justification and args.justification not in REACHABILITY_JUSTIFICATIONS:
        print(
            f"Error: invalid --justification '{args.justification}' — must be one of: {sorted(REACHABILITY_JUSTIFICATIONS)}",
            file=sys.stderr,
        )
        sys.exit(1)
    for site in (args.call_site or []):
        if "," in site:
            print(
                f"Error: --call-site {site!r} contains a comma — pass one --call-site flag per location, not a CSV list",
                file=sys.stderr,
            )
            sys.exit(1)
    if args.confidence not in REACHABILITY_CONFIDENCE:
        print(f"Error: invalid --confidence '{args.confidence}' — must be one of: {sorted(REACHABILITY_CONFIDENCE)}", file=sys.stderr)
        sys.exit(1)
    taint_path, err = _parse_taint_steps(args.taint_step or [])
    if err:
        print(f"Error: {err}", file=sys.stderr)
        sys.exit(1)
    if args.entry_actor and args.state != "exploitable":
        print("Error: --entry-actor applies only to --state exploitable (a not-reachable finding has no actor)", file=sys.stderr)
        sys.exit(1)

    db_path = Path(args.plan)
    conn    = _open_db(db_path)
    row     = _get_finding_row(conn, args.manifest, args.purl, args.cve)

    assessment = json.loads(row["assessment"])
    if _reach_is_component_fixed(assessment.get("reachability")) and args.state != "exploitable":
        conn.close()
        print(f"Assessment preserved (component_fixed): {args.cve} in {args.purl}", file=sys.stderr)
        return 0
    assessment["reachability"] = {
        "state":         args.state,
        "justification": args.justification,
        "detail":        args.detail or "",
        "call_sites":    args.call_site or [],
        "confidence":    args.confidence,
        "taint_path":    taint_path,
    }
    if args.entry_actor:
        assessment["reachability"]["entry_actor"] = args.entry_actor
    triage = json.loads(row["triage"]) if row["triage"] else {}
    triage_changed = False
    if args.notes is not None:
        triage["notes"] = args.notes
        triage_changed = True
    if (args.state == "not_affected" and triage.get("verdict")
            and triage.get("severity_adjustment", "UNCHANGED") == "UNCHANGED"):
        triage["severity_adjustment"] = "DOWNGRADED"
        triage_changed = True

    if triage_changed:
        conn.execute(
            "UPDATE findings SET assessment=?, triage=? WHERE manifest_id=? AND purl=? AND id=?",
            (json.dumps(assessment), json.dumps(triage), args.manifest, row["purl"], args.cve),
        )
    else:
        conn.execute(
            "UPDATE findings SET assessment=? WHERE manifest_id=? AND purl=? AND id=?",
            (json.dumps(assessment), args.manifest, row["purl"], args.cve),
        )
    _recompute_effective_statuses_db(conn, args.manifest, row["purl"])
    for m_id, p in _propagate_reachability_to_hosts(conn, args.cve, row["purl"]):
        _recompute_effective_statuses_db(conn, m_id, p)
        print(f"Reachability propagated: {args.cve} → {p}", file=sys.stderr)
    conn.commit()
    conn.close()
    print(f"Assessment updated: {args.cve} in {args.purl}", file=sys.stderr)
    return 0


# ---------------------------------------------------------------------------
# batch helpers
# ---------------------------------------------------------------------------

def _load_batch_data(args) -> list:
    """Load a JSON array from --data (inline string) or --data-file (file path)."""
    if not getattr(args, "data_file", None) and not getattr(args, "data", None):
        print("Error: one of --data or --data-file is required", file=sys.stderr)
        sys.exit(1)
    if getattr(args, "data_file", None):
        try:
            raw = Path(args.data_file).read_text(encoding="utf-8")
        except OSError as exc:
            print(f"Error: cannot read --data-file: {exc}", file=sys.stderr)
            sys.exit(1)
    else:
        raw = args.data
    try:
        entries = json.loads(raw)
    except json.JSONDecodeError as exc:
        print(f"Error: invalid JSON in batch data: {exc}", file=sys.stderr)
        sys.exit(1)
    if not isinstance(entries, list):
        print("Error: batch data must be a JSON array", file=sys.stderr)
        sys.exit(1)
    return entries


# ---------------------------------------------------------------------------
# assess-batch
# ---------------------------------------------------------------------------

def _undetermined_findings(conn) -> dict:
    source_findings = _plan_source_findings(conn, _read_triage_scope(conn))
    undetermined: dict = {}
    for row in conn.execute("SELECT manifest_id, purl, id, assessment FROM findings WHERE type='vulnerability'").fetchall():
        assessment = json.loads(row["assessment"] or "{}") or {}
        if (assessment.get("reachability") or {}).get("state") != "in_triage":
            continue
        if "TRIAGED" in (assessment.get("exploit") or []):
            continue
        sources = assessment.get("transitive_sources") or []
        if any((str(s).split("?")[0], row["id"]) in source_findings for s in sources):
            continue
        undetermined.setdefault((row["manifest_id"], row["purl"]), []).append(row["id"])
    return undetermined


def _named_finding_rows(conn, entries: list) -> set:
    named: set = set()
    for entry in entries:
        if not isinstance(entry, dict) or not entry.get("cve") or not entry.get("manifest_id"):
            continue
        purl = str(entry.get("purl", ""))
        row = conn.execute("""
            SELECT purl FROM findings
            WHERE manifest_id = ?
              AND (purl = ? OR purl LIKE ? ESCAPE '\\' OR instr(purl, ?) > 0)
              AND id = ?
            ORDER BY CASE WHEN purl = ? THEN 0 WHEN purl LIKE ? ESCAPE '\\' THEN 1 ELSE 2 END
            LIMIT 1
        """, (entry["manifest_id"], purl, _qualified_like(purl), purl, entry["cve"], purl, _qualified_like(purl))).fetchone()
        if row is not None:
            named.add((entry["manifest_id"], row["purl"], entry["cve"]))
    return named


def _expand_package_entries(conn, entries: list, verb: str) -> list:
    if not any(isinstance(e, dict) and e.get("manifest_id") and not e.get("cve") for e in entries):
        return entries
    undetermined = _undetermined_findings(conn)
    named = _named_finding_rows(conn, entries)
    expanded = []
    for entry in entries:
        manifest_id = entry.get("manifest_id", "") if isinstance(entry, dict) else ""
        if not manifest_id or entry.get("cve"):
            expanded.append(entry)
            continue
        purl = str(entry.get("purl", ""))
        base = purl.split("?")[0]
        rows = conn.execute("""
            SELECT DISTINCT purl FROM findings
            WHERE manifest_id = ? AND (purl = ? OR purl LIKE ? ESCAPE '\\')
        """, (manifest_id, purl, _qualified_like(purl))).fetchall()
        matched = sorted(r["purl"] for r in rows)
        if len(matched) > 1 or any(p.split("?")[0] != base for p in matched):
            print(f"Error: '{purl}' matches more than one package ({', '.join(matched)}); a {verb} entry without a cve must name one package", file=sys.stderr)
            sys.exit(1)
        if not matched and conn.execute("""
            SELECT 1 FROM packages WHERE manifest_id = ? AND (purl = ? OR purl LIKE ? ESCAPE '\\') LIMIT 1
        """, (manifest_id, purl, _qualified_like(purl))).fetchone() is None:
            print(f"Error: '{purl}' names no package in manifest '{manifest_id}'", file=sys.stderr)
            sys.exit(1)
        covered = [(row_purl, cve) for (m_id, row_purl), cves in undetermined.items() if m_id == manifest_id and row_purl in matched
                   for cve in cves if (manifest_id, row_purl, cve) not in named]
        if not covered:
            print(f"{verb}: {purl}: no finding still awaits reachability", file=sys.stderr)
            continue
        for row_purl, cve in covered:
            expanded.append({**entry, "purl": row_purl, "cve": cve})
    return expanded


def cmd_assess_batch(args) -> int:
    db_path = Path(args.plan)
    entries = _load_batch_data(args)

    conn    = _open_db(db_path)
    entries = _expand_package_entries(conn, entries, "assess-batch")
    updated = 0
    preserved = 0
    touched = set()
    assessed = []
    for entry in entries:
        manifest_id = entry.get("manifest_id", "")
        if not manifest_id:
            print("Error: each assess-batch entry must include 'manifest_id'", file=sys.stderr)
            sys.exit(1)
        purl        = entry.get("purl", "")
        cve         = entry.get("cve", "")
        data        = entry.get("assessment", {})
        state       = data.get("state", "")
        justification = data.get("justification")
        detail      = data.get("detail", "")
        call_sites  = data.get("call_sites", [])
        confidence  = data.get("confidence", "heuristic")
        taint_path  = data.get("taint_path", [])

        if state not in REACHABILITY_STATES:
            print(f"Error: invalid state '{state}' for {cve} — must be one of: {sorted(REACHABILITY_STATES)}", file=sys.stderr)
            sys.exit(1)
        if state == "not_affected" and not justification:
            print(f"Error: --justification required when state is not_affected (finding {cve})", file=sys.stderr)
            sys.exit(1)
        if justification and justification not in REACHABILITY_JUSTIFICATIONS:
            print(f"Error: invalid justification '{justification}' for {cve}", file=sys.stderr)
            sys.exit(1)
        if confidence not in REACHABILITY_CONFIDENCE:
            print(f"Error: invalid confidence '{confidence}' for {cve} — must be one of: {sorted(REACHABILITY_CONFIDENCE)}", file=sys.stderr)
            sys.exit(1)
        tp_err = _validate_taint_path(taint_path)
        if tp_err:
            print(f"Error: {tp_err} (finding {cve})", file=sys.stderr)
            sys.exit(1)
        if "entry_actor" in entry:
            print(f"Error: entry_actor belongs inside the entry's 'assessment' object (finding {cve})", file=sys.stderr)
            sys.exit(1)
        entry_actor = data.get("entry_actor")
        if entry_actor is not None and entry_actor not in ENTRY_ACTORS:
            print(f"Error: invalid entry_actor '{entry_actor}' for {cve} — must be one of: {sorted(ENTRY_ACTORS)}", file=sys.stderr)
            sys.exit(1)
        if entry_actor and state != "exploitable":
            print(f"Error: entry_actor applies only to state exploitable (finding {cve})", file=sys.stderr)
            sys.exit(1)

        row        = _get_finding_row(conn, manifest_id, purl, cve)
        assessment = json.loads(row["assessment"])
        if _reach_is_component_fixed(assessment.get("reachability")) and state != "exploitable":
            preserved += 1
            continue
        assessment["reachability"] = {
            "state":         state,
            "justification": justification,
            "detail":        detail,
            "call_sites":    call_sites,
            "confidence":    confidence,
            "taint_path":    taint_path,
        }
        if entry_actor:
            assessment["reachability"]["entry_actor"] = entry_actor

        triage = json.loads(row["triage"]) if row["triage"] else {}
        triage_changed = False
        note = data.get("notes")
        if note is not None:
            triage["notes"] = note
            triage_changed = True
        if (state == "not_affected" and triage.get("verdict")
                and triage.get("severity_adjustment", "UNCHANGED") == "UNCHANGED"):
            triage["severity_adjustment"] = "DOWNGRADED"
            triage_changed = True

        if triage_changed:
            conn.execute(
                "UPDATE findings SET assessment=?, triage=? WHERE manifest_id=? AND purl=? AND id=?",
                (json.dumps(assessment), json.dumps(triage), manifest_id, row["purl"], cve),
            )
        else:
            conn.execute(
                "UPDATE findings SET assessment=? WHERE manifest_id=? AND purl=? AND id=?",
                (json.dumps(assessment), manifest_id, row["purl"], cve),
            )
        touched.add((manifest_id, row["purl"]))
        assessed.append((cve, row["purl"]))
        updated += 1

    # After the whole loop, so a host assessed later in the batch cannot clobber a propagated verdict
    for cve, src_purl in assessed:
        for m_id, p in _propagate_reachability_to_hosts(conn, cve, src_purl):
            touched.add((m_id, p))
    for m_id, p in touched:
        _recompute_effective_statuses_db(conn, m_id, p)
    conn.commit()
    conn.close()
    msg = f"assess-batch: updated {updated} finding(s)"
    if preserved:
        msg += f"; preserved {preserved} component_fixed finding(s)"
    print(msg, file=sys.stderr)
    return 0


# ---------------------------------------------------------------------------
# investigate
# ---------------------------------------------------------------------------

def _parse_infected_files(items):
    """Parse --infected-file values into {path, sha256} dicts (or a bare-path string when no hash is
    available, per the agent's non-sha256-algorithm case). Malformed input is REJECTED with a
    ValueError rather than stored: a serialized dict/JSON object (an easy investigator mistake that
    the report would otherwise render verbatim) or a broken sha256 suffix. So bad data never reaches
    the plan in the first place."""
    out = []
    for item in (items or []):
        m = re.match(r'^(.*)\|sha256:([0-9a-f]{64})$', item, re.DOTALL)
        if m:
            out.append({"path": m.group(1), "sha256": m.group(2)})
            continue
        if item.strip()[:1] in "{[":
            raise ValueError(
                f"--infected-file {item!r} looks like a serialized object -- pass the "
                "'path|sha256:hash' format (one flag per file), or a bare path when no sha256 is available")
        if "|sha256:" in item:
            raise ValueError(
                f"--infected-file {item!r} has a malformed sha256 -- expected 'path|sha256:<64 hex chars>'")
        out.append(item)
    return out


def cmd_investigate(args) -> int:
    for site in (args.call_site or []):
        if "," in site:
            print(
                f"Error: --call-site {site!r} contains a comma — pass one --call-site flag per location, not a CSV list",
                file=sys.stderr,
            )
            sys.exit(1)
    for ind in (args.indicator or []):
        if ind not in MALWARE_INDICATORS:
            print(
                f"Error: unknown indicator {ind!r} — valid: {sorted(MALWARE_INDICATORS)}",
                file=sys.stderr,
            )
            sys.exit(1)

    db_path = Path(args.plan)
    conn    = _open_db(db_path)
    row     = _get_finding_row(conn, args.manifest, args.purl, args.cve)

    try:
        infected_files = _parse_infected_files(args.infected_file)
    except ValueError as e:
        print(f"Error: {e}", file=sys.stderr)
        sys.exit(1)

    investigation = {
        "investigated_at": _now_iso(),
        "infected_files":  infected_files,
        "call_sites":      args.call_site or [],
        "indicators":      args.indicator or [],
        "exposure":        args.exposure or "",
        "notes":           args.notes or "",
    }

    conn.execute(
        "UPDATE findings SET investigation=? WHERE manifest_id=? AND purl=? AND id=?",
        (json.dumps(investigation), args.manifest, row["purl"], args.cve),
    )
    conn.commit()
    conn.close()
    print(f"Investigation recorded: {args.cve} in {args.purl}", file=sys.stderr)
    return 0


# ---------------------------------------------------------------------------
# triage
# ---------------------------------------------------------------------------

def _triage_severity_rank(triage: "dict | None") -> int:
    """Rank a triage verdict by how much residual risk it leaves, so a rollup host reachable from
    MULTIPLE sources takes the WORST source (order-independent) rather than whichever verdict
    happened to propagate last. Higher = more severe. `None` (untriaged) sorts below every real
    verdict so a host's first propagated verdict always lands.

    The triage column carries `severity_adjustment` (UNCHANGED = reachable/kept, DOWNGRADED = not
    reachable) and, when present, a `reachability.state` — both are consulted."""
    if not triage:
        return -1
    verdict = (triage.get("verdict") or "").upper()
    if verdict in ("FALSE_POSITIVE", "NOT_CVE"):
        return 0
    reach = ((triage.get("reachability") or {}).get("state") or "").lower()
    sev = (triage.get("severity_adjustment") or "").upper()
    if reach == "exploitable" or sev == "UNCHANGED":
        return 3
    if reach == "not_affected" or sev == "DOWNGRADED":
        return 1
    return 2


def _propagate_triage_to_hosts(conn, cve: str, src_purl: str, triage_json: str) -> "list[tuple[str, str]]":
    """Copy a triage verdict to every transitive HOST finding for the same CVE — a finding on a
    *different* package whose `assessment.transitive_sources` lists `src_purl` (rl-protect rolls a
    transitive CVE up to the host; triaging the source must carry to the host). Returns the list of
    (manifest_id, purl) hosts updated so the caller recomputes their effective_status. Shared by
    cmd_triage AND cmd_triage_batch so batch triage propagates identically to single triage.

    **Worst-source-wins.** A host reachable from several sources (e.g. certifi rolled up via BOTH
    httpx and requests) must reflect its MOST-severe source, not whichever was triaged last. So a
    source verdict only overwrites the host when it is strictly more severe than what the host
    already carries — making the outcome order-independent and never downgrading an exploitable
    host to a benign sibling's verdict."""
    src_base = src_purl.split("?")[0]
    incoming_rank = _triage_severity_rank(json.loads(triage_json) if triage_json else None)
    hosts = []
    for host_row in conn.execute(
        "SELECT manifest_id, purl, assessment, triage FROM findings WHERE id=? AND purl!=?",
        (cve, src_purl),
    ).fetchall():
        host_sources = (json.loads(host_row["assessment"]).get("transitive_sources") or [])
        if not any(s.split("?")[0] == src_base for s in host_sources):
            continue
        cur_rank = _triage_severity_rank(json.loads(host_row["triage"]) if host_row["triage"] else None)
        if incoming_rank <= cur_rank:
            continue
        conn.execute(
            "UPDATE findings SET triage=? WHERE manifest_id=? AND purl=? AND id=?",
            (triage_json, host_row["manifest_id"], host_row["purl"], cve),
        )
        hosts.append((host_row["manifest_id"], host_row["purl"]))
    return hosts


def _reach_severity_rank(state: "str | None") -> int:
    """Rank a reachability STATE by residual risk, for worst-source-wins propagation of reachability
    onto rollup hosts. exploitable = worst; not_affected = resolved; in_triage / None / unknown =
    undetermined, sorting below every real verdict so a host's first real reachability always lands.
    Distinct from `_triage_severity_rank`, which ranks the triage VERDICT (severity_adjustment)."""
    s = (state or "").lower()
    if s == "exploitable":
        return 2
    if s == "not_affected":
        return 1
    return -1


def _propagate_reachability_to_hosts(conn, cve: str, src_purl: str) -> "list[tuple[str, str]]":
    """Copy a source finding's `assessment.reachability` onto every transitive HOST finding of the
    same CVE (a different package whose `assessment.transitive_sources` lists `src_purl`). This is the
    reachability twin of `_propagate_triage_to_hosts`: that helper carries only the `triage` column
    (the verdict), but the package badge / effective_status read `assessment.reachability` (via
    `_is_not_reachable`), so without this a rollup host is left `in_triage` and held at WARN even
    though its propagated verdict says not-reachable (the CVE row shows NOT REACHABLE while the badge
    shows WARN -- the exact split this closes). A CVE-global carry, like the triage propagation twin.

    **Worst-source-wins, order-independent** (same guard as the triage twin): overwrite a host only
    when the source's reachability is strictly MORE severe than what the host already carries, and
    never weaken a host's own `exploitable` or `component_fixed` (a graph fact). So an exploitable
    source escalates a benign host, a not_affected source clears an undetermined (`in_triage`) host,
    and neither can downgrade a host already reachable. A `source:` marker records the provenance."""
    src_row = conn.execute(
        "SELECT assessment FROM findings WHERE id=? AND purl=?", (cve, src_purl),
    ).fetchone()
    if not src_row:
        return []
    src_reach = (json.loads(src_row["assessment"]).get("reachability") or {})
    src_state = src_reach.get("state")
    if not src_state or src_state == "in_triage":
        return []
    incoming_rank = _reach_severity_rank(src_state)
    src_base = src_purl.split("?")[0]
    hosts = []
    for host_row in conn.execute(
        "SELECT manifest_id, purl, assessment FROM findings WHERE id=? AND purl!=?",
        (cve, src_purl),
    ).fetchall():
        host_assess   = json.loads(host_row["assessment"])
        host_sources  = host_assess.get("transitive_sources") or []
        if not any(s.split("?")[0] == src_base for s in host_sources):
            continue
        host_reach = host_assess.get("reachability") or {}
        if _reach_is_component_fixed(host_reach):
            continue
        if _reach_severity_rank(host_reach.get("state")) >= incoming_rank:
            continue
        propagated = dict(src_reach)
        propagated["source"] = src_base
        host_assess["reachability"] = propagated
        conn.execute(
            "UPDATE findings SET assessment=? WHERE manifest_id=? AND purl=? AND id=?",
            (json.dumps(host_assess), host_row["manifest_id"], host_row["purl"], cve),
        )
        hosts.append((host_row["manifest_id"], host_row["purl"]))
    return hosts


def _propagate_acceptance_to_hosts(conn, cve: str, src_purl: str, remediation_json) -> "list[tuple[str, str]]":
    """The remediation twin of _propagate_triage_to_hosts: a risk-acceptance applied to a CVE at its
    SOURCE package is CVE-GLOBAL -- it accepts the CVE everywhere rl-protect rolled it up. Copy the
    acceptance to every transitive HOST finding for the same CVE (a *different* package whose
    assessment.transitive_sources lists src_purl), so a rollup host is never left counted/badged
    active while its source is accepted (the class of bug where the dashboard tiles + host badge
    disagreed with the accepted source card). Pass remediation_json=None to CLEAR (the revert path).

    Conservative: on accept it only writes hosts with no remediation yet (or already accepted_risk),
    never clobbering an independent host remediation; on clear it only touches hosts we accepted.
    Returns the (manifest_id, purl) hosts updated so the caller recomputes their effective_status."""
    src_base = src_purl.split("?")[0]
    hosts = []
    for host_row in conn.execute(
        "SELECT manifest_id, purl, assessment, remediation FROM findings WHERE id=? AND purl!=?",
        (cve, src_purl),
    ).fetchall():
        host_sources = (json.loads(host_row["assessment"]).get("transitive_sources") or [])
        if not any(s.split("?")[0] == src_base for s in host_sources):
            continue
        cur = json.loads(host_row["remediation"]) if host_row["remediation"] else None
        if remediation_json is None:
            if not cur or cur.get("status") != "accepted_risk":
                continue
        elif cur and cur.get("status") != "accepted_risk":
            continue
        conn.execute(
            "UPDATE findings SET remediation=? WHERE manifest_id=? AND purl=? AND id=?",
            (remediation_json, host_row["manifest_id"], host_row["purl"], cve),
        )
        hosts.append((host_row["manifest_id"], host_row["purl"]))
    return hosts


def _env_metrics_error(conn, metrics) -> "str | None":
    """Shape-check the triager's threat-model CVSS metrics and require every quote to appear in
    the plan's CURRENT threat model, so a metric can only be backed by what the user wrote. The
    render re-checks the quotes (cvss_calc.environmental), so a later model edit drops a metric
    whose quote no longer matches."""
    err = cvss_calc.validate_tm_metrics(metrics)
    if err:
        return err
    row = conn.execute("SELECT value FROM plan_meta WHERE key='threat_model'").fetchone()
    model = json.loads(row["value"]) if row and row["value"] else ""
    if metrics and not (model or "").strip():
        return "env_metrics need a threat model, and this plan has none (plan.py modeling returns an empty string)"
    norm = cvss_calc._norm(model)
    for i, m in enumerate(metrics):
        if cvss_calc._norm(m["quote"]) not in norm:
            return f"env_metrics[{i}].quote is not a verbatim quote from the threat model: {m['quote']!r}"
    return None


def cmd_triage(args) -> int:
    data: dict = {
        "verdict":             args.verdict,
        "severity_adjustment": args.severity_adjustment,
    }

    if args.cvss_score is not None:
        data["cvss"] = {
            "version": args.cvss_version,
            "score":   args.cvss_score,
            "vector":  args.cvss_vector,
        }
    if args.epss_score is not None:
        data["epss"] = {
            "score":      args.epss_score,
            "percentile": args.epss_percentile,
        }
    if args.exploit:
        data["exploit"] = args.exploit
    if args.affected_range is not None:
        ar = args.affected_range
        first_token = ar.split()[0] if ar.split() else ""
        if first_token and first_token[0].isalpha() and not re.match(r"[vV]\d", first_token):
            print(
                f"Error: --affected-range must be a version expression only (e.g. '>= 2021.5.30, < 2024.7.4') — "
                f"got {ar!r}. Do not include package names.",
                file=sys.stderr,
            )
            sys.exit(1)
        data["affected_range"] = ar
    if args.fix_version is not None:
        fv = args.fix_version
        if " " in fv:
            print(
                f"Error: --fix-version must be a bare version string (e.g. '2024.7.4') — "
                f"got {fv!r}. Do not include package names or parentheticals.",
                file=sys.stderr,
            )
            sys.exit(1)
        data["fix_version"] = fv
    if args.fix_version_revised is not None:
        fvr = args.fix_version_revised
        if " " in fvr:
            print(
                f"Error: --fix-version-revised must be a bare version string — got {fvr!r}.",
                file=sys.stderr,
            )
            sys.exit(1)
        data["fix_version_revised"] = fvr
    if args.notes is not None:
        data["notes"] = args.notes
    if args.env_json is not None:
        try:
            data["env_metrics"] = json.loads(args.env_json)
        except json.JSONDecodeError as exc:
            print(f"Error: invalid JSON in --env-json: {exc}", file=sys.stderr)
            sys.exit(1)

    if args.source:
        sources = []
        for raw in args.source:
            try:
                src = json.loads(raw)
            except json.JSONDecodeError as exc:
                print(f"Error: invalid JSON in --source: {exc}", file=sys.stderr)
                sys.exit(1)
            sources.append(src)
        err = _validate_sources(sources)
        if err:
            print(f"Error: {err}", file=sys.stderr)
            sys.exit(1)
        data["sources"] = sources

    db_path = Path(args.plan)
    conn    = _open_db(db_path)
    if "env_metrics" in data:
        err = _env_metrics_error(conn, data["env_metrics"])
        if err:
            print(f"Error: {err}", file=sys.stderr)
            sys.exit(1)
    row     = _get_finding_row(conn, args.manifest, args.purl, args.cve)

    triage = json.loads(row["triage"]) if row["triage"] else {}
    triage.update(data)
    _drop_unreachable_fix(triage, row["purl"])
    if "triaged_at" not in triage:
        triage["triaged_at"] = _now_iso()

    triage_json = json.dumps(triage)
    conn.execute(
        "UPDATE findings SET triage=? WHERE manifest_id=? AND purl=? AND id=?",
        (triage_json, args.manifest, row["purl"], args.cve),
    )
    _recompute_effective_statuses_db(conn, args.manifest, args.purl)

    host_keys = set(_propagate_triage_to_hosts(conn, args.cve, row["purl"], triage_json))
    host_keys.update(_propagate_reachability_to_hosts(conn, args.cve, row["purl"]))
    for m_id, p in host_keys:
        _recompute_effective_statuses_db(conn, m_id, p)
        print(f"Triage propagated: {args.cve} → {p}", file=sys.stderr)

    conn.execute("UPDATE plan_meta SET value=? WHERE key='triaged_at'", (_now_iso(),))
    conn.commit()
    conn.close()
    print(f"Triage updated: {args.cve} in {args.purl}", file=sys.stderr)
    return 0


# ---------------------------------------------------------------------------
# remediate
# ---------------------------------------------------------------------------

def _package_develop_only(conn: sqlite3.Connection, manifest_id: str, purl: str) -> bool:
    row = conn.execute("SELECT scenarios FROM packages WHERE manifest_id=? AND purl=?", (manifest_id, purl)).fetchone()
    try:
        return bool(row and row["scenarios"]) and _develop_only(json.loads(row["scenarios"]))
    except ValueError:  # an unreadable column reads as not reported
        return False


def _apply_deferral(conn: sqlite3.Connection, manifest_id: str, row: sqlite3.Row, rem: dict,
                    deferred: object, sets_status: bool) -> None:
    if deferred is None:
        if sets_status or rem.get("deferred") is None:
            rem.pop("deferred", None)
        return
    if deferred not in REMEDIATE_DEFERRALS:
        print(f"Error: invalid deferred '{deferred}' — must be one of: {sorted(REMEDIATE_DEFERRALS)}", file=sys.stderr)
        sys.exit(1)
    if (rem.get("status") != "skipped" or rem.get("action") != "none" or row["type"] != "vulnerability"
            or not _package_develop_only(conn, manifest_id, row["purl"])):
        print("Error: a develop_only deferral records status skipped and action none on a vulnerability "
              "of a package whose scenarios is exactly [\"develop\"]", file=sys.stderr)
        sys.exit(1)
    rem["deferred"] = deferred
    rem["summary"] = REMEDIATE_DEFERRALS[deferred]


def cmd_remediate(args) -> int:
    if args.summary is None:
        print(
            f"Warning: --summary not provided for {args.cve}. "
            "Always include a summary — it is the human-readable record in the report.",
            file=sys.stderr,
        )
    db_path = Path(args.plan)
    conn    = _open_db(db_path)
    row     = _get_finding_row(conn, args.manifest, args.purl, args.cve)

    rem = json.loads(row["remediation"]) if row["remediation"] else {"diff": []}

    rem["status"] = args.status
    rem["action"] = args.action
    if args.old_version is not None:
        rem["old_version"] = args.old_version
    if args.new_version is not None:
        rem["new_version"] = args.new_version
    if args.blocker is not None:
        rem["blocker"] = args.blocker
    if args.compensating_control:
        rem["compensating_controls"] = args.compensating_control
    if args.rescan_recommendation is not None:
        rem["rescan"] = {"recommendation": args.rescan_recommendation}
    if args.notes is not None:
        rem["notes"] = args.notes
    if args.summary is not None:
        rem["summary"] = args.summary
    if args.acceptance is not None:
        try:
            rem["acceptance"] = json.loads(args.acceptance)
        except json.JSONDecodeError as exc:
            print(f"Error: invalid JSON in --acceptance: {exc}", file=sys.stderr)
            sys.exit(1)

    if args.diff is not None:
        try:
            diff_obj = json.loads(args.diff)
        except json.JSONDecodeError as exc:
            print(f"Error: invalid JSON in --diff: {exc}", file=sys.stderr)
            sys.exit(1)
        rem.setdefault("diff", [])
        if isinstance(diff_obj, list):
            rem["diff"].extend(diff_obj)
        else:
            rem["diff"].append(diff_obj)

    if args.diff_file is not None:
        try:
            diff_obj = json.loads(Path(args.diff_file).read_text(encoding="utf-8"))
        except OSError as exc:
            print(f"Error: cannot read --diff-file: {exc}", file=sys.stderr)
            sys.exit(1)
        except json.JSONDecodeError as exc:
            print(f"Error: invalid JSON in --diff-file: {exc}", file=sys.stderr)
            sys.exit(1)
        rem.setdefault("diff", [])
        if isinstance(diff_obj, list):
            rem["diff"].extend(diff_obj)
        else:
            rem["diff"].append(diff_obj)

    if args.remediated_at:
        rem["remediated_at"] = args.remediated_at
    if "remediated_at" not in rem:
        rem["remediated_at"] = _now_iso()
    _apply_deferral(conn, args.manifest, row, rem, args.deferred, sets_status=True)

    conn.execute(
        "UPDATE findings SET remediation=? WHERE manifest_id=? AND purl=? AND id=?",
        (json.dumps(rem), args.manifest, row["purl"], args.cve),
    )
    _recompute_effective_statuses_db(conn, args.manifest, row["purl"])
    if rem.get("status") == "accepted_risk":
        for m_id, p in _propagate_acceptance_to_hosts(conn, args.cve, row["purl"], json.dumps(rem)):
            _recompute_effective_statuses_db(conn, m_id, p)
            print(f"Acceptance propagated: {args.cve} → {p}", file=sys.stderr)
    conn.commit()
    conn.close()
    print(f"Remediation updated: {args.cve} in {args.purl}", file=sys.stderr)
    return 0


# ---------------------------------------------------------------------------
# revert
# ---------------------------------------------------------------------------

def cmd_revert(args) -> int:
    """Revert a finding's risk-acceptance overlay: clear its remediation stamp so the finding
    renders active again. This is the plan side of "Revert Changes" for an Accept — a render
    overlay, so no re-scan. Guarded to accepted_risk only: a Downgrade revert is a profile +
    re-scan operation (handled by the skill, not here), and a resolved (fixed) remediation is
    out of revert scope, so we refuse to wipe it."""
    db_path = Path(args.plan)
    conn    = _open_db(db_path)
    row     = _get_finding_row(conn, args.manifest, args.purl, args.cve)
    rem     = json.loads(row["remediation"]) if row["remediation"] else {}
    status  = rem.get("status")
    if status != "accepted_risk":
        print(f"Error: {args.cve} on {args.purl} is not accepted_risk "
              f"(status={status or 'none'}); nothing to revert", file=sys.stderr)
        sys.exit(1)
    conn.execute(
        "UPDATE findings SET remediation=NULL WHERE manifest_id=? AND purl=? AND id=?",
        (args.manifest, row["purl"], args.cve),
    )
    _recompute_effective_statuses_db(conn, args.manifest, row["purl"])
    for m_id, p in _propagate_acceptance_to_hosts(conn, args.cve, row["purl"], None):
        _recompute_effective_statuses_db(conn, m_id, p)
        print(f"Acceptance revert propagated: {args.cve} → {p}", file=sys.stderr)
    conn.commit()
    conn.close()
    print(f"Reverted acceptance: {args.cve} in {args.purl}", file=sys.stderr)
    return 0


# ---------------------------------------------------------------------------
# accept-governance
# ---------------------------------------------------------------------------

def cmd_accept_governance(args) -> int:
    """Stamp (or, with --clear, remove) an acceptance overlay on a package's *blocked* governance
    entries. A governance acceptance is OUR overlay (like a CVE acceptance) — recomputed at render,
    no re-scan: the report renders the block ACCEPTED and stops forcing REJECT. Governance is
    package-level (not a finding), so this writes/removes `acceptance` on its blocked entries (--entry
    names them; unnamed never stamps an AI rejection). --clear is the revert path (drops the overlay)."""
    db_path = Path(args.plan)
    conn    = _open_db(db_path)
    if not args.clear and not (args.statement and args.author and args.reason):
        print("Error: --statement, --author and --reason are required (omit only with --clear)",
              file=sys.stderr)
        sys.exit(1)
    audit   = {"author": args.author, "reason": args.reason,
               "timestamp": args.timestamp or _now_iso()}

    def _canon(p):
        return (p or "").split("?", 1)[0]

    rows  = conn.execute(
        "SELECT manifest_id, purl, governance FROM packages WHERE manifest_id=?",
        (args.manifest,),
    ).fetchall()
    want  = _canon(args.purl)
    match = next((r for r in rows if _canon(r["purl"]) == want), None)
    if match is None:
        print(f"Error: package matching '{args.purl}' not found in manifest '{args.manifest}'",
              file=sys.stderr)
        sys.exit(1)

    gov = json.loads(match["governance"]) if match["governance"] else []
    acc = {"statement": args.statement, "audit": audit}
    wanted = {_governance_key(key) for key in args.entry} if args.entry else None
    n = 0
    for g in gov:
        if g.get("status") != "blocked":
            continue
        if wanted is not None and _governance_entry_key(g) not in wanted:
            continue
        if args.clear:
            if g.pop("acceptance", None) is not None:
                n += 1
        elif wanted is not None or g.get("kind") != AI_CODE_INTENT_KIND:
            g["acceptance"] = acc
            n += 1
    if n == 0:
        msg = ("no accepted governance entry to revert on"
               if args.clear else "no blocked governance entry on")
        print(f"Error: {msg} {match['purl']}", file=sys.stderr)
        sys.exit(1)

    conn.execute("UPDATE packages SET governance=? WHERE manifest_id=? AND purl=?",
                 (json.dumps(gov), match["manifest_id"], match["purl"]))
    conn.commit()
    conn.close()
    verb = "reverted" if args.clear else "accepted"
    print(f"Governance {verb}: {n} block(s) on {match['purl']}", file=sys.stderr)
    return 0


# ---------------------------------------------------------------------------
# implement
# ---------------------------------------------------------------------------

IMPLEMENT_PACKAGE_STATUSES = frozenset({"applied", "not_applied", "review", "deferred"})


def _read_json_file(path: str, flag: str):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        print(f"Error: cannot read {flag}: {exc}", file=sys.stderr)
        sys.exit(1)


def cmd_implement(args) -> int:
    db_path = Path(args.plan)
    conn    = _open_db(db_path)

    impl_row = conn.execute("SELECT value FROM plan_meta WHERE key='implementation'").fetchone()
    impl = json.loads(impl_row["value"]) if (impl_row and impl_row["value"]) else {}

    if args.file:
        files_changed = []
        for entry in args.file:
            path_part, sep, change = entry.partition(":")
            files_changed.append({"path": path_part, "change": change if sep else ""})
        impl["files_changed"] = files_changed

    if args.suite or args.passed is not None or args.failed is not None:
        impl["test_results"] = {
            "ran":    True,
            "suite":  args.suite or "",
            "passed": args.passed or 0,
            "failed": args.failed or 0,
            "notes":  args.test_notes or "",
        }

    if getattr(args, "packages_file", None):
        packages = _read_json_file(args.packages_file, "--packages-file")
        if not isinstance(packages, list) or not all(isinstance(p, dict) and p.get("purl") for p in packages):
            print("Error: --packages-file must hold a JSON array of objects each naming a purl", file=sys.stderr)
            return 1
        if any(p.get("status") not in IMPLEMENT_PACKAGE_STATUSES for p in packages):
            print(f"Error: each package status must be one of: {sorted(IMPLEMENT_PACKAGE_STATUSES)}", file=sys.stderr)
            return 1
        impl["packages"] = packages

    if getattr(args, "run_file", None):
        run_info = _read_json_file(args.run_file, "--run-file")
        if not isinstance(run_info, dict):
            print("Error: --run-file must hold a JSON object", file=sys.stderr)
            return 1
        impl["run"] = run_info

    conn.execute("INSERT OR REPLACE INTO plan_meta VALUES ('implementation', ?)", (json.dumps(impl),))
    conn.execute("UPDATE plan_meta SET value=? WHERE key='remediated_at'", (_now_iso(),))
    conn.commit()
    conn.close()
    print("Implementation updated.", file=sys.stderr)
    return 0


# ---------------------------------------------------------------------------
# triage-batch
# ---------------------------------------------------------------------------

def cmd_triage_batch(args) -> int:
    db_path = Path(args.plan)
    entries = _load_batch_data(args)

    conn    = _open_db(db_path)
    updated = 0
    host_keys: set[tuple[str, str]] = set()
    for entry in entries:
        manifest_id = entry.get("manifest_id", "")
        if not manifest_id:
            print("Error: each triage-batch entry must include 'manifest_id'", file=sys.stderr)
            sys.exit(1)
        purl = entry.get("purl", "")
        cve  = entry.get("cve", "")
        data = entry.get("triage", {})

        bad = set(data) - TRIAGE_ALLOWED
        if bad:
            print(f"Error: triage cannot set {sorted(bad)} — allowed: {sorted(TRIAGE_ALLOWED)}", file=sys.stderr)
            sys.exit(1)
        if "verdict" in data and data["verdict"] not in TRIAGE_VERDICTS:
            print(f"Error: invalid verdict '{data['verdict']}' — must be one of: {sorted(TRIAGE_VERDICTS)}", file=sys.stderr)
            sys.exit(1)
        if "severity_adjustment" in data and data["severity_adjustment"] not in SEVERITY_ADJUSTMENTS:
            print(f"Error: invalid severity_adjustment '{data['severity_adjustment']}' — must be one of: {sorted(SEVERITY_ADJUSTMENTS)}", file=sys.stderr)
            sys.exit(1)
        if "sources" in data:
            err = _validate_sources(data["sources"])
            if err:
                print(f"Error: {err}", file=sys.stderr)
                sys.exit(1)
        if "env_metrics" in data:
            err = _env_metrics_error(conn, data["env_metrics"])
            if err:
                print(f"Error: {err} (finding {cve})", file=sys.stderr)
                sys.exit(1)

        row    = _get_finding_row(conn, manifest_id, purl, cve)
        triage = json.loads(row["triage"]) if row["triage"] else {}
        triage.update(data)
        _drop_unreachable_fix(triage, row["purl"])
        if "triaged_at" not in triage:
            triage["triaged_at"] = _now_iso()
        triage_json = json.dumps(triage)
        conn.execute(
            "UPDATE findings SET triage=? WHERE manifest_id=? AND purl=? AND id=?",
            (triage_json, manifest_id, row["purl"], cve),
        )
        host_keys.update(_propagate_triage_to_hosts(conn, cve, row["purl"], triage_json))
        host_keys.update(_propagate_reachability_to_hosts(conn, cve, row["purl"]))
        updated += 1

    seen: set[tuple[str, str]] = set()
    for key in [(e.get("manifest_id", ""), e.get("purl", "")) for e in entries] + list(host_keys):
        if key not in seen:
            _recompute_effective_statuses_db(conn, key[0], key[1])
            seen.add(key)
    conn.execute("UPDATE plan_meta SET value=? WHERE key='triaged_at'", (_now_iso(),))
    conn.commit()
    conn.close()
    print(f"Batch triage updated: {updated} findings", file=sys.stderr)
    return 0


def cmd_triage_fast_bucket(args) -> int:
    conn = _open_db(Path(args.plan))
    conn.execute("BEGIN IMMEDIATE")
    max_priority = _read_triage_scope(conn)
    source_findings = _plan_source_findings(conn, max_priority)
    stamped = 0
    keys: list = []
    host_keys: set = set()
    for row in conn.execute("SELECT manifest_id, purl, id, type, priority, assessment, triage FROM findings WHERE type='vulnerability'").fetchall():
        priority = row["priority"]
        if priority is None or priority <= 1:
            continue
        assessment = json.loads(row["assessment"] or "{}") or {}
        state = (assessment.get("reachability") or {}).get("state")
        if not state or state == "in_triage":
            continue
        triage = json.loads(row["triage"] or "{}") or {}
        if not _finding_owes_verdict(row["type"], assessment, triage, row["id"], source_findings, row["priority"], max_priority):
            continue
        triage["verdict"] = "CONFIRMED"
        triage["severity_adjustment"] = "DOWNGRADED" if state == "not_affected" else "UNCHANGED"
        if not triage.get("notes"):
            triage["notes"] = f"Priority {priority}; triaged from rl-protect assessment without external lookup."
        triage.setdefault("triaged_at", _now_iso())
        triage_json = json.dumps(triage)
        conn.execute(
            "UPDATE findings SET triage=? WHERE manifest_id=? AND purl=? AND id=?",
            (triage_json, row["manifest_id"], row["purl"], row["id"]),
        )
        host_keys.update(_propagate_triage_to_hosts(conn, row["id"], row["purl"], triage_json))
        host_keys.update(_propagate_reachability_to_hosts(conn, row["id"], row["purl"]))
        keys.append((row["manifest_id"], row["purl"]))
        stamped += 1
    for key in dict.fromkeys(keys + sorted(host_keys)):
        _recompute_effective_statuses_db(conn, key[0], key[1])
    if stamped:
        conn.execute("UPDATE plan_meta SET value=? WHERE key='triaged_at'", (_now_iso(),))
    conn.commit()
    conn.close()
    print(f"triage-fast-bucket: stamped {stamped} finding(s)", file=sys.stderr)
    return 0


# ---------------------------------------------------------------------------
# remediate-batch
# ---------------------------------------------------------------------------

def cmd_remediate_batch(args) -> int:
    db_path = Path(args.plan)
    entries = _load_batch_data(args)

    conn    = _open_db(db_path)
    updated = 0
    host_keys: set[tuple[str, str]] = set()
    for entry in entries:
        manifest_id = entry.get("manifest_id", "")
        if not manifest_id:
            print("Error: each remediate-batch entry must include 'manifest_id'", file=sys.stderr)
            sys.exit(1)
        purl = entry.get("purl", "")
        cve  = entry.get("cve", "")
        data = entry.get("remediation", {})

        bad = set(data) - REMEDIATE_ALLOWED
        if bad:
            print(f"Error: remediate cannot set {sorted(bad)} — allowed: {sorted(REMEDIATE_ALLOWED)}", file=sys.stderr)
            sys.exit(1)
        if "status" in data and data["status"] not in REMEDIATE_STATUSES:
            print(f"Error: invalid status '{data['status']}' — must be one of: {sorted(REMEDIATE_STATUSES)}", file=sys.stderr)
            sys.exit(1)
        if "action" in data and data["action"] not in REMEDIATE_ACTIONS:
            print(f"Error: invalid action '{data['action']}' — must be one of: {sorted(REMEDIATE_ACTIONS)}", file=sys.stderr)
            sys.exit(1)

        row = _get_finding_row(conn, manifest_id, purl, cve)
        rem = json.loads(row["remediation"]) if row["remediation"] else {"diff": []}
        for key, value in data.items():
            if key == "diff":
                rem.setdefault("diff", [])
                if isinstance(value, list):
                    rem["diff"].extend(value)
                else:
                    rem["diff"].append(value)
            else:
                rem[key] = value
        if "remediated_at" not in rem:
            rem["remediated_at"] = _now_iso()
        _apply_deferral(conn, manifest_id, row, rem, data.get("deferred"), sets_status="status" in data)
        conn.execute(
            "UPDATE findings SET remediation=? WHERE manifest_id=? AND purl=? AND id=?",
            (json.dumps(rem), manifest_id, row["purl"], cve),
        )
        updated += 1
        if rem.get("status") == "accepted_risk":
            host_keys.update(_propagate_acceptance_to_hosts(conn, cve, row["purl"], json.dumps(rem)))

    seen: set[tuple[str, str]] = set()
    for entry in entries:
        key = (entry.get("manifest_id", ""), entry.get("purl", ""))
        if key not in seen:
            _recompute_effective_statuses_db(conn, key[0], key[1])
            seen.add(key)
    for key in host_keys:
        if key not in seen:
            _recompute_effective_statuses_db(conn, key[0], key[1])
            seen.add(key)
    conn.commit()
    conn.close()
    print(f"Batch remediation updated: {updated} findings", file=sys.stderr)
    return 0


# ---------------------------------------------------------------------------
# findings (compact listing)
# ---------------------------------------------------------------------------

def cmd_findings(args) -> int:
    db_path = Path(args.plan)
    conn    = _open_db(db_path)

    query  = """
        SELECT f.manifest_id, f.purl, f.id, f.type, f.priority, f.label,
               f.assessment, f.triage, f.remediation, f.investigation,
               p.recommendation
        FROM findings f
        JOIN packages p ON f.manifest_id = p.manifest_id AND f.purl = p.purl
        WHERE 1=1
    """
    params: list = []
    if args.manifest:
        query += " AND f.manifest_id = ?"
        params.append(args.manifest)
    if args.purl:
        query += " AND instr(f.purl, ?) > 0"
        params.append(args.purl)

    max_priority = None if args.purl else _read_triage_scope(conn)
    source_findings = _plan_source_findings(conn, max_priority)

    results = []
    for row in conn.execute(query, params):
        triage       = json.loads(row["triage"])       if row["triage"]       else None
        remediation  = json.loads(row["remediation"])  if row["remediation"]  else None
        investigation = json.loads(row["investigation"]) if row["investigation"] else None

        if args.unresolved     and remediation  is not None: continue
        if args.uninvestigated and investigation is not None: continue

        assessment = json.loads(row["assessment"])

        if args.untriaged and not _finding_owes_verdict(row["type"], assessment, triage, row["id"], source_findings, row["priority"], max_priority):
            continue
        cvss  = assessment.get("cvss") or {}
        reach = assessment.get("reachability") or {}

        results.append({
            "manifest_id":        row["manifest_id"],
            "purl":               row["purl"],
            "recommendation":     row["recommendation"],
            "id":                 row["id"],
            "type":               row["type"],
            "priority":           row["priority"],
            "label":              row["label"],
            "cvss":               cvss.get("score"),
            "exploit":            assessment.get("exploit") or [],
            "reachability":       reach.get("state"),
            "triage_verdict":     triage.get("verdict")          if triage      else None,
            "triage_fix":         triage.get("fix_version")      if triage      else None,
            "triage_fix_revised": triage.get("fix_version_revised") if triage   else None,
            "remediation_status":   remediation.get("status")      if remediation else None,
            "investigated":         investigation is not None,
            "transitive_sources":   assessment.get("transitive_sources"),
        })

    conn.close()
    print(json.dumps(results, indent=2))
    return 0


# ---------------------------------------------------------------------------
# finding (single finding detail)
# ---------------------------------------------------------------------------

def cmd_finding(args) -> int:
    db_path = Path(args.plan)
    conn    = _open_db(db_path)

    row = conn.execute("""
        SELECT f.*, p.recommendation FROM findings f
        JOIN packages p ON f.manifest_id = p.manifest_id AND f.purl = p.purl
        WHERE f.manifest_id = ?
          AND (f.purl = ? OR f.purl LIKE ? ESCAPE '\\' OR instr(f.purl, ?) > 0)
          AND f.id = ?
    """, (args.manifest, args.purl, _qualified_like(args.purl), args.purl, args.cve)).fetchone()

    if row is None:
        print(
            f"Error: finding '{args.cve}' not found in manifest '{args.manifest}' package matching '{args.purl}'",
            file=sys.stderr,
        )
        conn.close()
        sys.exit(1)

    print(json.dumps({
        "manifest_id":    row["manifest_id"],
        "purl":           row["purl"],
        "recommendation": row["recommendation"],
        "finding": {
            "id":           row["id"],
            "type":         row["type"],
            "priority":     row["priority"],
            "label":        row["label"],
            "assessment":   json.loads(row["assessment"]),
            "triage":       json.loads(row["triage"])       if row["triage"]       else None,
            "remediation":  json.loads(row["remediation"])  if row["remediation"]  else None,
            "investigation":json.loads(row["investigation"]) if row["investigation"] else None,
        },
    }, indent=2))
    conn.close()
    return 0


# ---------------------------------------------------------------------------
# export
# ---------------------------------------------------------------------------

def cmd_export(args) -> int:
    db_path = Path(args.plan)
    conn    = _open_db(db_path)

    meta = {row["key"]: row["value"] for row in conn.execute("SELECT key, value FROM plan_meta")}

    warnings: dict = {}
    for r in conn.execute("SELECT manifest_id, text FROM manifest_warnings ORDER BY rowid"):
        warnings.setdefault(r["manifest_id"], []).append(r["text"])
    manifests = [
        {"id": r["id"], "file": r["file"], "report": r["report"], "assessed_at": r["assessed_at"],
         "source": r["source"], "warnings": warnings.get(r["id"], [])}
        for r in conn.execute("SELECT id, file, report, assessed_at, source FROM manifests ORDER BY rowid")
    ]

    packages = []
    for pkg_row in conn.execute("SELECT * FROM packages ORDER BY rowid"):
        findings = []
        for f_row in conn.execute(
            "SELECT * FROM findings WHERE manifest_id=? AND purl=? ORDER BY rowid",
            (pkg_row["manifest_id"], pkg_row["purl"]),
        ):
            _assessment = json.loads(f_row["assessment"])
            findings.append({
                "id":                f_row["id"],
                "type":              f_row["type"],
                "priority":          f_row["priority"],
                "label":             f_row["label"],
                "assessment":        _assessment,
                "triage":            json.loads(f_row["triage"])       if f_row["triage"]       else None,
                "remediation":       json.loads(f_row["remediation"])  if f_row["remediation"]  else None,
                "investigation":     json.loads(f_row["investigation"]) if f_row["investigation"] else None,
                "transitive_sources": _assessment.get("transitive_sources"),
            })
        packages.append({
            "purl":             pkg_row["purl"],
            "manifest_id":      pkg_row["manifest_id"],
            "recommendation":   pkg_row["recommendation"],
            "effective_status": pkg_row["effective_status"],
            "license":          pkg_row["license"],
            "published":        pkg_row["published"],
            "removed":          bool(pkg_row["removed"]),
            "quarantined":      bool(pkg_row["quarantined"]),
            "report_url":       pkg_row["report_url"],
            "dependencies":     json.loads(pkg_row["dependencies"]     or "[]"),
            "governance":       json.loads(pkg_row["governance"]       or "[]"),
            "classifications":  json.loads(pkg_row["classifications"]  or "[]"),
            "overrides":        json.loads(pkg_row["overrides"]        or "[]"),
            "safe_assessment":  json.loads(pkg_row["safe_assessment"]  or "{}"),
            "policy_violations": json.loads(pkg_row["policy_violations"] or "{}"),
            "indicators":        json.loads(pkg_row["indicators"]        or "[]"),
            "version_options":  json.loads(pkg_row["version_options"]   or "null"),
            "op_risk":          json.loads(pkg_row["op_risk"]           or "null"),
            "provenance":       json.loads(pkg_row["provenance"]        or "null"),
            "artifact":         pkg_row["artifact"] or "",
            "target_miss":      None if pkg_row["target_miss"] is None else bool(pkg_row["target_miss"]),
            "scenarios":        json.loads(pkg_row["scenarios"]) if pkg_row["scenarios"] else None,
            "ai_code_intent":   pkg_row["ai_code_intent"],
            "findings":         findings,
        })

    conn.close()

    triaged_at    = meta.get("triaged_at")    or None
    remediated_at = meta.get("remediated_at") or None
    impl_raw      = meta.get("implementation")

    profile_raw = meta.get("profile")
    recipe_raw  = meta.get("recipe")
    threat_model_raw = meta.get("threat_model")
    plan = {
        "analysis": {
            "schema": int(meta.get("schema_version", 2)),
            "profile": json.loads(profile_raw) if profile_raw else None,
            "recipe": json.loads(recipe_raw) if recipe_raw else None,
            "threat_model": json.loads(threat_model_raw) if threat_model_raw else "",
            "triage_scope": _json_or_none(meta.get("triage_scope")),
            "report": {
                "project":       meta.get("project", ""),
                "manifests":     manifests,
                "triaged_at":    triaged_at,
                "remediated_at": remediated_at,
            },
            "summary":        _compute_summary(packages),
            "packages":       packages,
            "implementation": json.loads(impl_raw) if impl_raw else None,
        }
    }

    if args.output:
        Path(args.output).write_text(json.dumps(plan, indent=4, ensure_ascii=False) + "\n", encoding="utf-8")
        print(f"Exported: {args.output}", file=sys.stderr)
    else:
        sys.stdout.write(json.dumps(plan, separators=(",", ":"), ensure_ascii=False) + "\n")
    return 0


# ---------------------------------------------------------------------------
# indicators
# ---------------------------------------------------------------------------

def cmd_indicators(args) -> int:
    conn = _open_db(Path(args.plan))
    rows = conn.execute(
        "SELECT purl, indicators FROM packages WHERE purl=? OR purl LIKE ? ESCAPE '\\' OR instr(purl,?)>0",
        (args.purl, _qualified_like(args.purl), args.purl)
    ).fetchall()
    conn.close()
    merged: list = []
    seen: set = set()
    for row in rows:
        for ind in json.loads(row["indicators"] or "[]"):
            key = ind if isinstance(ind, str) else json.dumps(ind, sort_keys=True)
            if key not in seen:
                seen.add(key)
                merged.append(ind)
    print(json.dumps(merged))
    return 0


# ---------------------------------------------------------------------------
# locate
# ---------------------------------------------------------------------------

def cmd_drop_manifest(args) -> int:
    """Remove all data for a manifest from the plan."""
    conn = _open_db(Path(args.plan))
    mid = args.manifest
    row = conn.execute("SELECT id, file FROM manifests WHERE id = ?", (mid,)).fetchone()
    if not row:
        print(f"Error: manifest {mid} not found in plan", file=sys.stderr)
        return 1
    with conn:
        conn.execute("DELETE FROM findings WHERE manifest_id = ?", (mid,))
        conn.execute("DELETE FROM packages WHERE manifest_id = ?", (mid,))
        conn.execute("DELETE FROM manifest_warnings WHERE manifest_id = ?", (mid,))
        conn.execute("DELETE FROM manifests WHERE id = ?", (mid,))
    print(f"Dropped manifest {mid} ({row['file']}) from {args.plan}")
    return 0


def cmd_acceptance(args) -> int:
    conn = _open_db(Path(args.plan))
    row  = conn.execute("SELECT value FROM plan_meta WHERE key='acceptance_rules'").fetchone()
    conn.close()
    print(json.dumps(json.loads(row["value"]) if row and row["value"] else {}))
    return 0


def cmd_modeling(args) -> int:
    """Print the project's threat model (free-text prose) stored in the plan, or "" if none.
    General judgment context for the triager — the counterpart to acceptance's targeted rules."""
    conn = _open_db(Path(args.plan))
    row  = conn.execute("SELECT value FROM plan_meta WHERE key='threat_model'").fetchone()
    conn.close()
    print(json.dumps(json.loads(row["value"]) if row and row["value"] else ""))
    return 0


def _sync_profile_meta(conn, inner) -> "tuple[int, bool]":
    """(Re)load the profile-derived, non-scan settings into plan_meta so the plan's cached copy is
    an exact mirror of the profile: `acceptance` -> acceptance_rules, `modeling` -> threat_model, and
    the full profile `content` (so render-time features that read the profile -- e.g. the disabled-
    assessment cards, which key off configuration.policy.assessments.<cat>.ignored -- reflect the edit
    immediately, without a plan rebuild). Sets them to the profile's CURRENT values -- including an
    empty {} / "" when a rule or the model was removed -- so a removal is reflected too. Pure RELOAD:
    it never applies anything to findings (no stamping, no re-scan). Returns (acceptance_count, has_tm)."""
    counts = _sync_acceptance_meta(conn, inner)
    row = conn.execute("SELECT value FROM plan_meta WHERE key='profile'").fetchone()
    profile_meta = (json.loads(row[0]) if row and row[0] else {})
    profile_meta["content"] = inner
    if inner.get("name"):
        profile_meta["name"] = inner["name"]
    if inner.get("info") is not None:
        profile_meta["info"] = inner["info"]
    conn.execute("INSERT OR REPLACE INTO plan_meta VALUES ('profile', ?)", (json.dumps(profile_meta),))
    return counts


def _sync_acceptance_meta(conn, inner) -> "tuple[int, bool]":
    pol = (inner.get("configuration") or {}).get("policy") or {}
    acceptance = pol.get("acceptance") or {}
    modeling   = pol.get("modeling") or ""
    conn.execute("INSERT OR REPLACE INTO plan_meta VALUES ('acceptance_rules', ?)", (json.dumps(acceptance),))
    conn.execute("INSERT OR REPLACE INTO plan_meta VALUES ('threat_model', ?)",     (json.dumps(modeling),))
    return len(acceptance), bool(modeling)


def cmd_sync_profile(args) -> int:
    """Reload a profile's acceptance rules + threat model into the plan's cached metadata, so the
    plan matches the profile *at the moment of the edit* — without re-applying anything to findings
    or re-scanning. Called on every profile write (bridge save_profile) so any later user action
    reads the current rules, never a stale snapshot. A removed rule/model is cleared here too."""
    try:
        doc = _load_json(Path(args.profile))
    except Exception as exc:
        print(f"Error: could not read profile: {exc}", file=sys.stderr)
        return 1
    inner = doc.get("rl-profile") or doc
    conn = _open_db(Path(args.plan))
    n_acc, has_tm = _sync_profile_meta(conn, inner)
    conn.commit()
    conn.close()
    print(json.dumps({"ok": True, "acceptance_categories": n_acc, "threat_model": has_tm}))
    return 0


# ---------------------------------------------------------------------------
# version options
# ---------------------------------------------------------------------------

_SKIP = object()


def _update_pkg_version_cols(conn: sqlite3.Connection, manifest_id: str, purl: str,
                             version_options=_SKIP, op_risk=_SKIP) -> int:
    """Set version_options and/or op_risk on the package matching (manifest_id, purl_pattern).
    Pass _SKIP (default) to leave a column untouched; pass None to clear it to NULL. Returns the
    matched row count."""
    sets, params = [], []
    if version_options is not _SKIP:
        sets.append("version_options=?")
        params.append(json.dumps(version_options) if version_options is not None else None)
    if op_risk is not _SKIP:
        sets.append("op_risk=?")
        params.append(json.dumps(op_risk) if op_risk is not None else None)
    if not sets:
        return 0
    # Exact or ?qualifier match only: a substring would also hit a longer purl and clobber it
    params += [manifest_id, purl, _qualified_like(purl)]
    cur = conn.execute(
        f"UPDATE packages SET {', '.join(sets)} "
        "WHERE manifest_id=? AND (purl=? OR purl LIKE ? ESCAPE '\\')",
        params,
    )
    return cur.rowcount


def cmd_set_version_options(args) -> int:
    conn = _open_db(Path(args.plan))
    vo  = _parse_data(args.data)    if args.data    else _SKIP
    opr = _parse_data(args.op_risk) if args.op_risk else _SKIP
    if vo is _SKIP and opr is _SKIP:
        print("Error: provide --data (version_options JSON) and/or --op-risk JSON", file=sys.stderr)
        sys.exit(1)
    n = _update_pkg_version_cols(conn, args.manifest, args.purl, vo, opr)
    conn.commit()
    conn.close()
    if not n:
        print(f"Error: no package matched '{args.purl}' in manifest '{args.manifest}'", file=sys.stderr)
        return 1
    print(f"Version options updated for {args.purl}", file=sys.stderr)
    return 0


def cmd_set_version_options_batch(args) -> int:
    conn    = _open_db(Path(args.plan))
    entries = _load_batch_data(args)
    updated = 0
    for entry in entries:
        manifest_id = entry.get("manifest_id", "")
        purl        = entry.get("purl", "")
        if not manifest_id or not purl:
            print("Error: each entry must include 'manifest_id' and 'purl'", file=sys.stderr)
            sys.exit(1)
        n = _update_pkg_version_cols(
            conn, manifest_id, purl,
            entry["version_options"] if "version_options" in entry else _SKIP,
            entry["op_risk"] if "op_risk" in entry else _SKIP,
        )
        if not n:
            print(f"Warning: no package matched '{purl}' in '{manifest_id}'", file=sys.stderr)
        updated += n
    conn.commit()
    conn.close()
    print(f"Version options updated: {updated} package(s)", file=sys.stderr)
    return 0


def cmd_triage_version(args) -> int:
    """Record a reachability verdict for a finding on an ALTERNATE version (a candidate card inside the
    installed package's version_options). This is the seam for auto-triaging a candidate's genuinely-NEW
    CVE -- one with no installed decision to inherit (a `needs_triage` id). The verdict is marked
    `reachability.source=candidate_triage` so the live decision re-propagation preserves it instead of
    clobbering it on the next installed-package recompute. Recomputes the candidate badge and clears the
    id from needs_triage. (Candidate findings aren't first-class findings rows -- they live in the
    version_options JSON -- so this can't reuse the normal `triage` path.)"""
    conn = _open_db(Path(args.plan))
    row = conn.execute(
        "SELECT version_options FROM packages WHERE manifest_id=? AND purl=?",
        (args.manifest, args.purl)).fetchone()
    if not row or not row["version_options"]:
        print(f"Error: no version_options for '{args.purl}' in manifest '{args.manifest}'", file=sys.stderr)
        return 1
    vo = json.loads(row["version_options"])
    cand = next((c for c in vo.get("candidates", []) if c.get("version") == args.version), None)
    if not cand or not cand.get("card"):
        print(f"Error: no candidate version '{args.version}' for '{args.purl}'", file=sys.stderr)
        return 1
    card = cand["card"]
    finding = next((f for f in card.get("findings", []) if f.get("id") == args.cve), None)
    if finding is None:
        print(f"Error: no finding '{args.cve}' on {args.purl} @ {args.version}", file=sys.stderr)
        return 1
    reach = {"state": args.state, "justification": args.justification,
             "confidence": args.confidence or "heuristic", "source": "candidate_triage"}
    if args.detail:
        reach["detail"] = args.detail
    # .get or {} rather than setdefault: triage can be stored as JSON null
    assess = finding.get("assessment") or {}
    assess["reachability"] = reach
    finding["assessment"] = assess
    if args.verdict:
        tri = finding.get("triage") or {}
        tri["verdict"] = args.verdict
        finding["triage"] = tri
    card["needs_triage"] = [i for i in (card.get("needs_triage") or []) if i != args.cve]
    card["effective_status"] = _compute_pkg_effective_status(card)
    _update_pkg_version_cols(conn, args.manifest, args.purl, vo, _SKIP)
    conn.commit()
    conn.close()
    print(json.dumps({"ok": True, "purl": args.purl, "version": args.version, "cve": args.cve,
                      "state": args.state, "effective_status": card["effective_status"],
                      "needs_triage_remaining": card["needs_triage"]}))
    return 0


def cmd_judge_behavior(args) -> int:
    """Record the candidate triager's verdict on ONE behavior indicator a candidate version adds
    (`expected` for what the package is, or `review`). Lives on the candidate card under
    `behavior_review` so the upgrade set and the report read the same answer; a re-explore of the
    same candidate version carries it over (explore-versions.py `_carry_behavior_review`)."""
    conn = _open_db(Path(args.plan))
    row = conn.execute(
        "SELECT version_options FROM packages WHERE manifest_id=? AND purl=?",
        (args.manifest, args.purl)).fetchone()
    if not row or not row["version_options"]:
        print(f"Error: no version_options for '{args.purl}' in manifest '{args.manifest}'", file=sys.stderr)
        return 1
    vo = json.loads(row["version_options"])
    cand = next((c for c in vo.get("candidates", []) if c.get("version") == args.version), None)
    if not cand or not cand.get("card"):
        print(f"Error: no candidate version '{args.version}' for '{args.purl}'", file=sys.stderr)
        return 1
    card = cand["card"]
    reviews = card.get("behavior_review") if isinstance(card.get("behavior_review"), dict) else {}
    reviews[args.indicator] = {"verdict": args.verdict, "reason": args.reason or "", "source": "candidate_triage"}
    card["behavior_review"] = reviews
    _update_pkg_version_cols(conn, args.manifest, args.purl, vo, _SKIP)
    conn.commit()
    conn.close()
    print(json.dumps({"ok": True, "purl": args.purl, "version": args.version,
                      "indicator": args.indicator, "verdict": args.verdict}))
    return 0


def cmd_version_options(args) -> int:
    conn   = _open_db(Path(args.plan))
    query  = "SELECT manifest_id, purl, version_options, op_risk FROM packages"
    params: list = []
    if args.purl:
        query += " WHERE purl=? OR purl LIKE ? ESCAPE '\\' OR instr(purl,?)>0"
        params = [args.purl, _qualified_like(args.purl), args.purl]
    query += " ORDER BY rowid"
    out = [
        {
            "manifest_id":     r["manifest_id"],
            "purl":            r["purl"],
            "version_options": json.loads(r["version_options"]) if r["version_options"] else None,
            "op_risk":         json.loads(r["op_risk"])         if r["op_risk"]         else None,
        }
        for r in conn.execute(query, params)
    ]
    conn.close()
    print(json.dumps(out, indent=2))
    return 0


def cmd_locate(_args) -> int:
    """Print absolute paths of all companion scripts as JSON."""
    print(json.dumps(
        {name: str(path) for name, path in COMPANION_SCRIPTS.items()},
        indent=4,
    ))
    return 0


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main() -> None:
    parser = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    subs = parser.add_subparsers(dest="subcommand", required=True)

    p = subs.add_parser("create", help="Build plan from rl-protect.report.json")
    p.add_argument("--report", required=True, metavar="PATH")
    p.add_argument("--manifest-id", required=True, dest="manifest_id", metavar="UUID",
                   help="UUID generated by the caller to identify this manifest")
    p.add_argument("--manifest", default=None, metavar="FILENAME",
                   help="Manifest filename (auto-detected if omitted)")
    p.add_argument("--source-manifest", default=None, dest="source_manifest", metavar="PATH",
                   help="Paired source manifest when the scanned file is a lock file (e.g. pyproject.toml "
                        "for a poetry.lock); recorded so the remediator knows what to edit before regenerating the lock")
    p.add_argument("--declared-report", default=None, dest="declared_report", metavar="PATH",
                   help="rl-protect report of the lock's source manifests scanned WITHOUT transitives; its packages "
                        "are the declared set that decides which lock entries are editable (lock vs transitive)")
    p.add_argument("--profile", default=None, metavar="PATH",
                   help="Path to rl-profile.json; the profile is recorded in the plan and its acceptance rules imported")
    p.add_argument("--portal", action="store_true",
                   help="The scan ran under the Spectra Assure Portal policy (no --profile): the reported profile is "
                        "recorded marked portal, never a path or content; --profile then only imports its acceptance "
                        "rules and threat model")
    p.add_argument("--check-deps", default=None, dest="check_deps", metavar="SCOPE",
                   help="The rl-protect scan scope used (e.g. 'release,develop'); recorded so a Suppress can re-scan identically")
    p.add_argument("--transitive-depth", default=None, dest="transitive_depth", type=int, metavar="N",
                   help="Transitive depth used in the scan; recorded with --check-deps for an identical re-scan")
    p.add_argument("--target-json", default=None, dest="target_json", metavar="JSON",
                   help="Artifact-selection target used for the scan, as JSON: "
                        "{\"python\":\"3.12\",\"os\":\"linux\",\"arch\":\"x86_64\",\"libc\":\"glibc\"}. "
                        "python, os and arch are ALL required (a partial target silently selects the "
                        "host platform). Recorded in the recipe so every later scan resolves the same "
                        "artifacts; carried across a --reset when not re-supplied")
    p.add_argument("--target-from", default=None, dest="target_from", choices=list(_TARGET_FROM),
                   help="The scan ran under the profile's own configuration.target with no --target-* flags: "
                        "recorded beside the recipe target (which stays as recorded), so target-flags --plan "
                        "prints nothing and target_miss is stamped as under a configured target")
    p.add_argument("--reset", action="store_true",
                   help="Delete any existing plan before importing, so this run starts fresh. Pass on the "
                        "FIRST create of a re-scan to avoid accumulating stale rows from a prior scan; omit on "
                        "later manifests of the same run so they merge into the fresh plan")

    p = subs.add_parser("refresh-package",
                        help="Merge a fresh single-purl re-scan into the plan (the 'Fetch again' "
                             "action for a package that scanned as 'unavailable, check later')")
    p.add_argument("--plan", required=True, metavar="PATH")
    p.add_argument("--manifest", required=True, metavar="UUID")
    p.add_argument("--purl", required=True, help="the package to refresh (base or full purl)")
    p.add_argument("--report", required=True, metavar="PATH",
                   help="fresh rl-protect scan report (a single-purl scan of this package)")
    p.add_argument("--declared-report", default=None, dest="declared_report", metavar="PATH",
                   help="the manifest's declared-only report (see create) so the re-stamp keeps deciding by declaration")

    p = subs.add_parser("tasks", help="List tasks the assessor must complete for this plan")
    p.add_argument("--plan", required=True, metavar="PATH")
    p.add_argument("--limit", type=int, default=None, metavar="N",
                   help="Max items per category per page. Omit to return all.")
    p.add_argument("--offset", type=int, default=0, metavar="N",
                   help="Item offset for pagination (default 0)")

    p = subs.add_parser("stages", help="Live (total, triaged, closed) PACKAGE-judgment counts for the report's progress chips")
    p.add_argument("--plan", required=True, metavar="PATH")
    p.add_argument("--scope", choices=["all", "important"], default="all",
                   help="'important' makes `current` point at the first package with an untriaged priority 0/1 finding (matches a 'triage important' run)")

    p = subs.add_parser("triage-scope", help="Record the run's triage level: the highest finding priority the triager is handed (3 = every finding)")
    p.add_argument("--plan", required=True, metavar="PATH")
    p.add_argument("--max-priority", required=True, type=int, choices=[0, 1, 2, 3], dest="max_priority",
                   help="vulnerability findings above this priority are left as rl-protect rated them")
    p.add_argument("--label", default="", help="the level's name as the application prints it")

    p = subs.add_parser("working-on", help="Record (or clear) the package a run-stage agent is on right now — the report's 'Working on' line")
    p.add_argument("--plan", required=True, metavar="PATH")
    p.add_argument("--purl", metavar="PURL", help="Full canonical purl of the package now being worked (qualifier stripped on write)")
    p.add_argument("--clear", action="store_true", help="Remove the marker (run finished)")

    p = subs.add_parser("assess", help="Update reachability assessment for a finding")
    p.add_argument("--plan", required=True, metavar="PATH")
    p.add_argument("--manifest", required=True, metavar="UUID")
    p.add_argument("--purl", required=True)
    p.add_argument("--cve", required=True, metavar="ID")
    p.add_argument("--state", required=True, choices=sorted(REACHABILITY_STATES))
    p.add_argument("--justification", default=None, metavar="J",
                   help="Required when --state is not_affected")
    p.add_argument("--detail", default=None)
    p.add_argument("--call-site", action="append", default=[], dest="call_site", metavar="FILE:LINE")
    p.add_argument("--confidence", default="heuristic", choices=sorted(REACHABILITY_CONFIDENCE),
                   help="How the verdict was reached (default: heuristic). "
                        "taint_confirmed = opengrep dataflow analysis.")
    p.add_argument("--entry-actor", default=None, dest="entry_actor", choices=sorted(ENTRY_ACTORS),
                   help="The most-untrusted actor taint-check.py --trace-callers reached the sink "
                        "from (exploitable only). Drives the CVSS environmental re-score.")
    p.add_argument("--taint-step", action="append", default=[], dest="taint_step",
                   metavar="ROLE:FILE:LINE:LABEL",
                   help="Repeatable. One dataflow-trace step per flag; ROLE is source|step|sink, "
                        "e.g. 'source:scrapers/base.py:9:request query param'.")
    p.add_argument("--notes", default=None,
                   help="Reasoning to store as the finding's triage note (the ASSESSMENT row the "
                        "report renders). Pass it when a reachability change makes the existing note "
                        "stale, so note and reachability stay consistent in one atomic call.")

    p = subs.add_parser("investigate", help="Record malware exposure investigation for a finding")
    p.add_argument("--plan", required=True, metavar="PATH")
    p.add_argument("--manifest", required=True, metavar="UUID")
    p.add_argument("--purl", required=True)
    p.add_argument("--cve", required=True, metavar="ID")
    p.add_argument("--infected-file", action="append", default=[], dest="infected_file", metavar="PATH",
                   help="Repeatable. File path whose hash matched a malicious artifact. Append |sha256:<hex> to store the hash.")
    p.add_argument("--call-site", action="append", default=[], dest="call_site", metavar="FILE:LINE")
    p.add_argument("--indicator", action="append", default=[], dest="indicator", metavar="INDICATOR",
                   help=f"Repeatable. Valid values: {', '.join(sorted(MALWARE_INDICATORS))}")
    p.add_argument("--exposure", default=None, help="What could an attacker do; what data is at risk")
    p.add_argument("--notes", default=None)

    p = subs.add_parser("triage-lookup", help="Fetch NVD/OSV/GitHub/EPSS and write structured source data to the plan")
    p.add_argument("--plan", required=True, metavar="PATH")
    p.add_argument("--manifest", required=True, metavar="UUID")
    p.add_argument("--purl", required=True)
    p.add_argument("--cve", required=True, metavar="ID")

    p = subs.add_parser("component-check",
                        help="Read-only remediation aid (report-structural, no OSV): for a rolled-up CVE the "
                             "host upgrade can't clear, name the transitive dependency to pin (affected/unknown)")
    p.add_argument("--plan", required=True, metavar="PATH")
    p.add_argument("--cve", required=True, metavar="ID")
    p.add_argument("--purl", default=None, help="the host package the CVE is attributed to (context only)")

    p = subs.add_parser("actionability",
                        help="Read-only: is a package's Fix/Upgrade eligible? Returns provenance "
                             "level (direct/transitive/lock/unknown) + eligible flag; found:false = stale")
    p.add_argument("--plan", required=True, metavar="PATH")
    p.add_argument("--purl", required=True)
    p.add_argument("--manifest", default=None, metavar="UUID",
                   help="restrict to one manifest (a purl can appear under several)")

    p = subs.add_parser("set-target",
                        help="Set the plan's artifact-selection target (durable user override). "
                             "A target change needs a --reset re-scan to take effect on findings")
    p.add_argument("--plan", required=True, metavar="PATH")
    p.add_argument("--target-json", required=True, dest="target_json", metavar="JSON",
                   help='{"python":"3.12","os":"linux","arch":"x86_64","libc":"glibc"} — python, os '
                        'and arch are all required. Optional: implementation, abi, evidence. `abi` and '
                        'a ":version" floor on os/libc are expert-only narrowing controls: they are '
                        'never auto-detected and can exclude otherwise-valid artifacts')

    p = subs.add_parser("target-flags",
                        help="Print a target as rl-protect scan flags (empty when untargeted) — from "
                             "--plan for a re-scan, or --target-json for the first scan of a run")
    p.add_argument("--plan", default=None, metavar="PATH",
                   help="read the target from this plan's recipe (a re-scan); prints nothing while the "
                        "recipe's targetFrom is profile (the scan passes --profile and no --target-* flags)")
    p.add_argument("--target-json", default=None, dest="target_json", metavar="JSON",
                   help="assemble flags from a target object directly, e.g. the output of "
                        "`find-manifests.py detect-target` (no plan exists yet on a first scan)")
    p.add_argument("--profile", default=None, metavar="PATH",
                   help="(with --plan) the profile the scan passes; when it sets any configuration.target field "
                        "nothing is printed, as under targetFrom profile")
    p.add_argument("--json", action="store_true", help="emit {target, flags} as JSON instead")

    p = subs.add_parser("triage", help="Record triage data for a finding")
    p.add_argument("--plan", required=True, metavar="PATH")
    p.add_argument("--manifest", required=True, metavar="UUID")
    p.add_argument("--purl", required=True)
    p.add_argument("--cve", required=True, metavar="ID")
    p.add_argument("--verdict", required=True, choices=sorted(TRIAGE_VERDICTS))
    p.add_argument("--severity-adjustment", required=True, dest="severity_adjustment",
                   choices=sorted(SEVERITY_ADJUSTMENTS))
    p.add_argument("--cvss-version", type=int, default=3, dest="cvss_version")
    p.add_argument("--cvss-score", type=float, default=None, dest="cvss_score")
    p.add_argument("--cvss-vector", default=None, dest="cvss_vector")
    p.add_argument("--epss-score", type=float, default=None, dest="epss_score")
    p.add_argument("--epss-percentile", type=float, default=None, dest="epss_percentile")
    p.add_argument("--exploit", action="append", default=None, metavar="FLAG",
                   help="Repeatable: EXISTS, FIXABLE, MALWARE, MANDATE")
    p.add_argument("--affected-range", default=None, dest="affected_range")
    p.add_argument("--fix-version", default=None, dest="fix_version")
    p.add_argument("--fix-version-revised", default=None, dest="fix_version_revised")
    p.add_argument("--notes", default=None)
    p.add_argument("--source", action="append", default=[], metavar="JSON",
                   help="Repeatable: one JSON object per source (nvd, osv, github)")
    p.add_argument("--env-json", default=None, dest="env_json", metavar="JSON",
                   help="Threat-model CVSS environmental metrics: a JSON array of "
                        "{metric, to, reason, quote}; each quote must appear in the threat model. "
                        "[] clears them.")

    p = subs.add_parser("remediate", help="Record fix outcome for a finding")
    p.add_argument("--plan", required=True, metavar="PATH")
    p.add_argument("--manifest", required=True, metavar="UUID")
    p.add_argument("--purl", required=True)
    p.add_argument("--cve", required=True, metavar="ID")
    p.add_argument("--status", required=True, choices=sorted(REMEDIATE_STATUSES))
    p.add_argument("--action", required=True, choices=sorted(REMEDIATE_ACTIONS))
    p.add_argument("--old-version", default=None, dest="old_version")
    p.add_argument("--new-version", default=None, dest="new_version")
    p.add_argument("--blocker", default=None)
    p.add_argument("--compensating-control", action="append", default=None,
                   dest="compensating_control", metavar="CONTROL")
    p.add_argument("--rescan-recommendation", default=None, dest="rescan_recommendation",
                   choices=["APPROVE", "WARN", "REJECT"])
    p.add_argument("--diff", default=None, metavar="JSON",
                   help="Behavior diff JSON from diff-behavior.py")
    p.add_argument("--diff-file", default=None, dest="diff_file", metavar="PATH",
                   help="Path to a JSON file produced by diff-behavior.py (alternative to --diff)")
    p.add_argument("--notes", default=None)
    p.add_argument("--summary", default=None,
                   help="One or two plain-English sentences for the report describing what was done and why")
    p.add_argument("--acceptance", default=None, metavar="JSON",
                   help='JSON object recording the risk acceptance statement and its audit trail: '
                        '{"statement":"...","audit":{"author":"...","timestamp":"...","reason":"..."}}')
    p.add_argument("--remediated-at", default=None, dest="remediated_at", metavar="ISO",
                   help="Preserve a re-applied record's original decision moment (restore paths); "
                        "omit for a fresh decision, which stamps now")
    p.add_argument("--deferred", default=None, choices=sorted(REMEDIATE_DEFERRALS))

    p = subs.add_parser("revert", help="Revert a finding's accepted_risk overlay (clear the acceptance stamp) — render-only, no re-scan")
    p.add_argument("--plan", required=True, metavar="PATH")
    p.add_argument("--manifest", required=True, metavar="UUID")
    p.add_argument("--purl", required=True)
    p.add_argument("--cve", required=True, metavar="ID")

    p = subs.add_parser("accept-governance", help="Accept a package's governance block (freshness gate, etc.) — render-only overlay, no re-scan")
    p.add_argument("--plan", required=True, metavar="PATH")
    p.add_argument("--manifest", required=True, metavar="UUID")
    p.add_argument("--purl", required=True)
    p.add_argument("--statement", default=None, help="The acceptance statement (what risk is accepted)")
    p.add_argument("--author", default=None, help="Audit: who accepted it")
    p.add_argument("--reason", default=None, help="Audit: business justification")
    p.add_argument("--timestamp", default=None, help="Audit: ISO timestamp (defaults to now)")
    p.add_argument("--clear", action="store_true",
                   help="Revert: remove the acceptance overlay from the package's blocked governance entries")
    p.add_argument("--entry", action="append", default=None, metavar="KEY",
                   help="Only the blocked entry with this key (its kind, else its reason); repeatable. "
                        "Without it every blocked entry except an AI code review rejection")

    p = subs.add_parser("implement", help="Record overall implementation result")
    p.add_argument("--plan", required=True, metavar="PATH")
    p.add_argument("--file", action="append", default=None, metavar="PATH:CHANGE",
                   help="Repeatable: changed file as path:description")
    p.add_argument("--suite", default=None, help="Test suite name (pytest, npm test, …)")
    p.add_argument("--passed", type=int, default=None)
    p.add_argument("--failed", type=int, default=None)
    p.add_argument("--test-notes", default=None, dest="test_notes")
    p.add_argument("--packages-file", default=None, dest="packages_file", metavar="PATH",
                   help="JSON array of the run's package outcomes: {purl, manifest_id, name, old_version, "
                        "new_version, status: applied|not_applied|review|deferred, findings, note, acceptance}")
    p.add_argument("--run-file", default=None, dest="run_file", metavar="PATH",
                   help="JSON object describing the run: {act, runtime, at, explored, rounds, recommended, "
                        "judged, applied, not_applied, review}")

    p = subs.add_parser("assess-batch", help="Write reachability assessments for multiple findings in one atomic write")
    p.add_argument("--plan", required=True, metavar="PATH")
    p.add_argument("--data", default=None, metavar="JSON",
                   help="JSON array of {manifest_id, purl, cve, assessment:{state, justification, detail, call_sites}} objects; "
                        "an entry without cve covers the package's findings whose reachability is still in_triage")
    p.add_argument("--data-file", default=None, metavar="PATH", dest="data_file",
                   help="Path to a JSON file containing the array (alternative to --data)")

    p = subs.add_parser("triage-fast-bucket", help="Write the triager's Step 5 verdict on every priority 2/3 finding whose reachability is settled and that still owes one")
    p.add_argument("--plan", required=True, metavar="PATH")

    p = subs.add_parser("triage-batch", help="Write triage data for multiple findings in one atomic write")
    p.add_argument("--plan", required=True, metavar="PATH")
    p.add_argument("--data", default=None, metavar="JSON",
                   help="JSON array of {manifest_id, purl, cve, triage:{...}} objects")
    p.add_argument("--data-file", default=None, metavar="PATH", dest="data_file",
                   help="Path to a JSON file containing the array (alternative to --data)")

    p = subs.add_parser("remediate-batch", help="Write remediation data for multiple findings in one atomic write")
    p.add_argument("--plan", required=True, metavar="PATH")
    p.add_argument("--data", default=None, metavar="JSON",
                   help="JSON array of {manifest_id, purl, cve, remediation:{...}} objects")
    p.add_argument("--data-file", default=None, metavar="PATH", dest="data_file",
                   help="Path to a JSON file containing the array (alternative to --data)")

    p = subs.add_parser("findings", help="List all findings in compact form")
    p.add_argument("--plan", required=True, metavar="PATH")
    p.add_argument("--manifest", default=None, metavar="UUID", help="Filter to a specific manifest")
    p.add_argument("--untriaged", action="store_true", help="Only CVE/malware/threats findings that still owe a verdict")
    p.add_argument("--unresolved", action="store_true", help="Only findings with no remediation record yet")
    p.add_argument("--uninvestigated", action="store_true", help="Only findings with no investigation record yet")
    p.add_argument("--purl", default=None, metavar="PURL", help="Filter to a specific package (substring match)")

    p = subs.add_parser("finding", help="Show full detail for one finding")
    p.add_argument("--plan", required=True, metavar="PATH")
    p.add_argument("--manifest", required=True, metavar="UUID")
    p.add_argument("--purl", required=True)
    p.add_argument("--cve", required=True, metavar="ID")

    p = subs.add_parser("export", help="Export plan as JSON (stdout or --output file)")
    p.add_argument("--plan", required=True, metavar="PATH")
    p.add_argument("--output", default=None, metavar="PATH",
                   help="Write to file instead of stdout")

    p = subs.add_parser("indicators", help="Print behavioral indicators for a package")
    p.add_argument("--plan", required=True, metavar="PATH")
    p.add_argument("--purl", required=True)

    p = subs.add_parser("drop-manifest", help="Remove all data for a manifest from the plan")
    p.add_argument("--plan", required=True, metavar="PATH")
    p.add_argument("--manifest", required=True, metavar="UUID")

    p = subs.add_parser("acceptance", help="Print acceptance rules stored in the plan")
    p.add_argument("--plan", required=True, metavar="PATH")

    p = subs.add_parser("modeling", help="Print the project's threat model (prose) stored in the plan")
    p.add_argument("--plan", required=True, metavar="PATH")

    p = subs.add_parser("sync-profile",
                        help="Reload a profile's acceptance rules + threat model into the plan's cached "
                             "metadata (no re-apply, no scan) so later actions read the current rules")
    p.add_argument("--plan", required=True, metavar="PATH")
    p.add_argument("--profile", required=True, metavar="PATH")

    p = subs.add_parser("set-version-options",
                        help="Store alternate-version explorer results for one package")
    p.add_argument("--plan", required=True, metavar="PATH")
    p.add_argument("--manifest", required=True, metavar="UUID")
    p.add_argument("--purl", required=True)
    p.add_argument("--data", default=None, metavar="JSON",
                   help="version_options JSON object (candidates + resolves/introduces/residual)")
    p.add_argument("--op-risk", default=None, dest="op_risk", metavar="JSON",
                   help="op_risk JSON object (latest, behind, *_behind, days_behind)")

    p = subs.add_parser("set-version-options-batch",
                        help="Store version_options/op_risk for many packages in one atomic write")
    p.add_argument("--plan", required=True, metavar="PATH")
    p.add_argument("--data", default=None, metavar="JSON",
                   help="JSON array of {manifest_id, purl, version_options?, op_risk?} objects")
    p.add_argument("--data-file", default=None, metavar="PATH", dest="data_file",
                   help="Path to a JSON file containing the array (alternative to --data)")

    p = subs.add_parser("version-options",
                        help="Print stored version_options/op_risk for packages")
    p.add_argument("--plan", required=True, metavar="PATH")
    p.add_argument("--purl", default=None, metavar="PURL", help="Filter to a package (substring match)")

    p = subs.add_parser("triage-version",
                        help="Record a reachability verdict for a candidate (alternate) version's "
                             "finding -- for auto-triaging a candidate's genuinely-new CVE")
    p.add_argument("--plan", required=True, metavar="PATH")
    p.add_argument("--manifest", required=True, metavar="UUID")
    p.add_argument("--purl", required=True, help="the INSTALLED package purl (owns the version_options)")
    p.add_argument("--version", required=True, help="the candidate version being triaged")
    p.add_argument("--cve", required=True, metavar="ID")
    p.add_argument("--state", required=True, choices=("exploitable", "not_affected", "in_triage"))
    p.add_argument("--justification", default=None)
    p.add_argument("--verdict", default=None)
    p.add_argument("--detail", default=None)
    p.add_argument("--confidence", default=None, choices=("heuristic", "taint_confirmed"))

    p = subs.add_parser("judge-behavior",
                        help="Record the candidate triager's verdict on a behavior indicator a "
                             "candidate version adds (expected for this package, or review)")
    p.add_argument("--plan", required=True, metavar="PATH")
    p.add_argument("--manifest", required=True, metavar="UUID")
    p.add_argument("--purl", required=True, help="the INSTALLED package purl (owns the version_options)")
    p.add_argument("--version", required=True, help="the candidate version that adds the behavior")
    p.add_argument("--indicator", required=True, metavar="BHID")
    p.add_argument("--verdict", required=True, choices=("expected", "review"))
    p.add_argument("--reason", default=None)

    subs.add_parser("locate", help="Print absolute paths of all companion scripts as JSON")

    args = parser.parse_args()
    dispatch = {
        "create":           cmd_create,
        "refresh-package":  cmd_refresh_package,
        "tasks":            cmd_tasks,
        "stages":           cmd_stages,
        "triage-scope":     cmd_triage_scope,
        "working-on":       cmd_working_on,
        "assess":           cmd_assess,
        "assess-batch":     cmd_assess_batch,
        "investigate":      cmd_investigate,
        "triage-lookup":    cmd_triage_lookup,
        "component-check":  cmd_component_check,
        "actionability":    cmd_actionability,
        "set-target":       cmd_set_target,
        "target-flags":     cmd_target_flags,
        "triage":           cmd_triage,
        "triage-batch":     cmd_triage_batch,
        "triage-fast-bucket": cmd_triage_fast_bucket,
        "remediate":        cmd_remediate,
        "remediate-batch":  cmd_remediate_batch,
        "revert":           cmd_revert,
        "accept-governance": cmd_accept_governance,
        "implement":        cmd_implement,
        "findings":         cmd_findings,
        "finding":          cmd_finding,
        "export":           cmd_export,
        "indicators":       cmd_indicators,
        "drop-manifest":    cmd_drop_manifest,
        "acceptance":       cmd_acceptance,
        "modeling":         cmd_modeling,
        "sync-profile":     cmd_sync_profile,
        "set-version-options":       cmd_set_version_options,
        "set-version-options-batch": cmd_set_version_options_batch,
        "version-options":           cmd_version_options,
        "triage-version":            cmd_triage_version,
        "judge-behavior":            cmd_judge_behavior,
        "locate":           cmd_locate,
    }
    sys.exit(dispatch[args.subcommand](args) or 0)


if __name__ == "__main__":
    main()
