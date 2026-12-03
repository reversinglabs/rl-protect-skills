#!/usr/bin/env python3
"""
explore-versions.py - alternate-version explorer for the remediation plan.

For every package that has findings, deterministically discover which alternate versions resolve
those findings, and for every package measure how far it is behind the latest release. Results are
written back into the plan (packages.version_options / packages.op_risk) for make-report.py to render.

Determinism contract (no registry APIs):
  * rl-protect resolves version expressions when it scans a manifest. We build small temporary
    manifests containing expressions (one manifest per "role" across all packages), scan them, and
    read the concrete resolved version + findings straight from the rl-protect report.
  * The version-to-version finding diff reuses diff-behavior.py (the same script the remediator uses).
  * Scans are cached by manifest-content hash, so a re-run is near-instant and reproducible.

Roles (per package):
  current  exact pin (the diff baseline)     patch  highest patch within current major.minor
  latest   newest stable (unpinned)          minor  highest minor within current major

Usage:
    python explore-versions.py --plan <plan.db> [options]

Options:
    --plan <path>          Remediation plan database (required).
    --profile <path|tier>  Scan profile to use: a file or a built-in tier name; defaults to the
                           project's own rl-profile.json. A profile file that sets any
                           configuration.target field scans with no --target-* flags.
    --no-profile           Scan with no --profile (the connection's Portal policy).
    --cache-dir <path>     Where to cache scan reports. Default: <project>/.rl-protect/cache/version-cache.
    --refresh              Ignore cached scans and re-scan everything.
    --rl-protect <path>    rl-protect executable (default: 'rl-protect' on PATH).
    --connection-id <id>   rl-protect connection id (otherwise the default connection is used).
    --actionable           Explore only triage SURVIVORS -- packages that still have open work an
                           upgrade could clear (finding-state.py: an open CVE, a warning/fail-tier
                           policy finding, or a SAFE family still at warning/fail). Scopes the
                           (expensive) version_options scans to the packages worth fixing; op_risk is
                           narrowed to the same rows, so only a full explore measures staleness for
                           every package.
    --limit <N>            Only explore the first N findings-packages (debugging).
    --quiet                Suppress per-phase progress on stderr.
    --bridge-progress <id> Emit `bridge.py progress <id> ...` lines while running (queue-drain mode).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote, unquote
from xml.sax.saxutils import escape

sys.stdout.reconfigure(encoding="utf-8", errors="replace")
sys.stderr.reconfigure(encoding="utf-8", errors="replace")

_SCRIPTS_DIR = Path(__file__).resolve().parent
_REPO_ROOT   = _SCRIPTS_DIR.parent.parent.parent
_INTERPRET   = _REPO_ROOT / "plugins" / "rl-protect-interpret" / "skills" / "rl-protect-interpret" / "scripts"
PLAN_PY       = _SCRIPTS_DIR / "plan.py"
FINDING_STATE = _SCRIPTS_DIR / "finding-state.py"
MAKE_REPORT   = _SCRIPTS_DIR / "make-report.py"
DIFF_BEHAVIOR = _INTERPRET / "diff-behavior.py"

sys.path.insert(0, str(_SCRIPTS_DIR))
import layout  # noqa: E402

# Root for all scratch dirs/files, set to <project>/.rl-protect/tmp in main(); None falls
# back to the system temp dir (e.g. when internal functions are exercised by unit tests).
_TMP_DIR = None

ROLES = ("patch", "minor", "latest")
_ROLE_RANK = {"patch": 0, "minor": 1, "latest": 2}
MAX_ADDED_VERSIONS = 5   # cap on user-added versions per package switcher


def _load_sibling(modname: str, path: Path):
    """Import a sibling script by path: plan.py for `_build_packages` (report-package -> plan-shape)
    so the per-version card payloads are not re-derived here, finding-state.py for the one open-work
    rule the --actionable gate shares with the desktop engine."""
    import importlib.util
    spec = importlib.util.spec_from_file_location(modname, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


_PLAN = _load_sibling("_rl_plan_mod", PLAN_PY)
_FINDING_STATE = _load_sibling("_rl_finding_state", FINDING_STATE)
_MAKE_REPORT = _load_sibling("_rl_make_report", MAKE_REPORT)


def version_newer(target: str, current: str, ecosystem: str = "") -> bool:
    """The report's own rule: every numeric part counts, a prerelease sorts below its release."""
    return bool(_MAKE_REPORT._version_newer_than(target, current, ecosystem))


# ---------------------------------------------------------------------------
# purl / version helpers
# ---------------------------------------------------------------------------

def parse_purl(purl: str) -> tuple[str, str, str]:
    """pkg:<eco>/<name>@<version>?<qualifiers> -> (eco, name, version). ('','','') on failure.
    The name is URL-decoded (npm scoped packages arrive as %40scope/pkg) so it can go straight into
    a manifest; use raw_purl_name() when you need the on-the-wire (encoded) form for matching."""
    if not purl.startswith("pkg:"):
        return ("", "", "")
    eco, _, nv = purl[4:].partition("/")
    nv = nv.split("?")[0].split("#")[0]
    if "@" in nv:
        name, ver = nv.rsplit("@", 1)
    else:
        name, ver = nv, ""
    return (eco, unquote(name), ver)


def raw_purl_name(purl: str) -> str:
    """The package name exactly as it appears in the purl (percent-encoding preserved) — for tools
    like diff-behavior.py that match against the raw purl without decoding."""
    if not purl.startswith("pkg:"):
        return ""
    nv = purl[4:].split("/", 1)[-1].split("?")[0].split("#")[0]
    return nv.rsplit("@", 1)[0] if "@" in nv else nv


def version_purl(purl: str, version: str) -> str:
    """`pkg:eco/name@<version>`, with every qualifier dropped.

    Both sides of a single-version diff are built this way and scanned under the plan's recipe
    TARGET, so rl-protect resolves the equivalent artifact for each version itself. This replaces the
    old artifact-mirroring (which string-swapped the version token inside the wheel filename): that
    guessed a filename and broke whenever the target version's wheel tags differed — an abi3 wheel
    where the installed one was cp3xx, a manylinux baseline bump, a dropped arch — which is why
    pasting a full purl existed as an escape hatch. Declaring the platform is the supported control
    now (`plan.py set-target`)."""
    head = purl.partition("?")[0]
    base = head.rsplit("@", 1)[0] if "@" in head[4:] else head
    return f"{base}@{version}"


def ver_tuple(v: str) -> tuple[int, int, int]:
    """Leading numeric (major, minor, patch) of a version string; missing parts are 0."""
    nums = [int(x) for x in re.findall(r"\d+", v or "")[:3]]
    nums += [0] * (3 - len(nums))
    return (nums[0], nums[1], nums[2])


def parse_dt(s: "str | None") -> "datetime | None":
    """Parse rl-protect publish timestamps, incl. the '+0000' (no-colon) offset form. Always returns
    a tz-AWARE datetime (naive inputs are assumed UTC) so callers can subtract two results without a
    'can't subtract offset-naive and offset-aware' TypeError."""
    if not s:
        return None
    s = s.strip().replace("Z", "+00:00")
    m = re.match(r"^(.*[+-]\d{2})(\d{2})$", s)   # +0000 -> +00:00
    if m:
        s = m.group(1) + ":" + m.group(2)
    dt = None
    try:
        dt = datetime.fromisoformat(s)
    except ValueError:
        for fmt in ("%Y-%m-%dT%H:%M:%S%z", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d"):
            try:
                dt = datetime.strptime(s, fmt)
                break
            except ValueError:
                continue
    if dt is not None and dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


def role_expr(eco: str, role: str, version: str) -> "str | None":
    """Return the dependency-spec fragment for a role, or None if not expressible.

    Spec fragment is appended to the package name per the manifest format in build_manifest().
    pypi uses '~=' (PEP 440 compatible-release); npm uses '~'/'^'/'*'; gem uses '~>'.
    """
    M, m, _ = ver_tuple(version)
    if role == "current":
        return {"pypi": f"=={version}", "npm": version, "gem": version, "maven": version, "nuget": version}.get(eco)
    if role == "latest":
        return {"pypi": "", "npm": "*", "gem": "", "maven": _maven_latest(version), "nuget": ""}.get(eco)
    if role == "patch":
        return {"pypi": f"~={M}.{m}.0", "npm": f"~{M}.{m}.0", "gem": f"~> {M}.{m}.0", "maven": f"[{M}.{m},{M}.{m + 1})"}.get(eco)
    if role == "minor":
        # ~=M.0 (pypi) / ~> M.0 (gem) / ^M.0.0 (npm) mean >=M.0,<(M+1).0 - but ^0.0.0 pins to 0.0.0, so a 0.x major reads 0.x.
        return {"pypi": f"~={M}.0", "npm": f"^{M}.0.0" if M else "0.x", "gem": f"~> {M}.0", "maven": f"[{M}.{m},{M + 1})"}.get(eco)
    return None


def _maven_latest(version: str) -> str:
    M, m, _ = ver_tuple(version)
    return f"[{M}.{m},)" if re.sub(r"^[\d.]+", "", version) else "LATEST"


def maven_in_band(role: str, current: str, candidate: str) -> bool:
    cur, new = ver_tuple(current), ver_tuple(candidate)
    if role == "patch":
        return new[:2] == cur[:2]
    if role == "minor":
        return new[0] == cur[0]
    return True


def maven_stable(current: str, candidate: str) -> bool:
    cur, new = _MAKE_REPORT._maven_version_key(current), _MAKE_REPORT._maven_version_key(candidate)
    release = _MAKE_REPORT._MAVEN_QUALIFIER_RANK["release"]
    return not (cur and new and new[1] < release <= cur[1])


def maven_flavour_pin(candidate: str, current: str) -> "str | None":
    want, have = _MAKE_REPORT._maven_version_key(current), _MAKE_REPORT._maven_version_key(candidate)
    if not want or not have or not want[3] or not have[3] or want[3] == have[3]:
        return None
    if not (current.lower().endswith(want[3]) and candidate.lower().endswith(have[3])):
        return None
    return candidate[:len(candidate) - len(have[3])] + current[len(current) - len(want[3]):]


# ---------------------------------------------------------------------------
# manifest building
# ---------------------------------------------------------------------------

MANIFEST_FILE = {"pypi": "requirements.txt", "npm": "package.json", "gem": "Gemfile", "maven": "pom.xml"}
PURL_PROBE_ECOSYSTEMS = ("nuget",)


def build_manifest(eco: str, specs: list[tuple[str, str]]) -> "tuple[str, str] | None":
    """Return (filename, text) for a manifest of (name, spec_fragment) pairs, or None if unsupported.

    spec_fragment is the role_expr() output: '' (unpinned), '==2.1.0'/'~=2.1.0' (pypi),
    '~2.1.0'/'*' (npm), '~> 2.1.0' (gem).
    """
    fname = MANIFEST_FILE.get(eco)
    if not fname or not specs:
        return None
    if eco == "pypi":
        lines = [f"{name}{spec}" for name, spec in specs]
        return fname, "\n".join(lines) + "\n"
    if eco == "npm":
        deps = {name: (spec or "*") for name, spec in specs}
        body = {"name": "rl-version-probe", "version": "0.0.0", "private": True, "dependencies": deps}
        return fname, json.dumps(body, indent=2) + "\n"
    if eco == "gem":
        out = ['source "https://rubygems.org"']
        for name, spec in specs:
            out.append(f'gem "{name}", "{spec}"' if spec else f'gem "{name}"')
        return fname, "\n".join(out) + "\n"
    if eco == "maven":
        deps = []
        for name, spec in specs:
            group, _, artifact = name.partition("/")
            deps.append(f"<dependency><groupId>{escape(group)}</groupId><artifactId>{escape(artifact)}</artifactId>"
                        f"<version>{escape(spec)}</version></dependency>")
        return fname, ('<project xmlns="http://maven.apache.org/POM/4.0.0"><modelVersion>4.0.0</modelVersion>'
                       "<groupId>rl.version.probe</groupId><artifactId>rl-version-probe</artifactId><version>0.0.0</version>"
                       f"<dependencies>{''.join(deps)}</dependencies></project>\n")
    return None


# ---------------------------------------------------------------------------
# scanning (cached)
# ---------------------------------------------------------------------------

def _report_packages(report: dict) -> list:
    return report.get("analysis", {}).get("report", {}).get("packages", [])


def _index_by_name(report: dict) -> dict:
    """Map package name -> report package entry (first wins)."""
    out: dict = {}
    for pkg in _report_packages(report):
        _, name, _ = parse_purl(pkg.get("purl", ""))
        if name and name not in out:
            out[name] = pkg
    return out


def _pick_pkg(report: dict, name: str, version: str) -> "dict | None":
    """Find the report package matching BOTH name and version. A purl-pair scan puts two versions of
    the same name in one report, so name-only indexing (first wins) is ambiguous — match on version."""
    for pkg in _report_packages(report or {}):
        _, n, v = parse_purl(pkg.get("purl", ""))
        if n == name and v == version:
            return pkg
    return None


def _pick_other(report: dict, name: str, exclude_version: str) -> "dict | None":
    """The entry of `name` whose version is NOT `exclude_version` — used to find the target in a
    current,target purl-pair scan when the resolver normalized the requested version string (so an
    exact match on the requested version would falsely read as not-found)."""
    for pkg in _report_packages(report or {}):
        _, n, v = parse_purl(pkg.get("purl", ""))
        if n == name and v != exclude_version:
            return pkg
    return None


def _index_plan_by_name(report: dict) -> dict:
    """Map package name -> plan-shape package dict (via plan.py _build_packages), so a candidate
    version can be rendered by make-report exactly like a scanned package."""
    out: dict = {}
    for p in _PLAN._build_packages(_report_packages(report), ""):
        _, name, _ = parse_purl(p.get("purl", ""))
        if name and name not in out:
            out[name] = p
    return out


def _build_card(cand_plan: "dict | None", cand_ver: str, eco: str, name: str,
                resolved_ids: set, current_findings: list) -> dict:
    """A plan-shape package payload for an alternate version, so make-report can render the whole
    card 'as if scanned'. Resolved CVEs (present now, gone in the candidate) are merged back in
    stamped remediation.resolved so the CVE table shows them FIXED."""
    base = cand_plan or {}
    card = {
        "purl":             base.get("purl") or f"pkg:{eco}/{name}@{cand_ver}",
        "recommendation":   base.get("recommendation", "APPROVE"),
        "effective_status": base.get("effective_status"),
        "report_url":       base.get("report_url", ""),   # per-version portal report (Full report link)
        "removed":          bool(base.get("removed")),     # version pulled from the registry (yanked)
        "quarantined":      bool(base.get("quarantined")),
        "published":        base.get("published"),
        "license":          base.get("license", ""),
        "safe_assessment":  base.get("safe_assessment", {}),
        "policy_violations": base.get("policy_violations", {}),
        "governance":       base.get("governance", []),
        "indicators":       base.get("indicators", []),
        "classifications":  base.get("classifications", []),
        "dependencies":     base.get("dependencies", []),
        "findings":         list(base.get("findings", [])),
    }
    # Merge resolved CVEs back in as FIXED so the CVE table shows them (RISK = FIXED). Only
    # vulnerability findings — resolved policy/threat issues are already reflected by the candidate's
    # clean safe_assessment / policy_violations dicts, and would otherwise skew the card's status.
    have = {f.get("id") for f in card["findings"]}
    for f in current_findings:
        if (f.get("id") in resolved_ids and f.get("type") == "vulnerability"
                and f.get("id") not in have):
            card["findings"].append({
                **f,
                "remediation": {"status": "resolved", "action": "upgrade",
                                "new_version": cand_ver,
                                "summary": f"Resolved by upgrade to {cand_ver}"},
            })
    # Apply the INSTALLED version's decisions to this candidate so every version is judged by the same
    # rules (component_not_present propagation, same-CVE inheritance, needs_triage for genuinely-new
    # findings) and recompute the candidate badge. This is the SHARED transfer -- the identical call
    # runs after any decision mutation (plan.py _recompute_effective_statuses_db) so cards stay fresh.
    _PLAN.apply_installed_decisions_to_card(card, current_findings)
    return card


class Scanner:
    def __init__(self, rl_protect: str, recipe: dict, profile_path: "Path | str | None",
                 cache_dir: Path, connection_id: "str | None", refresh: bool, log, portal: bool = False):
        self.rl = rl_protect
        self.check_deps = recipe.get("check_deps") or "release"
        self.depth = recipe.get("transitive_depth")
        # Artifact target from the profile or the recipe. Every scan this class runs must use the
        # SAME target the plan was built under, or a candidate version's findings would describe a
        # different wheel than the installed baseline and the diff would be meaningless.
        profile_target = _PLAN.profile_target(profile_path)
        self.target = profile_target or recipe.get("target") or None
        self.target_flags = [] if profile_target else _PLAN.target_flags(self.target)
        self.profile = profile_path
        self.cache = cache_dir
        self.connection_id = connection_id
        self._connection = (connection_id or "").strip() or "default"
        self.refresh = refresh
        self.log = log
        self.cache.mkdir(parents=True, exist_ok=True)
        self._profile_sig = "portal" if portal else ""
        if profile_path and Path(profile_path).is_file():
            self._profile_sig = hashlib.sha256(Path(profile_path).read_bytes()).hexdigest()[:8]
        elif profile_path:
            self._profile_sig = str(profile_path)

    def _key(self, eco: str, text: str) -> str:
        # Cache key is the manifest TEXT (+ recipe + profile) — NOT the role/round label — so
        # identical manifests share one cached scan regardless of which round produced them.
        # The TARGET is part of the key: the same manifest scanned under a different target resolves
        # different artifacts, so omitting it would silently serve a cross-target cached scan.
        h = hashlib.sha256(
            f"{eco}|{self.check_deps}|{self.depth}|{self._profile_sig}"
            f"|{' '.join(self.target_flags)}|{self._connection}|{text}".encode()
        ).hexdigest()[:12]
        return f"scan-{eco}-{h}.json"

    def _target_args(self, eco: str) -> list:
        """Target flags for an ecosystem. Artifact selection is PyPI-only, so npm/gem scans must not
        carry them (`purl` batches are mixed — the caller filters those itself)."""
        return list(self.target_flags) if eco in ("pypi", "purl") else []

    def scan(self, eco: str, role: str, specs: list[tuple[str, str]]) -> "dict | None":
        if eco in PURL_PROBE_ECOSYSTEMS:
            return self.scan_purls(role, [f"pkg:{eco}/{quote(name, safe='')}" + (f"@{spec}" if spec else "") for name, spec in specs])
        built = build_manifest(eco, specs)
        if not built:
            return None
        fname, text = built
        out = self.cache / self._key(eco, text)
        if out.exists() and not self.refresh:
            self.log(f"  [cache] {eco}/{role} ({len(specs)} pkgs)")
            try:
                return json.loads(out.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                pass  # fall through and re-scan
        with tempfile.TemporaryDirectory(prefix="rl-vexp-", dir=_TMP_DIR) as td:
            mpath = Path(td) / fname
            mpath.write_text(text, encoding="utf-8")
            cmd = [self.rl, "scan", str(mpath), f"--check-deps={self.check_deps}",
                   "--save-report", str(out), "--no-tracking", "--no-color"]
            cmd += self._target_args(eco)
            if self.depth is not None:
                cmd.append(f"--transitive-depth={self.depth}")
            if self.profile:
                cmd += ["--profile", str(self.profile)]
            cmd += ["--connection-id", self._connection]
            self.log(f"  [scan]  {eco}/{role} ({len(specs)} pkgs) ...")
            proc = subprocess.run(cmd, capture_output=True, text=True)
            if not out.exists():
                tail = (proc.stdout or proc.stderr or "").strip().splitlines()[-3:]
                self.log(f"  [warn]  {eco}/{role} scan produced no report: {' / '.join(tail)}")
                return None
            try:
                return json.loads(out.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError) as exc:
                self.log(f"  [warn]  {eco}/{role} report unreadable: {exc}")
                return None

    def scan_purls(self, role: str, purls: list[str]) -> "dict | None":
        """Scan a CSV list of exact purls directly (no manifest) -- the canonical version-diff
        workflow. Used for single-version adds where the artifact must be pinned: each purl keeps its
        `?artifact=` so rl-protect scans the same distribution the plan recorded. Cached by the joined
        purl string (+ recipe/profile). Returns the report, or None if the scan produced nothing."""
        if not purls:
            return None
        joined = ",".join(purls)
        out = self.cache / self._key("purl", joined)
        if out.exists() and not self.refresh:
            self.log(f"  [cache] purl/{role} ({len(purls)} purls)")
            try:
                return json.loads(out.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                pass  # fall through and re-scan
        cmd = [self.rl, "scan", joined, "--save-report", str(out), "--no-tracking", "--no-color"]
        # PyPI-only selection: emit the target only when every purl in the batch is PyPI (an add is
        # always a current/target pair for ONE package, so this is all-or-nothing in practice).
        if all(p.startswith("pkg:pypi/") for p in purls):
            cmd += self._target_args("purl")
        if self.profile:
            cmd += ["--profile", str(self.profile)]
        cmd += ["--connection-id", self._connection]
        self.log(f"  [scan]  purl/{role} ({len(purls)} purls) ...")
        proc = subprocess.run(cmd, capture_output=True, text=True)
        if not out.exists():
            tail = (proc.stdout or proc.stderr or "").strip().splitlines()[-3:]
            self.log(f"  [warn]  purl/{role} scan produced no report: {' / '.join(tail)}")
            return None
        try:
            return json.loads(out.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            self.log(f"  [warn]  purl/{role} report unreadable: {exc}")
            return None


# ---------------------------------------------------------------------------
# diffing (reuses diff-behavior.py)
# ---------------------------------------------------------------------------

def _target_skew(current_pkg: dict, cand_pkg: dict, target) -> bool:
    """True when a target is configured but exactly ONE side of a version diff got an artifact
    selected.

    An unsatisfiable target does not fail the scan -- it silently drops selection and returns a bare
    purl (measured; see plans/ARTIFACT-TARGET-SELECTION.md). So a candidate version with no wheel
    matching the target is scanned as the scanner's *default* artifact while the baseline is the
    targeted one. Comparing those two is comparing different files: a CVE that "disappears" may just
    belong to a different wheel."""
    if not target:
        return False
    purls = [(current_pkg or {}).get("purl") or "", (cand_pkg or {}).get("purl") or ""]
    if not all(p.startswith("pkg:pypi/") for p in purls):
        return False       # selection is PyPI-only; other ecosystems can never skew
    return ("artifact=" in purls[0]) != ("artifact=" in purls[1])


def _skew_adjust(skew: bool, resolves: list, residual: list, not_evaluated: list) -> tuple:
    """Demote a skewed candidate's claims about KNOWN findings to `not_evaluated` -- the honesty
    marker this engine already uses for baseline context skew. `introduces` is deliberately left
    untouched: a newly appearing risk still deserves surfacing, so the adjustment can only warn,
    never clear."""
    if not skew:
        return resolves, residual, not_evaluated
    return [], [], sorted(set(not_evaluated) | set(resolves) | set(residual))


def _ids_in(pkg_entry: dict) -> set:
    """All finding ids present on a scanned package: CVE ids + policy-violation codes."""
    analysis = pkg_entry.get("analysis", {})
    ids = set(analysis.get("vulnerabilities", {}).keys())
    ids |= set(analysis.get("policy", {}).get("violations", {}).keys())
    return ids


def diff_versions(name: str, old_pkg: dict, new_pkg: dict, workdir: Path) -> "dict | None":
    """Run diff-behavior.py on single-package mini-reports; return its parsed JSON (or None).
    diff-behavior matches --package against the raw purl, so pass the encoded name (each mini-report
    holds exactly one package, so the match is unambiguous)."""
    old_path = workdir / "old.json"
    new_path = workdir / "new.json"
    old_path.write_text(json.dumps({"analysis": {"report": {"packages": [old_pkg]}}}), encoding="utf-8")
    new_path.write_text(json.dumps({"analysis": {"report": {"packages": [new_pkg]}}}), encoding="utf-8")
    match = raw_purl_name(old_pkg.get("purl", "")) or name
    proc = subprocess.run(
        [sys.executable, str(DIFF_BEHAVIOR), "--package", match,
         "--old-report", str(old_path), "--new-report", str(new_path), "--json", "--no-error-code"],
        capture_output=True, text=True,
    )
    try:
        return json.loads(proc.stdout)
    except json.JSONDecodeError:
        return None


def _resolved_introduced(diff: dict) -> tuple[set, set]:
    """From diff-behavior JSON, return (resolved_ids, introduced_ids) for CVEs + policy codes."""
    vc = diff.get("vulnerability_changes", {})
    pc = diff.get("policy_violation_changes", {})
    resolved = {d["id"] for d in vc.get("fixed", [])} | {d["rule_id"] for d in pc.get("removed", [])}
    introduced = {d["id"] for d in vc.get("added", [])} | {d["rule_id"] for d in pc.get("added", [])}
    return resolved, introduced


def _family_deltas(diff: dict) -> tuple[list, list]:
    """From diff-behavior JSON, the SAFE-assessment families the candidate clears and the ones it
    trips (`assessment_changes` direction improved / regression), as the lowercase family keys the
    report labels (diff-behavior capitalizes them), sorted. Vulnerabilities are left to the CVE ids,
    so a fixed CVE is never counted twice."""
    cleared, tripped = [], []
    for change in diff.get("assessment_changes") or []:
        name = str(change.get("assessment") or "").strip().lower()
        if not name or name == "vulnerabilities":
            continue
        if change.get("direction") == "improved":
            cleared.append(name)
        elif change.get("direction") == "regression":
            tripped.append(name)
    return sorted(set(cleared)), sorted(set(tripped))


def _deltas(diff: dict) -> dict:
    """Signed net change candidate-vs-current (negative = improvement) for the dropdown stats:
    CVEs, non-CVE issues (policy/threat), and behaviour indicators."""
    vc = diff.get("vulnerability_changes", {})
    pc = diff.get("policy_violation_changes", {})
    ic = diff.get("indicator_changes", {})
    return {
        "cve_delta":      len(vc.get("added", []))  - len(vc.get("fixed", [])),
        "issue_delta":    len(pc.get("added", []))  - len(pc.get("removed", [])),
        "behavior_delta": len(ic.get("added", []))  - len(ic.get("removed", [])),
    }


# ---------------------------------------------------------------------------
# operational risk
# ---------------------------------------------------------------------------

def op_risk(current_ver: str, current_pub: "str | None",
            latest_ver: "str | None", latest_pub: "str | None", ecosystem: str = "") -> dict:
    if not latest_ver:
        return {"latest": None, "behind": False}
    cm, lm = ver_tuple(current_ver), ver_tuple(latest_ver)
    behind = version_newer(latest_ver, current_ver, ecosystem) if ecosystem == "maven" else lm > cm
    major_behind = max(0, lm[0] - cm[0])
    minor_behind = max(0, lm[1] - cm[1]) if lm[0] == cm[0] else None
    patch_behind = max(0, lm[2] - cm[2]) if lm[0] == cm[0] and lm[1] == cm[1] else None
    days = None
    cdt, ldt = parse_dt(current_pub), parse_dt(latest_pub)
    if cdt and ldt:
        days = max(0, (ldt - cdt).days)
    return {
        "latest": latest_ver,
        "latest_published": latest_pub,
        "behind": behind,
        "major_behind": major_behind,
        "minor_behind": minor_behind,
        "patch_behind": patch_behind,
        "days_behind": days,
    }


# ---------------------------------------------------------------------------
# plan IO (always via plan.py - never touch the DB directly)
# ---------------------------------------------------------------------------

def export_plan(plan_path: Path) -> dict:
    proc = subprocess.run([sys.executable, str(PLAN_PY), "export", "--plan", str(plan_path)],
                          capture_output=True, text=True)
    if proc.returncode != 0:
        sys.exit(f"Error: plan export failed: {proc.stderr.strip()}")
    return json.loads(proc.stdout)


def write_results(plan_path: Path, entries: list) -> None:
    if not entries:
        return
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8", dir=_TMP_DIR) as tf:
        json.dump(entries, tf)
        data_file = tf.name
    proc = subprocess.run(
        [sys.executable, str(PLAN_PY), "set-version-options-batch", "--plan", str(plan_path),
         "--data-file", data_file],
        capture_output=True, text=True,
    )
    Path(data_file).unlink(missing_ok=True)
    if proc.returncode != 0:
        sys.exit(f"Error: writing version options failed: {proc.stderr.strip()}")
    sys.stderr.write(proc.stderr)


def _write_one(plan_path: Path, manifest_id: str, purl: str, version_options: dict) -> None:
    # Route through write_results (a temp --data-file), NOT an inline --data CLI arg: version_options
    # carries full per-candidate `card` payloads and easily blows past the OS command-line length
    # limit (on Windows that surfaces as the misleading WinError 206 "filename too long").
    write_results(plan_path, [{"manifest_id": manifest_id, "purl": purl,
                               "version_options": version_options}])


def _add_one_version(args, packages, recipe, scanner, log) -> int:
    """`--add` mode: fetch ONE user-supplied version/purl for a package, diff it against the current
    version, and append it as a candidate to that package's version switcher (dedup + re-sort)."""
    if not args.purl or not args.version:
        return log("Error: --add requires --purl and --version") or 2
    base = args.purl.split("?")[0]
    pkg = (next((p for p in packages if p.get("purl") == args.purl), None)
           or next((p for p in packages if p.get("purl", "").split("?")[0] == base), None))
    if not pkg:
        return log(f"Error: package not found in plan: {args.purl}") or 2

    eco, name, cur_ver = parse_purl(pkg.get("purl", ""))
    raw = args.version.strip()
    if raw.startswith("pkg:"):
        # A full purl was pasted -- it must be the SAME package (we only add versions of this one).
        r_eco, r_name, r_ver = parse_purl(raw)
        if (r_eco, r_name) != (eco, name):
            return log(f"Error: that purl is for {r_eco}/{r_name}, not {name}; "
                       f"enter a version of {name}") or 2
        tver = r_ver
        # A pinned `?artifact=` is no longer honoured: the scan target decides which artifact each
        # version resolves to, and letting a pasted filename override it for ONE candidate would make
        # that row incomparable with the rest of the switcher. Say so rather than ignoring it quietly.
        if "artifact=" in raw:
            log(f"  note: ignoring the pinned artifact in the pasted purl -- {name}@{tver} is "
                f"resolved by the plan's scan target (change it with `plan.py set-target`)")
    else:
        tver = raw
    if not tver:
        return log(f"Error: could not read a version from '{args.version}'") or 2
    existing = (pkg.get("version_options") or {}).get("candidates") or []
    added_now = {c.get("version") for c in existing if c.get("role") == "added"}
    if tver not in added_now and len(added_now) >= MAX_ADDED_VERSIONS:
        return log(f"  {name}: limit of {MAX_ADDED_VERSIONS} added versions reached; "
                   f"remove one before adding another") or 0
    if tver == cur_ver:
        log(f"  {name}@{tver} is already the current version; nothing to add")
        return 0

    # No manifest for a single add: scan both versions as a purl PAIR in ONE rl-protect command --
    # the canonical version-diff workflow. Both sides are bare `pkg:eco/name@version` and the recipe's
    # target (applied by scan_purls) selects the equivalent artifact for each, so the two sides are
    # comparable by construction. The diff is computed between these two SCANNED entries, so it does
    # not matter that the plan's stored purl may carry a qualifier of its own.
    current_purl = version_purl(pkg.get("purl", ""), cur_ver)
    target_purl = version_purl(pkg.get("purl", ""), tver)
    report = scanner.scan_purls(f"{name}-{tver}", [current_purl, target_purl])
    if report is None:
        return log(f"Error: rl-protect scan failed for {name} ({cur_ver} -> {tver})") or 2
    current_pkg = _pick_pkg(report, name, cur_ver)
    # Prefer an exact version match; fall back to "the entry of <name> that isn't the baseline" so a
    # resolver-normalized version string (tver != resolved) doesn't read as not-found.
    target_pkg  = _pick_pkg(report, name, tver) or _pick_other(report, name, cur_ver)
    if not target_pkg:
        # The version does not exist -> error, do not add a row (no fallback).
        return log(f"Error: rl-protect could not find {name}@{tver} (that version does not exist)") or 2
    if not current_pkg:
        return log(f"Error: baseline {name}@{cur_ver} did not resolve from {current_purl}") or 2
    res_ver = parse_purl(target_pkg.get("purl", ""))[2] or tver
    if res_ver == cur_ver:
        log(f"  {name}@{res_ver} is the current version; nothing to add")
        return 3
    dup = next((c for c in existing if c.get("version") == res_ver), None)
    if dup and dup.get("role") != "added":
        # Already a managed patch/minor/latest candidate -- don't silently downgrade it to "added".
        log(f"  {name}@{res_ver} is already a {dup.get('role')} candidate; not added")
        return 3
    cand_plan_list = _PLAN._build_packages([target_pkg], "")
    cand_plan = cand_plan_list[0] if cand_plan_list else None
    with tempfile.TemporaryDirectory(prefix="rl-vadd-", dir=_TMP_DIR) as td:
        diff = diff_versions(name, current_pkg, target_pkg, Path(td))
    if diff is None:
        return log(f"Error: diff failed for {name}@{res_ver}") or 2

    plan_ids = [f["id"] for f in pkg.get("findings", [])]
    baseline_ids = _ids_in(current_pkg)
    resolved_set, introduced_set = _resolved_introduced(diff)
    resolves      = [i for i in plan_ids if i in resolved_set]
    residual      = [i for i in plan_ids if i in baseline_ids and i not in resolved_set]
    not_evaluated = [i for i in plan_ids if i not in baseline_ids]
    introduces    = sorted(introduced_set - set(plan_ids))
    skew = _target_skew(current_pkg, target_pkg, scanner.target)
    if skew:
        log(f"  [warn]  {name}@{res_ver}: no artifact matches the scan target; findings are not "
            f"comparable with the installed version and are reported as not-evaluated")
    resolves, residual, not_evaluated = _skew_adjust(skew, resolves, residual, not_evaluated)
    family_resolves, family_introduces = _family_deltas(diff)
    deltas = _deltas(diff)
    candidate = {
        "role": "added", "roles": ["added"], "version": res_ver,
        "published": target_pkg.get("published"),
        "recommendation": target_pkg.get("analysis", {}).get("recommendation"),
        "resolves": resolves, "introduces": introduces, "residual": residual,
        "family_resolves": family_resolves, "family_introduces": family_introduces,
        "not_evaluated": not_evaluated, "new_risks": bool(diff.get("new_risks")),
        "target_skew": skew,
        "counts": {"resolved": len(resolves), "introduced": len(introduces),
                   "residual": len(residual), "family_resolved": len(family_resolves), **deltas},
        "card": _build_card(cand_plan, res_ver, eco, name, set(resolves), pkg.get("findings", [])),
        # Full behaviour diff (indicator/policy/vulnerability changes, with labels straight from the
        # scan reports) so the report's upgrade-review dialog can render it without re-deriving.
        "diff": diff,
    }
    _carry_behavior_review(candidate["card"], pkg, res_ver)

    vo = pkg.get("version_options") or {
        "current": {"version": cur_ver, "published": pkg.get("published")},
        "candidates": [], "scanned_at": _now(), "recipe": recipe,
    }
    cands = [c for c in (vo.get("candidates") or []) if c.get("version") != res_ver]  # dedup
    cands.append(candidate)
    cands.sort(key=lambda c: _MAKE_REPORT._version_sort_key(c.get("version", ""), eco))
    vo["candidates"] = cands
    _write_one(args.plan, pkg.get("manifest_id", ""), pkg["purl"], vo)
    log(f"Added {name}@{res_ver}: resolves {len(resolves)}, issues {deltas['issue_delta']:+d}, "
        f"CVEs {deltas['cve_delta']:+d}, behavior {deltas['behavior_delta']:+d}")
    return 0


def _remove_one_version(args, packages, log) -> int:
    """`--remove` mode: drop one (typically user-added) candidate from a package's switcher. No scan —
    just edit version_options and write it back."""
    if not args.purl or not args.version:
        return log("Error: --remove requires --purl and --version") or 2
    base = args.purl.split("?")[0]
    pkg = (next((p for p in packages if p.get("purl") == args.purl), None)
           or next((p for p in packages if p.get("purl", "").split("?")[0] == base), None))
    if not pkg:
        return log(f"Error: package not found in plan: {args.purl}") or 2
    vo = pkg.get("version_options")
    pname = parse_purl(pkg["purl"])[1]
    if not vo:
        log(f"  {pname}: nothing to remove (no version options on this package)")
        return 3   # distinct "nothing removed" code so the bridge needn't parse stderr
    raw = args.version.strip()
    tver = parse_purl(raw)[2] if raw.startswith("pkg:") else raw
    before = vo.get("candidates") or []
    # Only USER-ADDED candidates are removable (the report's trash button shows only on added rows).
    # The managed patch/minor/latest candidates are recomputed by a full explore run, not removable.
    after = [c for c in before if not (c.get("version") == tver and c.get("role") == "added")]
    if len(after) == len(before):
        if any(c.get("version") == tver for c in before):
            log(f"  {pname}@{tver} is a managed candidate (not user-added); not removed")
        else:
            log(f"  {pname}@{tver} is not a candidate; nothing removed")
        return 3   # distinct "nothing removed" code (see above)
    vo["candidates"] = after
    _write_one(args.plan, pkg.get("manifest_id", ""), pkg["purl"], vo)
    log(f"Removed {parse_purl(pkg['purl'])[1]}@{tver}")
    return 0


def project_profile(project_dir: Path) -> "Path | None":
    """The project's on-disk rl-profile.json, or None if the project has no custom profile.

    The plan's *stored* profile is rl-protect's resolved-profile description (a {name, info,
    content} wrapper), not a scannable rl-profile — so we read the real profile from disk, using
    the same lookup order as the assessor/bridge."""
    try:
        (layout.version_cache_dir(project_dir) / "scan-safe-profile.json").unlink()
    except OSError:  # no copy left by an older version
        pass
    candidates = [layout.profile_file(project_dir), project_dir / "rl-profile.json"]
    return next((c for c in candidates if c.exists()), None)


# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------

def _carry_behavior_review(card: dict, pkg: dict, cand_ver: str) -> None:
    """Keep the candidate triager's behavior verdicts (`plan.py judge-behavior`) across a re-explore:
    a verdict says whether a behavior is expected for what this package is, so it holds for the same
    target version whatever the fresh diff looks like. Without this every explore erased them and a
    behavior sent to human review could be re-judged, and applied, before the human answered."""
    prior = (pkg.get("version_options") or {}).get("candidates") or []
    for cand in prior:
        if cand.get("version") != cand_ver:
            continue
        reviews = (cand.get("card") or {}).get("behavior_review")
        if isinstance(reviews, dict) and reviews:
            card["behavior_review"] = dict(reviews)
        return


def _needs_upgrade(pkg: dict, include_not_affected: bool = False, max_priority=None) -> bool:
    """A package the remediator might actually upgrade -- a *triage survivor*. The rule is
    finding-state.py's `package_needs_work`, shared with the desktop engine so the explorer's scope
    and the upgrade set can never disagree: an open vulnerability (exploitable or still untriaged),
    an open warning/fail-tier policy finding, or a SAFE family still at warning/fail. Used by
    --actionable to scope the (expensive) version_options exploration to the packages worth fixing."""
    return bool(_FINDING_STATE.package_needs_work(pkg, include_not_affected, max_priority))


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--plan", required=True, type=Path)
    ap.add_argument("--profile", default=None)
    ap.add_argument("--no-profile", action="store_true", dest="no_profile")
    ap.add_argument("--cache-dir", default=None, dest="cache_dir", type=Path)
    ap.add_argument("--refresh", action="store_true")
    ap.add_argument("--rl-protect", default="rl-protect", dest="rl_protect")
    ap.add_argument("--connection-id", default=None, dest="connection_id")
    ap.add_argument("--limit", type=int, default=None)
    ap.add_argument("--quiet", action="store_true")
    ap.add_argument("--bridge-progress", default=None, dest="bridge_progress")
    ap.add_argument("--add", action="store_true",
                    help="Add one user-supplied version to a package's switcher (needs --purl and --version)")
    ap.add_argument("--remove", action="store_true",
                    help="Remove one added version from a package's switcher (needs --purl and --version)")
    ap.add_argument("--purl", default=None, help="(--add/--remove) the package's current purl")
    ap.add_argument("--version", default=None,
                    help="(--add/--remove) the version or purl to add/remove")
    ap.add_argument("--actionable", action="store_true",
                    help="explore only triage survivors -- packages that still have an OPEN/exploitable "
                         "CVE to resolve; every other package's stored version data is left untouched")
    ap.add_argument("--package", default=None,
                    help="Explore ONLY this package (its current purl) instead of the whole plan")
    ap.add_argument("--include-not-affected", action="store_true", dest="include_not_affected",
                    help="(--actionable) also explore packages whose only open vulnerabilities the triager cleared as not reachable")
    ap.add_argument("--max-priority", type=int, default=None, dest="max_priority", choices=[0, 1, 2, 3],
                    help="(--actionable) leave out packages whose only open vulnerabilities are untriaged and above this priority")
    args = ap.parse_args()

    if not args.plan.exists():
        return print(f"Error: plan not found: {args.plan}", file=sys.stderr) or 2
    if not args.remove and shutil.which(args.rl_protect) is None and not Path(args.rl_protect).exists():
        return print(f"Error: rl-protect not found: {args.rl_protect}", file=sys.stderr) or 2

    # The plan lives at <project>/.rl-protect/plan/, so resolve the project root from it and
    # route all scratch into <project>/.rl-protect/tmp instead of the system temp dir.
    project = layout.project_root(args.plan) or args.plan.parent
    global _TMP_DIR
    _tmp = layout.tmp_dir(project)
    _tmp.mkdir(parents=True, exist_ok=True)
    _TMP_DIR = str(_tmp)

    bridge_py = _SCRIPTS_DIR / "bridge.py"

    def log(msg: str) -> None:
        if not args.quiet:
            print(msg, file=sys.stderr)
        if args.bridge_progress:
            subprocess.run([sys.executable, str(bridge_py), "progress", args.bridge_progress, msg.strip()],
                           capture_output=True, text=True)

    plan = export_plan(args.plan)
    analysis  = plan.get("analysis", {})
    recipe    = analysis.get("recipe") or {}
    packages  = analysis.get("packages", [])

    if args.remove:
        return _remove_one_version(args, packages, log)

    cache_dir = args.cache_dir or layout.version_cache_dir(project)
    profile_path = None if args.no_profile else args.profile or project_profile(project)
    if profile_path:
        log(f"Scan profile: {profile_path}")

    scanner = Scanner(args.rl_protect, recipe, profile_path, cache_dir,
                      args.connection_id, args.refresh, log, portal=args.no_profile)

    if args.add:
        return _add_one_version(args, packages, recipe, scanner, log)

    if args.package:
        # Single-package mode (the report's per-package "Find upgrade versions"): explore just this
        # one. Filtering `packages` here narrows the targets, the all-latest manifest, op_risk, and
        # the write to this package alone -- every other package's stored data is left untouched.
        base = args.package.split("?")[0]
        packages = [p for p in packages
                    if p.get("purl") == args.package or p.get("purl", "").split("?")[0] == base]
        if not packages:
            return log(f"Error: package not found in plan: {args.package}") or 2
        log(f"Exploring only {parse_purl(args.package)[1]} ({len(packages)} row(s))")

    if args.actionable:
        # Triage-survivor scope: explore only packages still worth upgrading. Like --package, filtering
        # `packages` here narrows the targets, op_risk, and the write to just these rows -- every other
        # package (cleared as not-reachable / accepted / resolved) keeps its stored data untouched.
        before = len(packages)
        packages = [p for p in packages if _needs_upgrade(p, args.include_not_affected, args.max_priority)]
        log(f"Actionable scope: {len(packages)} of {before} findings-package(s) still have open "
            f"work an upgrade could clear; exploring only those.")
        if not packages:
            log("No actionable packages -- nothing to explore (findings cleared / not-reachable / accepted).")
            return 0

    # Every findings-package gets explored. A package name maps to one expression per manifest, so
    # when the SAME name appears at several versions (e.g. a direct dep and a transitive pin), each
    # version is assigned to a distinct "round"; each round scans its own role manifests. Most names
    # appear once (round 0); duplicates add a round, so each version row gets its own candidates.
    from collections import defaultdict
    eco_all: dict[str, dict] = {}                  # eco -> {name: any current version} (for all-latest)
    round_of: dict[tuple[str, str], int] = defaultdict(int)
    targets: list[dict] = []                       # one entry per findings-package version
    for pkg in sorted(packages, key=lambda p: (parse_purl(p.get("purl", ""))[0],
                                               parse_purl(p.get("purl", ""))[1],
                                               ver_tuple(parse_purl(p.get("purl", ""))[2]))):
        eco, name, ver = parse_purl(pkg.get("purl", ""))
        if not eco or not name:
            continue
        eco_all.setdefault(eco, {})[name] = ver
        if pkg.get("findings") or args.package:
            rnd = round_of[(eco, name)]
            round_of[(eco, name)] += 1
            targets.append({"eco": eco, "name": name, "ver": ver, "round": rnd,
                            "purl": pkg["purl"], "manifest_id": pkg["manifest_id"], "pkg": pkg})

    if args.limit is not None:
        targets = targets[:args.limit]
    # (eco, round) -> {name: current version} for that round's role manifests
    round_findings: dict[tuple[str, int], dict] = {}
    for t in targets:
        round_findings.setdefault((t["eco"], t["round"]), {})[t["name"]] = t["ver"]

    n_rounds = (max((t["round"] for t in targets), default=-1) + 1)
    log(f"Exploring versions: {len(targets)} findings-package(s) across "
        f"{len({t['eco'] for t in targets})} ecosystem(s) / {n_rounds} round(s); "
        f"operational risk for {len(packages)} package(s).")

    # 1. Scan: the all-package latest manifest (op_risk) + role manifests per (eco, round).
    role_reports: dict[tuple[str, int, str], dict] = {}   # (eco, round, role) -> name-indexed report
    role_plan: dict[tuple[str, int, str], dict] = {}      # (eco, round, role) -> name-indexed plan pkg
    latest_all: dict[str, dict] = {}                      # eco -> name-indexed all-package latest report
    for eco, names in eco_all.items():
        all_specs = [(n, role_expr(eco, "latest", v) or "") for n, v in names.items()]
        rep = scanner.scan(eco, "all-latest", all_specs)
        if rep and eco == "maven":
            rep = _repin_maven_flavour(scanner, "all-latest", names, rep)
        if rep:
            latest_all[eco] = _index_by_name(rep)
    for (eco, rnd), names in round_findings.items():
        for role in ("current",) + ROLES:
            specs = [(n, role_expr(eco, role, v)) for n, v in names.items()]
            specs = [(n, s) for n, s in specs if s is not None]
            rep = scanner.scan(eco, f"{role}.r{rnd}", specs)
            if rep and eco == "maven":
                rep = _repin_maven_flavour(scanner, f"{role}.r{rnd}", names, rep)
            if rep:
                role_reports[(eco, rnd, role)] = _index_by_name(rep)
                role_plan[(eco, rnd, role)] = _index_plan_by_name(rep)

    # 2. Per findings-package, diff current vs each role and aggregate into version_options.
    results: list = []
    with tempfile.TemporaryDirectory(prefix="rl-vdiff-", dir=_TMP_DIR) as td:
        workdir = Path(td)
        for tgt in targets:
            eco, name, rnd, pkg = tgt["eco"], tgt["name"], tgt["round"], tgt["pkg"]
            current_pkg = role_reports.get((eco, rnd, "current"), {}).get(name)
            if not current_pkg:
                log(f"  [skip]  {eco}/{name}@{tgt['ver']}: current version did not scan")
                continue
            plan_ids = [f["id"] for f in pkg.get("findings", [])]
            baseline_ids = _ids_in(current_pkg)
            current_ver = parse_purl(current_pkg.get("purl", ""))[2]

            by_version: dict[str, dict] = {}
            for role in ROLES:
                role_pkg = role_reports.get((eco, rnd, role), {}).get(name)
                if not role_pkg:
                    continue
                cand_ver = parse_purl(role_pkg.get("purl", ""))[2]
                if not cand_ver or cand_ver == current_ver:
                    continue  # no upgrade for this role
                if eco == "maven" and not maven_in_band(role, current_ver, cand_ver):
                    log(f"  [skip]  {eco}/{name}@{cand_ver} ({role}): outside the {role} range of {current_ver}")
                    continue
                if eco == "maven" and not maven_stable(current_ver, cand_ver):
                    log(f"  [skip]  {eco}/{name}@{cand_ver} ({role}): a prerelease of a released {current_ver}")
                    continue
                if not version_newer(cand_ver, current_ver, eco):
                    log(f"  [skip]  {eco}/{name}@{cand_ver} ({role}): not newer than {current_ver}")
                    continue
                if cand_ver in by_version:
                    by_version[cand_ver]["roles"].append(role)
                    continue
                diff = diff_versions(name, current_pkg, role_pkg, workdir)
                if diff is None:
                    log(f"  [warn]  {eco}/{name}@{cand_ver}: diff failed")
                    continue
                resolved_set, introduced_set = _resolved_introduced(diff)
                resolves     = [i for i in plan_ids if i in resolved_set]
                residual     = [i for i in plan_ids if i in baseline_ids and i not in resolved_set]
                not_evaluated = [i for i in plan_ids if i not in baseline_ids]
                # "introduces" = genuinely new problems this version adds. Exclude ids the user
                # already knows (plan findings) so a baseline context-skew can't double-count a
                # known finding as both not_evaluated and newly introduced.
                introduces   = sorted(introduced_set - set(plan_ids))
                skew = _target_skew(current_pkg, role_pkg, scanner.target)
                if skew:
                    log(f"  [warn]  {eco}/{name}@{cand_ver}: no artifact matches the scan target; "
                        f"not comparable with the installed version")
                resolves, residual, not_evaluated = _skew_adjust(skew, resolves, residual, not_evaluated)
                family_resolves, family_introduces = _family_deltas(diff)
                cand_plan = role_plan.get((eco, rnd, role), {}).get(name)
                card = _build_card(cand_plan, cand_ver, eco, name,
                                   set(resolves), pkg.get("findings", []))
                _carry_behavior_review(card, pkg, cand_ver)
                by_version[cand_ver] = {
                    "target_skew": skew,
                    "role": role,
                    "roles": [role],
                    "version": cand_ver,
                    "published": role_pkg.get("published"),
                    "recommendation": role_pkg.get("analysis", {}).get("recommendation"),
                    "resolves": resolves,
                    "introduces": introduces,
                    "residual": residual,
                    "family_resolves": family_resolves,
                    "family_introduces": family_introduces,
                    "not_evaluated": not_evaluated,
                    "new_risks": bool(diff.get("new_risks")),
                    "counts": {"resolved": len(resolves), "introduced": len(introduces),
                               "residual": len(residual), "family_resolved": len(family_resolves),
                               **_deltas(diff)},
                    "card": card,
                    # Full behaviour diff (labels from the scan reports) for the report's upgrade
                    # dialog - the report renders it directly instead of re-deriving.
                    "diff": diff,
                }

            candidates = sorted(by_version.values(), key=lambda c: _MAKE_REPORT._version_sort_key(c["version"], eco))
            for c in candidates:                       # primary role = most significant
                c["role"] = max(c["roles"], key=lambda r: _ROLE_RANK[r])
                c["roles"] = sorted(set(c["roles"]), key=lambda r: _ROLE_RANK[r])

            version_options = {
                "current": {"version": current_ver, "published": current_pkg.get("published")},
                "candidates": candidates,
                "scanned_at": _now(),
                "recipe": recipe,
            }
            entry = _result_entry(pkg, version_options=version_options)
            results.append(entry)
            log(f"  [done]  {eco}/{name}@{current_ver}: "
                f"{len(candidates)} candidate(s), "
                f"{sum(c['counts']['resolved'] for c in candidates)} resolution(s) found")

    # 3. Operational risk for every package (from the all-package latest scan). Key by
    # (manifest_id, purl) -- the plan's row identity -- so the same purl in two manifests doesn't
    # collapse to one entry (which would leave the other manifest's row with no version data).
    result_by_key = {(e["manifest_id"], e["purl"]): e for e in results}
    for pkg in packages:
        eco, name, ver = parse_purl(pkg.get("purl", ""))
        latest_pkg = latest_all.get(eco, {}).get(name)
        latest_ver = parse_purl(latest_pkg.get("purl", ""))[2] if latest_pkg else None
        latest_pub = latest_pkg.get("published") if latest_pkg else None
        if eco == "maven" and latest_ver and not maven_stable(ver, latest_ver):
            latest_ver = latest_pub = None
        risk = op_risk(ver, pkg.get("published"), latest_ver, latest_pub, eco)
        key = (pkg.get("manifest_id", ""), pkg["purl"])
        entry = result_by_key.get(key)
        if entry is None:
            entry = _result_entry(pkg)
            entry["version_options"] = None   # clear any stale candidates on non-target rows
            results.append(entry)
            result_by_key[key] = entry
        entry["op_risk"] = risk

    write_results(args.plan, results)

    behind = sum(1 for e in results if (e.get("op_risk") or {}).get("behind"))
    log(f"Done: wrote version data for {len(results)} package(s); {behind} behind latest.")
    return 0


def _repin_maven_flavour(scanner, label: str, names: dict, report: dict) -> dict:
    pins = {}
    for pkg in _report_packages(report):
        _, name, ver = parse_purl(pkg.get("purl", ""))
        pinned = maven_flavour_pin(ver, names.get(name) or "") if name in names else None
        if pinned:
            pins[name] = pinned
    repinned = scanner.scan("maven", f"{label}.flavour", sorted(pins.items())) if pins else None
    if not repinned:
        return report
    swapped = {name: pkg for name, pkg in _index_by_name(repinned).items() if name in pins}
    packages = [swapped.get(parse_purl(pkg.get("purl", ""))[1], pkg) for pkg in _report_packages(report)]
    analysis = report.get("analysis") or {}
    return {**report, "analysis": {**analysis, "report": {**(analysis.get("report") or {}), "packages": packages}}}


def _result_entry(pkg: dict, version_options=None) -> dict:
    entry = {"manifest_id": pkg.get("manifest_id", ""), "purl": pkg.get("purl", "")}
    if version_options is not None:
        entry["version_options"] = version_options
    return entry


def _now() -> str:
    # Stamped by the engine at run time (not in workflow-replay context), so a bare now() is fine.
    return datetime.now().astimezone().isoformat(timespec="seconds")


if __name__ == "__main__":
    sys.exit(main())
