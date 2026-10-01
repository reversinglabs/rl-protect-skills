"""Canonical on-disk layout for the rl-appsec pipeline's artifacts.

Single source of truth for where every artifact the pipeline produces lives.
Everything is namespaced under ``<project>/.rl-protect/`` so the whole working
set can be ``.gitignore``-d, inspected, or removed as one unit::

    <project>/.rl-protect/
      rl-profile.json            scan profile (user-editable config)
      plan/
        remediation-plan.db      the shared remediation plan (SQLite)
        actions.jsonl            bridge action queue (append-only)
        bridge-token             per-session bridge capability token (0600)
      reports/
        security-report.html     interactive HTML report
        rl-protect.vex.json      VEX export
        <eco>.report.json        per-ecosystem rl-protect scan output
      cache/
        version-cache/           alternate-version explorer scan cache
      tmp/                        ephemeral working dirs (scan/diff scratch)

The Python scripts import this module so their defaults stay consistent; the
agent/skill markdown mirrors the same paths (it can't import Python). Keep the
two in sync when the layout changes.
"""

import os
from pathlib import Path

# The single hidden directory that holds every pipeline artifact. Overridable via the
# RL_PROTECT_DIRNAME env var so a parallel scan set can live in e.g. `.rl-protect-new` without
# clobbering an existing `.rl-protect/`. Every script imports this module, so one read here keeps
# plan_db()/reports_dir()/project_root()/… all consistent. Default is unchanged.
RL_DIRNAME = os.environ.get("RL_PROTECT_DIRNAME") or ".rl-protect"


# --- the four category subfolders -----------------------------------------

def rl_dir(project) -> Path:
    return Path(project) / RL_DIRNAME


def plan_dir(project) -> Path:
    return rl_dir(project) / "plan"


def reports_dir(project) -> Path:
    return rl_dir(project) / "reports"


def cache_dir(project) -> Path:
    return rl_dir(project) / "cache"


def tmp_dir(project) -> Path:
    return rl_dir(project) / "tmp"


# --- individual artifacts --------------------------------------------------

def plan_db(project) -> Path:
    return plan_dir(project) / "remediation-plan.db"


def queue_file(project) -> Path:
    return plan_dir(project) / "actions.jsonl"


def token_file(project) -> Path:
    return plan_dir(project) / "bridge-token"


def stop_signal(project) -> Path:
    """Cooperative-stop flag beside the plan. The report's ribbon Stop button (via the bridge) writes
    this file; a long, package-iterative agent (triager / remediator) checks for it at each package
    boundary and halts gracefully after finishing the current package — so the plan is never left in a
    half-written / inconsistent state. The drainer clears it before spawning an agent and after
    resolving the run."""
    return plan_dir(project) / "stop-signal"


def profile_file(project) -> Path:
    return rl_dir(project) / "rl-profile.json"


def report_html(project) -> Path:
    return reports_dir(project) / "security-report.html"


def vex_file(project) -> Path:
    return reports_dir(project) / "rl-protect.vex.json"


def version_cache_dir(project) -> Path:
    return cache_dir(project) / "version-cache"


def scan_report(project, ecosystem) -> Path:
    """The per-ecosystem rl-protect scan output (input to ``plan.py create``)."""
    return reports_dir(project) / f"{ecosystem}.report.json"


# --- resolving the project root from a nested artifact ---------------------

def project_root(path) -> "Path | None":
    """Given any artifact path at or under ``<project>/.rl-protect/``, return
    ``<project>`` — the directory that *contains* the ``.rl-protect`` folder.

    Once artifacts are nested in subfolders, sibling derivations like
    "plan lives beside the report" no longer hold, so callers that only have an
    artifact path (e.g. ``plan.py create`` has the scan report, the bridge has
    the queue) walk back up to the project root with this. Returns ``None`` when
    ``path`` is not inside an ``.rl-protect`` tree, so callers can fall back to a
    sensible default (usually the path's own parent)."""
    p = Path(path).resolve()
    for anc in (p, *p.parents):
        if anc.name == RL_DIRNAME:
            return anc.parent
    return None


def ensure_tree(project) -> None:
    """Create the standard subfolders under ``<project>/.rl-protect/`` (idempotent)."""
    for d in (plan_dir(project), reports_dir(project), cache_dir(project), tmp_dir(project)):
        d.mkdir(parents=True, exist_ok=True)
