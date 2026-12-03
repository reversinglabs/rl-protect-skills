#!/usr/bin/env python3
"""
bridge.py — connects the HTML security report to Claude Code.

The report (make-report.py) renders action buttons next to each finding —
"Triage", "Suppress", "Accept risk", "Fix". When a user clicks one, the intent
has to cross from a browser into a Claude Code session. This module is that
bridge. It does two jobs from a single append-only queue file
(.rl-protect/plan/actions.jsonl, kept beside the plan):

  HTTP side (browser -> queue)
    A loopback-only HTTP listener the report's JavaScript talks to.
      GET  /ping     autodetect probe — the report flips to "online" one-click
                     mode when this answers, and falls back to copy-to-clipboard
                     when it does not.
      POST /action   enqueue an intent {action, cve, purl, manifest, note}.
    Bound to 127.0.0.1 only; CORS-open so a file:// report page can reach it.
    Nothing here executes a remediation — it only records intent.

  MCP side (queue -> Claude)
    A minimal Model Context Protocol stdio server (hand-rolled JSON-RPC 2.0, no
    third-party deps) exposing three tools:
      list_pending_actions   what the user has queued from the report
      get_action             full detail for one queued action
      resolve_action         mark an action done/failed/dismissed/not_applicable once handled
    Claude pulls pending actions, fulfils each with the existing skills/agents
    and plan.py, then resolves it.

Run modes:
  python bridge.py mcp           MCP stdio server + HTTP listener thread (the
                                 mode Claude Code launches via mcpServers).
  python bridge.py serve         HTTP listener only, in the foreground.
  python bridge.py pending       Print pending actions as a JSON array (for a
                                 watch loop to drain — see rl-protect-run-report).
  python bridge.py resolve ID STATUS [NOTE]
                                 Mark a queued action done/failed/dismissed/not_applicable.

Either `serve` or `mcp` accepts `--report PATH`: the HTTP listener then serves
that HTML file at GET / (and /report), so the report can be opened same-origin
over http://127.0.0.1:PORT instead of file://. Loaded that way, the report's
bridge calls are same-origin — no browser Private Network Access prompt.

The queue is an append-only event log: a POST appends a "pending" record; a
resolve appends an update for the same id. Current state is the last event per
id, so writers never rewrite the file (append-only is concurrency-safe enough
for this low volume and survives multiple bridge processes sharing one queue).

Environment overrides:
  RL_BRIDGE_PORT    HTTP port            (default 7357)
  RL_BRIDGE_QUEUE   queue file path      (default ./.rl-protect/plan/actions.jsonl)
"""

import hashlib
import json
import os
import re
import secrets
import subprocess
import sys
import threading
import time
import uuid
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
# Shared profile validator (sibling script). Path-insert so the import works both when
# run as `python bridge.py` and when bridge is loaded by file path (tests, MCP host).
sys.path.insert(0, str(Path(__file__).resolve().parent))
import layout  # noqa: E402
from validator import validate_profile  # noqa: E402

DEFAULT_PORT = 7357
# When `serve`/`mcp` are launched with --report PATH, the HTTP listener serves
# that single HTML file at GET / so the report can be opened same-origin.
REPORT_FILE: "Path | None" = None
SERVER_NAME = "rl-protect-bridge"
SERVER_VERSION = "1.0.0"
# Protocol version we implement; we echo the client's if it sends a known one.
MCP_PROTOCOL_VERSION = "2024-11-05"
# Security limits for the loopback HTTP listener (see the security hardening notes):
MAX_BODY_BYTES = 256 * 1024   # reject larger POST bodies (memory-DoS guard)
MAX_PENDING = 1000            # refuse new actions once the queue backlog is this deep

# Idle auto-shutdown for the `serve` daemon: the open report pings /ping every 5s,
# so a closed tab stops the pings and the bridge winds itself down on its own (no UI,
# no unload hooks -- a reload resumes pinging within 5s so it survives reloads, and any
# still-open tab keeps it alive). The default comfortably exceeds the ~60s background-tab
# setInterval throttle, so a backgrounded-but-open report stays up. Override with
# RL_BRIDGE_IDLE_TIMEOUT (seconds); 0 disables.
IDLE_SHUTDOWN_SECONDS = 120


def _desktop_runtime_status() -> dict:
    """Desktop-host integration: when the embedding application maintains a runtime
    descriptor file (RL_AGENT_RUNTIME_FILE, JSON {id, name, model, status, vision}), fold it
    into bridge-identified JSON responses so the report's runtime pill can show the
    live agent instead of its generic fallback. Standalone bridges (no env var) are
    unaffected. The file is app-written and never derived from request input."""
    path = os.environ.get('RL_AGENT_RUNTIME_FILE', '')
    if not path:
        return {}
    try:
        value = json.loads(Path(path).read_text(encoding='utf-8'))
    except (OSError, ValueError, TypeError):
        return {}
    return {
        'runtime': str(value.get('id', '')),
        'runtime_name': str(value.get('name', 'AI runtime')),
        'runtime_model': str(value.get('model', '')),
        'runtime_status': str(value.get('status', 'ready')),
        'runtime_vision': bool(value.get('vision', False)),
    }

# Monotonic timestamp of the last /ping, guarded for the watchdog thread.
_last_ping = time.monotonic()
_last_ping_lock = threading.Lock()


def _touch_heartbeat() -> None:
    """Record that a report tab is alive (called on every /ping)."""
    global _last_ping
    with _last_ping_lock:
        _last_ping = time.monotonic()


def _seconds_since_ping() -> float:
    with _last_ping_lock:
        return time.monotonic() - _last_ping


def idle_timeout() -> float:
    """Seconds of /ping silence before the serve daemon self-stops (0 = never)."""
    raw = os.environ.get("RL_BRIDGE_IDLE_TIMEOUT")
    if not raw:
        return float(IDLE_SHUTDOWN_SECONDS)
    try:
        v = float(raw)
    except ValueError:
        return float(IDLE_SHUTDOWN_SECONDS)
    return v if v > 0 else 0.0

# Action verbs the report menu emits. Kept here so the HTTP side can reject
# anything unexpected and the MCP side can describe them to Claude.
ACTIONS = {
    "accept": "Accept the residual risk for the finding with an audit trail "
              "(author = the user), then regenerate the report.",
    "triage": "Cross-reference the finding against advisories and reachability, "
              "record a triage verdict in the plan, then regenerate the report.",
    "fix": "Find and apply a safe remediation behind a re-scan gate, record it "
           "in the plan, then regenerate the report.",
    "add-version": "Add a user-supplied version to a package's version switcher (an AI action -- it "
                   "scans). The package is in `purl`; the version is in `target`. Run "
                   "`explore-versions.py --add --purl <purl> --version <target>`: it scans the "
                   "current,target purl pair directly (no manifest, both purls bare -- the plan's scan "
                   "target selects each version's artifact), diffs, and appends a candidate -- erroring "
                   "(no row) if the version can't be resolved. Then regenerate the report. No project re-scan.",
    "remove-version": "Remove a user-added version from a package's switcher. NORMALLY BRIDGE-DIRECT "
                      "(handled in do_POST via run_remove_version -- no scan, no queue); this entry is "
                      "a fallback if it was enqueued. Package in `purl`, version in `target`. Run "
                      "`explore-versions.py --remove --purl <purl> --version <target>` (drops only "
                      "`added` candidates, no scan), then regenerate the report.",
    "find-versions": "Explore alternate (upgrade) versions for ONE package whose switcher isn't "
                     "populated yet (the report's per-package 'Find upgrade versions'). `purl` = the "
                     "package. Run `explore-versions.py --package <purl>` (scans patch/minor/latest, "
                     "diffs, writes that package's version_options/op_risk), then regenerate. An AI "
                     "action (it scans). kind is 'version'.",
    "refetch": "Re-fetch a package whose scan came back 'unavailable, check later' (e.g. a "
               "just-published version the backend hadn't ingested yet). `purl` = the package. "
               "Re-scan just this purl with rl-protect (single-purl scan, cache-bypassed), save a "
               "report, then merge it back with `plan.py refresh-package --purl <purl> --manifest "
               "<id> --report <report>` (preserves prior triage/accept by finding id). Regenerate "
               "the report. An AI action (it scans); kind is 'package'. If the re-scan still comes "
               "back unavailable, say so (try again later).",
    "upgrade": "Upgrade the package to the user-chosen version (in `target`) behind the same "
               "re-scan gate + behavior diff as a fix: edit the manifest to that version, re-scan, "
               "reject on new risks, record the remediation in the plan, then regenerate. The "
               "package is identified by `purl` (its current version); the target version is in "
               "`target`. Like `fix`, a report-clicked upgrade is pre-authorized by the click.",
    "ask": "Answer the user's question about the finding. The question is in the "
           "`note` field; the finding is identified by kind/target/purl.",
    "codefix": "Rewrite/harden the user's OWN vulnerable code at a call site (from the "
               "reachability evidence modal). `target` = the CVE/finding id, `note` = the call "
               "site `file:line`, `label` = the finding description, `purl` = the package. Read "
               "the source around that site and produce a hardened rewrite STAYING TIGHTLY SCOPED "
               "to the code being asked about (e.g. yaml.load->yaml.safe_load, add input "
               "validation) -- no unrelated refactors. Be HONEST about a snippet's limits: if the "
               "fix needs anything beyond the shown lines (adding an import, removing a now-unused "
               "import elsewhere, edits at other call sites, config), say so in the explanation -- "
               "never imply you changed imports you can't show. Answer via answer_action with a "
               "short explanation (incl. such caveats) then a single fenced code block holding "
               "ONLY the fixed snippet. When there is NO source-level fix, answer PROSE ONLY (no "
               "code fence) -> the report renders an advisory (no Fixed pill / no Copy). Link any "
               "package you name to its card in this report with an rl-pkg link (canonical purl, no "
               "?artifact), e.g. [certifi](rl-pkg:pkg:pypi/certifi@2024.7.4). COPY-ONLY -- do NOT "
               "edit any file, scan, or touch the plan. kind is 'codefix'.",
    "apply": "Write a recorded code fix into the user's file, deterministically -- no agent turn. "
             "`note` = the call site `file:line`, `thread` = the codefix conversation whose latest "
             "answer holds the fenced snippet, `orig` = the lines the report showed (the call line "
             "and three either side, joined by newlines), `fingerprint` = the report's hash of the "
             "snippet it previewed (the answer must still hash the same, else fail). Replace exactly "
             "those lines with the snippet only when they are still unchanged on disk; otherwise resolve not_applicable "
             "with '<file> has changed since this scan.'. No scan, no plan change, no regeneration. "
             "kind is 'codefix'.",
    "run-stage": "Run ONE pipeline step through its AI agent (from the report header's kebab). The "
                 "step id is in `target`: assess | triage (important findings only) | triage-all "
                 "(every finding) | investigate (malware findings) | remediate. Spawn the matching "
                 "agent (rl-appsec-assessor / -triager / -investigator / -remediator) against this "
                 "project's plan at its recorded recipe, then regenerate the report. kind is "
                 "'general' (project-level, no finding).",
    "suppress": "Downgrade (disable a policy): write the scanner-native override "
                "{enabled:false,...} into the profile, then RE-SCAN to apply it and rebuild "
                "the plan. Disabling a policy changes scanner output, so it needs a re-scan "
                "(no plan-poke). Used for policy/safe findings.",
    "reapply": "The user saved the scan profile in the report's gear editor. Re-apply its "
               "acceptance rules and gate overrides to the plan (so the report reflects them "
               "without a re-scan), then regenerate. The saved profile path is in `note`.",
    "revert": "Undo a change we previously applied to this finding. Re-derive the change from "
              "the finding's state: an acceptance overlay (accepted_risk) -> clear the plan "
              "remediation and remove its profile acceptance rule; a governance acceptance -> "
              "clear it; a Downgrade (profile policy override {enabled:false}) -> remove the "
              "override and RE-SCAN to restore the policy. The `reverted` field hints the type "
              "(accept/governance/suppress). Accept/governance revert needs no re-scan; a "
              "suppress revert rides the re-scan. Then regenerate the report.",
}

# Entity kinds an action can target — the report surfaces, plus "general" for a
# project-wide chat opened from the + on the Claude pill, and "profile" for the
# scan-profile editor's "Ask an AI" assistant (Claude proposes profile changes).
KINDS = {"cve", "policy", "package", "governance", "malware", "safe", "general", "profile", "version", "codefix"}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def queue_path() -> Path:
    env = os.environ.get("RL_BRIDGE_QUEUE")
    if env:
        return Path(env)
    return layout.queue_file(Path.cwd())


def bridge_port() -> int:
    try:
        return int(os.environ.get("RL_BRIDGE_PORT", DEFAULT_PORT))
    except ValueError:
        return DEFAULT_PORT


def project_dir() -> Path:
    """The project root the bridge serves. The queue now lives at
    <project>/.rl-protect/plan/actions.jsonl, so walk up out of .rl-protect to the
    project root (falling back to the queue's own directory for a non-standard layout)."""
    q = queue_path()
    return layout.project_root(q) or q.parent


def project_id() -> str:
    """Stable, non-reversible id of the project this bridge serves. Exposed on the public
    /ping so a caller (e.g. the run-report skill) can recognise *its* bridge among several
    without leaking the absolute project path cross-origin (unlike the old `queue` field)."""
    return hashlib.sha256(str(project_dir().resolve()).encode("utf-8")).hexdigest()[:16]


def token_path() -> Path:
    # Beside the plan (in .rl-protect/plan/) so make-report.py, which only knows the
    # plan path, resolves the identical file from plan_path.parent.
    return plan_path().parent / "bridge-token"


def stop_signal_path() -> Path:
    # Cooperative-stop flag, beside the plan (like the token). The report's ribbon Stop button
    # writes this via /control {op:'stop-run'}; a package-iterative agent (triager/remediator)
    # polls it at each package boundary and halts gracefully. The drainer clears it before spawning
    # an agent and after resolving the run, so a stale flag can never insta-stop the next run.
    return plan_path().parent / "stop-signal"


def bridge_token() -> str:
    """Per-session capability secret shared with the generated report. Read from
    .rl-protect/plan/bridge-token, minted (0600) if absent; `serve --report` renews it and
    re-renders unless --keep-token (renew_bridge_token) — make-report.py mints/reads the same
    file and embeds the value, and every mutating request must echo it. A blind
    cross-origin/CSRF caller can't read the report HTML, so can't supply it."""
    p = token_path()
    if p.exists():
        try:
            tok = p.read_text(encoding="utf-8").strip()
            if tok:
                return tok
        except OSError:
            pass
    tok = secrets.token_urlsafe(32)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(tok, encoding="utf-8")
    try:
        os.chmod(p, 0o600)
    except OSError:
        pass
    return tok


def _replace_token(p: Path, data: bytes) -> bool:
    temporary = p.with_name(f"{p.name}.tmp{os.getpid()}")
    try:
        p.parent.mkdir(parents=True, exist_ok=True)
        descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(data)
        os.replace(temporary, p)
    except OSError:
        temporary.unlink(missing_ok=True)
        return False  # a token file held open elsewhere keeps its value
    return True


def renew_bridge_token() -> bool:
    p = token_path()
    try:
        previous = p.read_bytes()
    except OSError:
        previous = None
    if not _replace_token(p, secrets.token_urlsafe(32).encode("utf-8")):
        return False
    if regenerate_report():
        return True
    if previous:
        _replace_token(p, previous)
    print("[bridge] the report could not be re-rendered; kept its session token", file=sys.stderr)
    return False


# ---------------------------------------------------------------------------
# Bridge-direct actions (no Claude/queue) — only for work that touches no scanner
# ---------------------------------------------------------------------------

_SCRIPTS_DIR = Path(__file__).resolve().parent


def plan_path() -> Path:
    """The remediation plan this bridge's project uses (override with RL_BRIDGE_PLAN)."""
    env = os.environ.get("RL_BRIDGE_PLAN")
    return Path(env) if env else layout.plan_db(project_dir())


def regenerate_report() -> bool:
    """Re-render the served report from the plan -- a PURE render (no scan, no network), so the
    bridge can do it itself. No-op if the report path or plan is unknown. Returns True on success."""
    if not REPORT_FILE:
        return False
    plan = plan_path()
    if not plan.exists():
        return False
    proc = subprocess.run(
        [sys.executable, str(_SCRIPTS_DIR / "make-report.py"), "--plan", str(plan),
         "--output", str(REPORT_FILE), "--no-error-code", "--bridge-port", str(bridge_port())],
        capture_output=True, text=True,
    )
    return REPORT_FILE.exists() and proc.returncode == 0


def stages_counts(scope="all"):
    """Live PACKAGE-level stage counts (`{pkg_total, pkg_triaged, pkg_closed, current}`) from the plan
    via `plan.py stages`, so the report's progress chips tick UP (in packages, not CVE rows) and the
    ribbon shows which package (`current`) the agent is on, while a triager/remediator commits mid-run.
    `scope='important'` makes `current` track the first package with an untriaged priority 0/1 finding
    (so a 'triage important' run doesn't look stuck on a priority 2/3 package it skips). Pure read (no
    scan). None if no plan or on failure."""
    plan = plan_path()
    if not plan.exists():
        return None
    try:
        cmd = [sys.executable, str(_SCRIPTS_DIR / "plan.py"), "stages", "--plan", str(plan)]
        if scope == "important":
            cmd += ["--scope", "important"]
        proc = subprocess.run(cmd, capture_output=True, text=True)
        if proc.returncode != 0:
            return None
        return json.loads(proc.stdout or "{}")
    except Exception:
        return None


def reload_profile_meta(profile_file, plan=None) -> bool:
    """After a profile write, reload its acceptance rules + threat model into the plan's cached
    metadata via `plan.py sync-profile` — so the plan mirrors the profile *at the moment of the
    edit* and any later user action reads the current rules, never a stale snapshot. Pure reload:
    it applies NOTHING to findings (no stamping) and does not scan; a removed rule/model is cleared.
    Best-effort and silent — a no-op if there's no plan yet (profile edited before the first scan).
    `plan` lets a caller that knows its plan explicitly (e.g. apply-action.py, a CLI with --plan)
    override the env-resolved `plan_path()`."""
    plan = Path(plan) if plan else plan_path()
    if not plan.exists() or not Path(profile_file).exists():
        return False
    try:
        proc = subprocess.run(
            [sys.executable, str(_SCRIPTS_DIR / "plan.py"), "sync-profile",
             "--plan", str(plan), "--profile", str(profile_file)],
            capture_output=True, text=True,
        )
        return proc.returncode == 0
    except Exception:
        return False


def export_vex_file() -> "tuple[Path | None, str]":
    """Re-export the VEX document fresh from the current plan into
    <project>/.rl-protect/reports/rl-protect.vex.json and return its path. Bridge-direct:
    export-vex is a PURE plan transform (no scan, no network), so the bridge runs it itself --
    re-running on every request keeps the file in step with the user's latest triage/accept work.
    Returns (path, "") on success, (None, error) when there's nothing to export (exit 1) or on
    failure."""
    plan = plan_path()
    if not plan.exists():
        return None, "plan not found"
    out = layout.vex_file(project_dir())
    out.parent.mkdir(parents=True, exist_ok=True)
    proc = subprocess.run(
        [sys.executable, str(_SCRIPTS_DIR / "export-vex.py"), "--plan", str(plan), "--output", str(out)],
        capture_output=True, text=True,
    )
    if proc.returncode == 1:
        return None, "no exportable findings yet — triage or accept some CVE findings first"
    if proc.returncode != 0 or not out.exists():
        return None, (proc.stderr.strip() or "export failed")
    return out, ""


# The copy must never carry the session token; a report whose settings do not match is refused.
_REPORT_COPY_SETTINGS = (
    (re.compile(r'window\.RL_BRIDGE_PORT=[^;\n]*;'), 'window.RL_BRIDGE_PORT=0;'),
    (re.compile(r'window\.RL_BRIDGE_TOKEN="(?:[^"\\\n]|\\.)*";'), 'window.RL_BRIDGE_TOKEN="";window.RL_REPORT_SNAPSHOT=true;'),
    (re.compile(r'window\.RL_PROFILE_PATH="(?:[^"\\\n]|\\.)*";'), 'window.RL_PROFILE_PATH="";'),
)


def report_copy_name(today: "datetime | None" = None) -> str:
    folder = re.sub(r"[^A-Za-z0-9._-]+", "-", project_dir().name).strip("-.") or "project"
    return f"{folder}-sscs-report-{(today or datetime.now()).strftime('%Y-%m-%d')}.html"


def report_copy() -> "tuple[str | None, str]":
    if not (REPORT_FILE and REPORT_FILE.exists()):
        return None, "no report configured"
    try:
        html = REPORT_FILE.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return None, "the report could not be read"
    token = bridge_token()
    for pattern, replacement in _REPORT_COPY_SETTINGS:
        if len(pattern.findall(html)) != 1:
            return None, "the report's bridge settings could not be removed"
        html = pattern.sub(lambda _match: replacement, html)
    if token and token in html:
        return None, "the report still carries the session token"
    return html, ""


def run_remove_version(purl: str, version: str) -> "tuple[bool, str]":
    """remove-version is bridge-direct: it touches no scanner, so the bridge runs
    explore-versions.py --remove (drop the candidate from the plan -- a pure JSON edit) and
    regenerates the report itself. No queue entry, no Claude session needed."""
    if not purl or not version:
        return (False, "remove-version needs purl and target (version)")
    plan = plan_path()
    if not plan.exists():
        return (False, f"plan not found: {plan}")
    proc = subprocess.run(
        [sys.executable, str(_SCRIPTS_DIR / "explore-versions.py"), "--remove",
         "--plan", str(plan), "--purl", purl, "--version", version],
        capture_output=True, text=True,
    )
    out = (proc.stderr or proc.stdout or "").strip()
    last = out.splitlines()[-1].strip() if out else ""
    if proc.returncode == 3:        # engine's "nothing removed" code (unknown / managed / no options)
        return (False, last or "nothing to remove")
    if proc.returncode != 0:        # 2 = bad args / package not found; anything else = crash
        return (False, last or "remove failed")
    if not regenerate_report():
        return (True, f"removed {version} (report not regenerated -- reload manually)")
    return (True, f"removed {version}")


# ---------------------------------------------------------------------------
# Queue — append-only event log folded to current state by id
# ---------------------------------------------------------------------------

_QUEUE_LOCK = threading.Lock()


def append_event(record: dict) -> None:
    path = queue_path()
    line = json.dumps(record, ensure_ascii=False)
    with _QUEUE_LOCK:
        path.parent.mkdir(parents=True, exist_ok=True)  # queue lives in .rl-protect/plan/
        with path.open("a", encoding="utf-8") as fh:
            fh.write(line + "\n")


def enqueue_action(action: str, kind: str = "cve", target: str = "",
                   purl: str = "", manifest: str = "", label: str = "",
                   note: str = "", thread: str = "", profile=None, batch: str = "",
                   to: str = "", reverted: str = "", rescan: bool = False,
                   retriage: bool = False, screenshot: str = "", orig: str = "",
                   fingerprint: str = "") -> dict:
    """Append a new pending intent and return the stored record.

    `kind` is the report surface (cve/policy/package/governance/malware/safe);
    `target` identifies the thing within it (CVE id, policy code, category, threat
    name, or "" for a whole package); `note` carries a free-form question for the
    `ask` action; `thread` groups the asks/answers of one browser conversation.
    `profile`, when supplied (a `kind:profile` ask), is the editor's live, possibly
    UNSAVED form state — stored raw (not str-coerced) so Claude edits the draft the
    user sees rather than the saved file. `batch` groups the actions of one "Execute
    plan" so Claude applies them together and re-scans once at the end. `to` is the
    suppress target gate tier (warning/pass) for a policy/safe gate downgrade. `reverted`
    (on a `revert` action) hints the change type being undone (accept/governance/suppress)
    so the worker knows whether a re-scan is needed. `rescan`/`retriage` (on a
    `reapply` action) tell the queue-draining worker that the profile save changed
    scan inputs (overrides / an assessment-category toggle → `rescan`) or the threat
    model (→ `retriage`), so the batch's single Phase-2 re-scan/re-triage must run and
    its `rescan:<batch>` tracker be settled. The plan bar predicts this client-side, but
    the flag would otherwise be lost when the browser POSTs the action — carry it through
    so `pending` surfaces it and the worker isn't blind to it. Stored only when set."""
    record = {
        "id": uuid.uuid4().hex[:12],
        "ts": _now(),
        "action": action,
        "kind": kind,
        "target": target,
        "purl": purl,
        "manifest": manifest,
        "label": label,
        "note": note,
        "thread": thread,
        "batch": batch,
        "to": to,
        "reverted": reverted,
        "screenshot": screenshot,
        "answer": "",
        "status": "pending",
    }
    if rescan:
        record["rescan"] = True
    if retriage:
        record["retriage"] = True
    if orig:
        record["orig"] = orig
    if fingerprint:
        record["fingerprint"] = fingerprint
    if isinstance(profile, dict):
        record["profile"] = profile
    # Deterministic thread ids mean a reopened finding reattaches to a thread the user may have
    # deleted; a fresh ask resurrects it so this conversation's answers aren't swallowed by the
    # stale tombstone (see undelete_thread).
    if action == "ask" and thread and thread in _deleted_threads():
        undelete_thread(thread)
    append_event(record)
    return record


# --- Minimum "working" dwell -------------------------------------------------
# The plan-bar tracker polls ~every 1.5s; if an action's `progress` (working) event
# and its `resolve` (done) event land inside one poll window, the row jumps straight
# to done and the user never sees it work. Enforce a floor so `working` is always
# observable no matter how fast the queue-draining agent scripts the resolve. Anchored
# on the action's last progress event (when the row entered "working"); if it never got
# one, emit a working state first, then hold. RL_BRIDGE_DWELL (seconds) overrides; 0
# disables (tests set 0 and exercise the timing explicitly).
_DEFAULT_DWELL_SECONDS = 1.6
_DWELL_WORKING_TEXT = "Working…"


def _resolve_dwell_seconds() -> float:
    raw = os.environ.get("RL_BRIDGE_DWELL")
    if raw is None:
        return _DEFAULT_DWELL_SECONDS
    try:
        return max(0.0, float(raw))
    except ValueError:
        return _DEFAULT_DWELL_SECONDS


def _last_progress_ts(action_id: str) -> "str | None":
    """Timestamp of the newest event that carried a `progress` line for this id (i.e.
    when the row last entered 'working'), or None if it never did."""
    path = queue_path()
    if not path.exists():
        return None
    ts = None
    with path.open(encoding="utf-8") as fh:
        for raw in fh:
            raw = raw.strip()
            if not raw:
                continue
            try:
                ev = json.loads(raw)
            except json.JSONDecodeError:
                continue
            if ev.get("id") == action_id and "progress" in ev:
                ts = ev.get("ts") or ts       # log is chronological -> last one wins
    return ts


def _enforce_working_dwell(action_id: str) -> None:
    """Block until the action has shown `working` for at least the dwell floor, so a
    tracker poll can catch it before it flips to done. No-op for synthetic/control ids."""
    if action_id.startswith(("rescan:", "threaddel:")):
        return
    dwell = _resolve_dwell_seconds()
    if dwell <= 0:
        return
    anchor = _last_progress_ts(action_id)
    if anchor is None:
        progress_event(action_id, _DWELL_WORKING_TEXT)   # never worked -> emit a state to hold on
        anchor = _now()
    try:
        elapsed = (datetime.now(timezone.utc) - datetime.fromisoformat(anchor)).total_seconds()
    except ValueError:
        elapsed = 0.0
    remaining = dwell - elapsed
    if remaining > 0:
        time.sleep(remaining)


def resolve_event(action_id: str, status: str, note: str = "") -> None:
    _enforce_working_dwell(action_id)
    append_event({
        "id": action_id,
        "ts": _now(),
        "status": status,
        "note": note,
        "_update": True,
    })


# Chat-answer wire formats. The report switches on `answer_format` instead of guessing from the
# string's shape, so prose can't misfire as an action and a malformed action payload can't reach
# the UI (the bridge validates the `actions` shape at write time). Legacy rows have no
# answer_format -> the report falls back to its old shape-sniffing path for those.
ANSWER_FORMATS = {"prose", "actions", "profile"}

# Terminal resolution statuses a queued action can be closed with. `not_applicable` is distinct from
# `failed`: the action was deterministically ineligible (e.g. a transitive package whose Fix can't
# touch the manifest, or a stale action naming a package no longer in the plan) — NOT an agent error.
# The report renders it amber (advisory), never the red failure tint.
_RESOLVE_STATUSES = {"done", "failed", "dismissed", "not_applicable"}

# Actions a chat answer may stage into the plan bar (a subset of the kebab actions — the ones an
# "actionable" reply proposes). Validated so the agent can't stage a bogus/untyped action.
_STAGEABLE_ACTIONS = {"accept", "triage", "fix", "upgrade", "suppress", "revert"}


def answer_event(action_id: str, answer: str, answer_format: str = "prose") -> None:
    """Record Claude's answer to an `ask` action so the browser can render it.
    Answering also resolves the action (status -> answered). `answer_format` tags how the report
    should render/consume it (prose | actions | profile) — no shape-guessing."""
    append_event({
        "id": action_id,
        "ts": _now(),
        "status": "answered",
        "answer": answer,
        "answer_format": answer_format if answer_format in ANSWER_FORMATS else "prose",
        "_update": True,
    })


def _validate_stage(actions) -> "tuple[bool, str]":
    """Validate a chat 'stage' payload — the list of actions an actionable answer drops into the
    plan bar. Returns (ok, error). Enforced at write time so a malformed/untyped action can never
    reach the report."""
    if not isinstance(actions, list) or not actions:
        return False, "stage must be a non-empty list of actions"
    for i, a in enumerate(actions):
        if not isinstance(a, dict):
            return False, f"stage[{i}] must be an object"
        act = a.get("action")
        if act not in _STAGEABLE_ACTIONS:
            return False, (f"stage[{i}].action {act!r} is not stageable "
                           f"(one of: {', '.join(sorted(_STAGEABLE_ACTIONS))})")
        if not (a.get("purl") or a.get("target")):
            return False, f"stage[{i}] needs a purl or a target"
    return True, ""


def answer_actions_event(action_id: str, summary: str, actions) -> "tuple[bool, str]":
    """Record an ACTIONABLE answer: a human `summary` plus validated `stage` actions the report
    drops into the plan bar for review + Execute. Validates the actions first; returns (False, err)
    without writing if they don't check out."""
    ok, err = _validate_stage(actions)
    if not ok:
        return False, err
    envelope = json.dumps({"summary": summary, "stage": actions}, ensure_ascii=False)
    answer_event(action_id, envelope, answer_format="actions")
    return True, ""


def progress_event(action_id: str, text: str) -> None:
    """Record a short 'what I'm doing now' status for an in-flight action. Does
    NOT resolve it — the browser shows this in the waiting bubble while it polls."""
    append_event({
        "id": action_id,
        "ts": _now(),
        "progress": text,
        "_update": True,
    })


def rescan_event(batch: str, status: str, text: str = "") -> None:
    """Track the single batch-level re-scan that a mixed Execute-plan batch defers to the end —
    separate from the per-action rows. Stored as one synthetic `rescan:<batch>` record (action
    'rescan') so it rides through GET /actions?batch=; the plan bar renders it as the
    'Re-scanning…' indicator beside the Stop button. status: scanning|done|failed."""
    rid = "rescan:" + batch
    if rid not in load_state():
        append_event({"id": rid, "ts": _now(), "batch": batch, "action": "rescan",
                      "kind": "rescan", "target": "", "purl": "", "status": "pending",
                      "progress": "", "answer": ""})
    if status == "scanning":
        progress_event(rid, text)
    elif status in ("done", "failed"):
        resolve_event(rid, status, text)


def delete_thread(thread_id: str) -> None:
    """Tombstone a conversation so it drops out of the history list (append-only — the log is
    never rewritten). The messages stay on disk but are hidden from thread_summaries/_messages."""
    append_event({"id": "threaddel:" + thread_id, "ts": _now(), "action": "thread-deleted",
                  "thread": thread_id, "status": "done"})


def undelete_thread(thread_id: str) -> None:
    """Resurrect a tombstoned conversation. Thread ids are deterministic (threadFor hashes
    kind|target|purl), so a delete + later reopen of the same finding reattaches to the SAME id;
    without this, its answers would stay hidden forever behind the old tombstone. Supersedes the
    tombstone record on its own key (`threaddel:<tid>`) with a non-`_update` event — last write wins
    in the fold, so `_deleted_threads()` no longer counts it. No time comparison, no log rewrite;
    the whole prior history comes back (delete == "hide for now", not "forget")."""
    append_event({"id": "threaddel:" + thread_id, "ts": _now(), "action": "thread-undeleted",
                  "thread": thread_id, "status": "done"})


def _deleted_threads() -> "set[str]":
    return {r.get("thread") for r in load_state().values() if r.get("action") == "thread-deleted"}


# Queue records that are never conversation turns, even when they carry a thread id.
_THREAD_CONTROL_ACTIONS = {"thread-deleted", "thread-undeleted", "apply"}


def thread_messages(thread_id: str) -> "list[dict]":
    """All actions in one conversation thread, oldest first (empty if the thread was deleted)."""
    if thread_id in _deleted_threads():
        return []
    msgs = [r for r in load_state().values()
            if r.get("thread") == thread_id and r.get("action") not in _THREAD_CONTROL_ACTIONS]
    msgs.sort(key=lambda r: r.get("ts", ""))
    return msgs


def _answer_display_text(raw: str) -> str:
    """A chat answer may be a JSON envelope ({summary, applied|stage}) from a profile edit or an
    actionable answer — the report's message bubble parses it (chatApplyAnswer), but the history
    snippet wants the human-readable `summary`, not the raw JSON."""
    s = (raw or "").strip()
    if s.startswith("{"):
        try:
            obj = json.loads(s)
        except (json.JSONDecodeError, ValueError):
            return raw
        if isinstance(obj, dict) and isinstance(obj.get("summary"), str):
            return obj["summary"]
    return raw


def thread_summaries() -> "list[dict]":
    """One summary per conversation thread (for the report's chat-history list), newest first.
    Folds the `ask` records by their `thread` id; carries the finding identity so the report can
    reopen the window, plus a turn count, last-activity timestamp, and a short last snippet."""
    by_tid: "dict[str, dict]" = {}
    deleted = _deleted_threads()
    for r in load_state().values():
        if r.get("action") != "ask":
            continue
        tid = r.get("thread") or ""
        if not tid or tid in deleted:
            continue
        ts = r.get("ts", "")
        s = by_tid.get(tid)
        if s is None:
            s = by_tid[tid] = {
                "thread": tid, "kind": r.get("kind", ""), "target": r.get("target", ""),
                "purl": r.get("purl", ""), "manifest": r.get("manifest", ""),
                "label": r.get("label", ""), "count": 0, "ts": "", "snippet": "",
            }
        s["count"] += 1
        if ts >= s["ts"]:  # latest turn drives timestamp + snippet (prefer the answer)
            s["ts"] = ts
            snip = _answer_display_text(r.get("answer") or r.get("note") or "").strip().replace("\n", " ")
            s["snippet"] = snip[:140]
    return sorted(by_tid.values(), key=lambda s: s["ts"], reverse=True)


# ---------------------------------------------------------------------------
# Scan profile (custom rl-profile.json only) — read/write for the report's
# profile editor. Resolved relative to the project (the queue's directory).
# ---------------------------------------------------------------------------



def default_profile() -> dict:
    """A new custom profile based on rl-protect's default (the bundled 'hardened'
    profile): every assessment is bare ({"ignored": False}), leaving the per-detection
    severities optional so they inherit the scanner's built-in levels until a value is
    explicitly set. Keeping the base bare also means load_profile()'s deep-merge never
    injects detection severities, so a bare profile round-trips without being bloated."""
    return {
        "schema": 1,
        "name": "Custom profile",
        "info": "",
        "timestamp": _now(),
        "configuration": {"policy": {
            "min_catalogue": 5,
            "rl_scan_level": 5,
            "rl_auto_approval": False,
            "assessments": {
                "secrets": {"ignored": False},
                "licenses": {"ignored": False},
                "vulnerabilities": {"ignored": False},
                "hardening": {"ignored": False},
                "tampering": {"ignored": False},
                "malware": {"ignored": False},
            },
            "governance": {"community": {
                "min_package_age": 90, "min_version_age": 7, "allow": [], "block": []}},
            "acceptance": {},
            "overrides": {},
            "modeling": "",
        }},
    }


_PRESET_IDS = ("minimum", "baseline", "hardened")


def preset_profiles() -> list:
    """rl-protect's three predefined Open Source profiles (minimum / baseline / hardened), embedded
    under `data/profiles/` (the agent ships separately from rl-protect) so the gear editor can offer
    them as "Start from a preset" when a project has no custom rl-profile.json yet. Each profile is
    merged over default_profile() -- exactly like load_profile() -- so the editor renders every field
    (incl. our acceptance/modeling sections the base presets don't carry)."""
    base = Path(__file__).resolve().parent.parent / "data" / "profiles"
    out = []
    for pid in _PRESET_IDS:
        try:
            doc = json.loads((base / f"rl-oss-{pid}.json").read_text(encoding="utf-8"))
        except Exception:
            continue
        inner = doc.get("rl-profile") or doc
        out.append({
            "id":      pid,
            "name":    inner.get("name", pid),
            "info":    inner.get("info", ""),
            "profile": _deep_merge(default_profile(), inner),
        })
    return out


def profile_path(override: "str | None" = None) -> Path:
    """The editable profile path, CONFINED to the project directory. A client-supplied
    `path` (the `/profile` `path` field) is honoured only if it resolves to within the
    project — `..`, absolute paths, and symlinks escaping the project are ignored (they
    fall back to the canonical location), so a forged/hostile request can't read or write
    outside the project. Otherwise resolve an existing custom file, then the canonical
    creation location `.rl-protect/rl-profile.json`."""
    base = project_dir().resolve()
    canonical = layout.profile_file(base)
    if override:
        try:
            cand = Path(override)
            if not cand.is_absolute():
                cand = base / cand
            cand = cand.resolve()  # collapses .. and follows symlinks
            if cand == base or base in cand.parents:  # confined to the project
                return cand
        except (OSError, ValueError):
            pass
        # override escapes the project (or is invalid) -> ignore it, fall through
    for p in (canonical, base / "rl-profile.json"):
        if p.exists():
            return p
    return canonical


def _deep_merge(base, over):
    """Merge `over` onto `base` (dicts recurse; lists/scalars from over win)."""
    if isinstance(base, dict) and isinstance(over, dict):
        out = dict(base)
        for k, v in over.items():
            out[k] = _deep_merge(base.get(k), v) if k in base else v
        return out
    return over


def load_profile(override: "str | None" = None) -> "tuple[bool, Path, dict | None, str]":
    """(exists, path, profile, error). When no file exists, returns the default
    profile so the editor can render and a Save creates it. An existing profile is
    merged over the defaults so every field the form expects is present."""
    p = profile_path(override)
    if p.exists():
        try:
            loaded = json.loads(p.read_text(encoding="utf-8"))
            # The on-disk format wraps everything under an "rl-profile" key.
            inner = loaded.get("rl-profile", loaded) if isinstance(loaded, dict) else loaded
            return True, p, _deep_merge(default_profile(), inner), ""
        except json.JSONDecodeError as exc:
            return True, p, None, f"profile file is not valid JSON: {exc}"
    return False, p, default_profile(), ""


def _profile_document(path: Path) -> dict:
    try:
        loaded = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ValueError(f"{path} could not be read ({exc}); fix or remove it, then try again.") from None
    inner = loaded.get("rl-profile", loaded) if isinstance(loaded, dict) else None
    if not isinstance(inner, dict):
        raise ValueError(f"{path} could not be read (no rl-profile object); fix or remove it, then try again.")
    return inner


def fork_base(selected: str, project) -> dict:
    value = str(selected or "").strip()
    root = Path(project)
    if value in _PRESET_IDS or value in ("portal", "folder"):
        for candidate in (layout.profile_file(root), root / "rl-profile.json"):
            if candidate.exists():
                return _profile_document(candidate)
        preset_id = value if value in _PRESET_IDS else "hardened"
        preset = Path(__file__).resolve().parent.parent / "data" / "profiles" / f"rl-oss-{preset_id}.json"
        return _deep_merge(default_profile(), _profile_document(preset))
    if not value or not Path(value).is_absolute():
        raise ValueError(f"invalid profile base: {value or '(empty)'}")
    return _profile_document(Path(value))


def save_profile(profile: dict, override: "str | None" = None,
                 confine: bool = True, plan=None) -> "tuple[bool, str]":
    """Validate (schema/severities/not-all-ignored), stamp timestamp, write. Writes to
    the report-supplied path when given (the profile recorded at scan time), otherwise
    the resolved custom profile path. `confine=False` writes to the given `override` path
    **directly**, bypassing the loopback path-confinement — for a trusted CLI like
    apply-action.py (not the HTTP-facing gear editor). `plan` threads that caller's known plan
    into the meta reload."""
    if not isinstance(profile, dict):
        return False, "profile must be an object"
    profile["schema"] = 1
    profile["timestamp"] = _now()
    errs = validate_profile(profile)
    if errs:
        return False, errs[0] if len(errs) == 1 else f"{errs[0]} (+{len(errs) - 1} more)"
    p = (Path(override) if override else profile_path(None)) if not confine else profile_path(override)
    p.parent.mkdir(parents=True, exist_ok=True)
    # Write back in the canonical wrapped format, atomically (temp + replace) so a concurrent
    # reader never sees a half-written file and a symlink swap can't redirect the final write.
    body = json.dumps({"rl-profile": profile}, indent=2, ensure_ascii=False)
    tmp = p.with_suffix(p.suffix + f".tmp{os.getpid()}")
    tmp.write_text(body, encoding="utf-8")
    os.replace(tmp, p)
    # Keep the plan's cached acceptance rules + threat model in lockstep with the profile on EVERY
    # write (gear editor, edit-profile.py, apply-action.py all land here). A pure reload — no
    # re-apply, no scan — so a later action never reasons/acts against a stale rule snapshot.
    reload_profile_meta(p, plan)
    return True, str(p)


def load_state() -> "dict[str, dict]":
    """Fold the event log into {id: current_record}. Last write wins per id."""
    path = queue_path()
    state: "dict[str, dict]" = {}
    if not path.exists():
        return state
    with path.open(encoding="utf-8") as fh:
        for raw in fh:
            raw = raw.strip()
            if not raw:
                continue
            try:
                ev = json.loads(raw)
            except json.JSONDecodeError:
                continue
            aid = ev.get("id")
            if not aid:
                continue
            if ev.get("_update"):
                cur = state.get(aid)
                if cur:
                    cur["status"] = ev.get("status", cur.get("status"))
                    if ev.get("note"):
                        cur["resolution_note"] = ev["note"]
                    if ev.get("answer") is not None and "answer" in ev:
                        cur["answer"] = ev["answer"]
                    if "answer_format" in ev:
                        cur["answer_format"] = ev["answer_format"]
                    if "progress" in ev:
                        cur["progress"] = ev["progress"]
                    cur["resolved_ts"] = ev.get("ts")
            else:
                state[aid] = dict(ev)
    return state


def pending_actions() -> "list[dict]":
    # exclude the synthetic batch re-scan tracker — it's orchestrator-owned, not a user action
    items = [r for r in load_state().values()
             if r.get("status") == "pending" and r.get("action") != "rescan"]
    items.sort(key=lambda r: r.get("ts", ""))
    return items


# ---------------------------------------------------------------------------
# HTTP side — browser to queue
# ---------------------------------------------------------------------------

class _BridgeHTTPHandler(BaseHTTPRequestHandler):
    server_version = f"{SERVER_NAME}/{SERVER_VERSION}"

    def _cors(self):
        # ACAO:* is safe here ONLY because every endpoint that returns or mutates data requires
        # the per-session capability token (a custom header a cross-origin/CSRF caller can't read
        # off the report and can't set without a preflight). The wildcard just lets the legitimate
        # file:// report (Origin: null) complete its preflight; it grants no data on its own.
        #
        # THE REPORT DOCUMENT IS THE ONE ROUTE THAT MUST NOT HAVE THIS. The argument above
        # inverts on `/`: the token is the reason ACAO:* is harmless, and the report page is
        # where the token comes from, so serving the document to any origin hands out the very
        # thing that protects the rest. `_serve_report` therefore does NOT call this, and does
        # not need to - loading the report in a frame is a NAVIGATION, which needs no CORS
        # header at all; only a cross-origin fetch() would, and that is exactly the read being
        # refused.
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, X-RL-Bridge-Token")
        self.send_header("Access-Control-Max-Age", "600")  # cache preflights (cuts file:// preflight spam)
        # Let Chrome's Private Network Access preflight through (file:// -> localhost).
        self.send_header("Access-Control-Allow-Private-Network", "true")

    def _host_ok(self) -> bool:
        """Reject DNS-rebinding: the Host must be loopback (the socket binds 127.0.0.1, but a
        page on attacker.com rebound to 127.0.0.1 would send Host: attacker.com)."""
        host = (self.headers.get("Host", "") or "").rsplit(":", 1)[0].strip("[]").lower()
        return host in ("127.0.0.1", "localhost", "::1", "")

    def _origin_ok(self) -> bool:
        """Defence-in-depth alongside the token: reject an http(s) Origin that isn't ours. A
        file:// report sends Origin: null (or none) -> allowed (the token still gates it)."""
        origin = self.headers.get("Origin")
        if not origin or origin == "null":
            return True
        port = bridge_port()
        return origin in (f"http://127.0.0.1:{port}", f"http://localhost:{port}")

    def _token_ok(self) -> bool:
        return secrets.compare_digest(self.headers.get("X-RL-Bridge-Token", ""), bridge_token())

    def _authed(self, require_json: bool) -> bool:
        """Gate for mutating endpoints and data-bearing GETs. Returns True if allowed; otherwise
        writes the rejection response and returns False. Token is the hard gate; host/origin/
        content-type are layered defences that also force a (denied) preflight on cross-origin."""
        if not self._host_ok():
            self._json(403, {"ok": False, "error": "bad host"})
            return False
        if require_json and "application/json" not in (self.headers.get("Content-Type", "") or "").lower():
            self._json(415, {"ok": False, "error": "Content-Type must be application/json"})
            return False
        if not self._origin_ok():
            self._json(403, {"ok": False, "error": "cross-origin request refused"})
            return False
        if not self._token_ok():
            self._json(403, {"ok": False, "error": "missing or invalid bridge token"})
            return False
        return True

    def _json(self, code: int, payload: dict):
        if payload.get('bridge') == SERVER_NAME:
            payload = {**payload, **_desktop_runtime_status()}
        body = json.dumps(payload).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self._cors()
        self.end_headers()
        self.wfile.write(body)

    def _serve_screenshot(self, sid: str):
        """Serve one persisted Ask screenshot from <plan>/screenshots/<id>.png (fixed-width hex id, no path can be smuggled in)."""
        if not re.fullmatch(r"[0-9a-f]{12}", sid):
            self._json(400, {"ok": False, "error": "bad screenshot id"})
            return
        target = queue_path().parent / "screenshots" / (sid + ".png")
        if not target.is_file():
            self._json(404, {"ok": False, "error": "not found"})
            return
        body = target.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", "image/png")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self._cors()
        self.end_headers()
        self.wfile.write(body)

    def _serve_report(self):
        """Serve the configured report HTML (read fresh so regenerations show).
        Only the one configured file is served — no path traversal.

        This route is deliberately NOT cross-origin readable: the document embeds the session
        token, so a wildcard here would let any page in the browser fetch the report and lift
        the capability that gates every other endpoint (see `_cors`). A frame loads this by
        NAVIGATION, which needs no CORS header, so refusing the header costs the real readers
        nothing. The loopback Host check is the same one `/ping` and the token path apply —
        without it this was the only route with no rebinding protection at all."""
        if not self._host_ok():
            self._json(403, {"ok": False, "error": "bad host"})
            return
        if not (REPORT_FILE and REPORT_FILE.exists()):
            self._json(404, {"ok": False, "error": "no report configured"})
            return
        body = REPORT_FILE.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _serve_vex(self):
        """Re-export the VEX from the current plan into .rl-protect/reports/ and serve it as a
        download. Bridge-direct (pure plan transform, no scan), so the file is always fresh."""
        path, err = export_vex_file()
        if err:
            self._json(404 if "no exportable" in err else 500, {"ok": False, "error": err})
            return
        body = path.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Disposition", 'attachment; filename="rl-protect.vex.json"')
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self._cors()
        self.end_headers()
        self.wfile.write(body)

    def _serve_report_copy(self):
        html, err = report_copy()
        if err:
            self._json(404 if err == "no report configured" else 500, {"ok": False, "error": err})
            return
        body = html.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Disposition", f'attachment; filename="{report_copy_name()}"')
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Access-Control-Expose-Headers", "Content-Disposition")
        self._cors()
        self.end_headers()
        self.wfile.write(body)

    def do_OPTIONS(self):
        self.send_response(204)
        self._cors()
        self.end_headers()

    def do_GET(self):
        from urllib.parse import parse_qs, urlparse
        parsed = urlparse(self.path)
        if parsed.path in ("/", "/report") or (
                REPORT_FILE and parsed.path == "/" + REPORT_FILE.name):
            self._serve_report()
            return
        if parsed.path == "/ping":
            # Public liveness probe (the report's autodetect uses only `report_version`, the
            # served file's mtime, to reveal a "reload" banner after a regenerate). It is
            # token-free so the page can detect the bridge before it holds the token, so it must
            # NOT leak sensitive data: we expose the project *basename* (multi-report hint), never
            # the absolute path or the pending count.
            if not self._host_ok():
                self._json(403, {"ok": False, "error": "bad host"})
                return
            _touch_heartbeat()  # an open report tab pings every 5s; feeds the idle watchdog
            rv = 0.0
            try:
                if REPORT_FILE and REPORT_FILE.exists():
                    rv = REPORT_FILE.stat().st_mtime
            except OSError:
                rv = 0.0
            self._json(200, {
                "ok": True,
                "bridge": SERVER_NAME,
                "version": SERVER_VERSION,
                "project": project_id(),
                "report_version": rv,
            })
            return
        # The remaining GETs return project data (conversations, the profile, queued findings),
        # so they require the token just like the mutating endpoints -> no cross-origin leak.
        if parsed.path in ("/thread", "/threads", "/profile", "/profile-presets", "/actions", "/stages", "/vex", "/report-copy", "/screenshot") and not self._authed(require_json=False):
            return
        if parsed.path == "/vex":
            self._serve_vex()
            return
        if parsed.path == "/report-copy":
            self._serve_report_copy()
            return
        if parsed.path == "/screenshot":
            self._serve_screenshot((parse_qs(parsed.query).get("id") or [""])[0])
            return
        if parsed.path == "/threads":
            # list past conversations so the report's history button can reopen any of them
            self._json(200, {"ok": True, "threads": thread_summaries()})
            return
        if parsed.path == "/thread":
            tid = (parse_qs(parsed.query).get("id") or [""])[0]
            msgs = [
                {"id": r["id"], "ts": r.get("ts"), "note": r.get("note", ""),
                 "answer": r.get("answer", ""), "progress": r.get("progress", ""),
                 "status": r.get("status"), "screenshot": r.get("screenshot", ""),
                 "target": r.get("target", ""), "kind": r.get("kind", "")}
                for r in thread_messages(tid)
            ]
            self._json(200, {"ok": True, "thread": tid, "messages": msgs, "deleted": tid in _deleted_threads()})
            return
        if parsed.path == "/profile":
            override = (parse_qs(parsed.query).get("path") or [None])[0]
            exists, p, profile, err = load_profile(override)
            if err:
                self._json(200, {"ok": False, "exists": exists, "path": str(p), "error": err})
            else:
                self._json(200, {"ok": True, "exists": exists, "path": str(p), "profile": profile})
            return
        if parsed.path == "/profile-presets":
            # The 3 predefined rl-protect profiles, for the gear editor's "Start from a preset" when
            # the project has no custom profile yet. Embedded + token-gated (a project-data GET).
            self._json(200, {"ok": True, "presets": preset_profiles()})
            return
        if parsed.path == "/stages":
            # Live pipeline-stage counts so the report's Triaged/Remediated chips can tick up while
            # a run-stage agent works (the ribbon polls this alongside /actions). Pure plan read.
            # `?scope=important` scopes `current` to priority 0/1 packages for a 'triage important' run.
            scope = (parse_qs(parsed.query).get("scope") or ["all"])[0]
            if scope != "important":
                scope = "all"
            counts = stages_counts(scope)
            if counts is None:
                self._json(200, {"ok": False, "error": "no plan"})
            else:
                self._json(200, {"ok": True, **counts})
            return
        if parsed.path == "/actions":
            # Status of queued actions so the report's plan bar can track progress live.
            # Filtered to one Execute-plan batch when `batch` is given.
            batch = (parse_qs(parsed.query).get("batch") or [""])[0]
            acts = [r for r in load_state().values() if (not batch or r.get("batch") == batch)]
            acts.sort(key=lambda r: r.get("ts", ""))
            out = [
                {"id": r["id"], "action": r.get("action"), "kind": r.get("kind", ""),
                 "target": r.get("target", ""), "purl": r.get("purl", ""), "to": r.get("to", ""),
                 "reverted": r.get("reverted", ""),
                 # ts + label let the report re-attach its progress ribbon to an in-flight run-stage
                 # after a page reload (restore the title and the real elapsed time).
                 "ts": r.get("ts", ""), "label": r.get("label", ""),
                 "status": r.get("status"), "progress": r.get("progress", ""),
                 "note": r.get("resolution_note", ""),
                 # the answer text (e.g. a codefix's fixed snippet) so pollers can read it without a
                 # thread; answered via `bridge.py answer` -> status 'answered'.
                 "answer": r.get("answer", "")}
                for r in acts
            ]
            self._json(200, {"ok": True, "batch": batch, "actions": out})
            return
        self._json(404, {"ok": False, "error": "not found"})

    def do_POST(self):
        path = self.path.split("?")[0]
        if path not in ("/action", "/profile", "/control"):
            self._json(404, {"ok": False, "error": "not found"})
            return
        # All POSTs mutate state -> full gate (host + JSON content-type + same-origin + token).
        if not self._authed(require_json=True):
            return
        try:
            length = int(self.headers.get("Content-Length", 0))
        except ValueError:
            self._json(400, {"ok": False, "error": "invalid Content-Length"})
            return
        if length > MAX_BODY_BYTES:
            self._json(413, {"ok": False, "error": "request body too large"})
            return
        try:
            data = json.loads(self.rfile.read(length) or b"{}")
        except (ValueError, json.JSONDecodeError):
            self._json(400, {"ok": False, "error": "invalid JSON body"})
            return
        if path == "/control":
            op = str(data.get("op", "")) if isinstance(data, dict) else ""
            if op == "delete-thread":
                # Remove a conversation from the chat-history list (append a tombstone; the
                # append-only log is never rewritten). thread_summaries/thread_messages skip it.
                tid = str(data.get("thread", "")) if isinstance(data, dict) else ""
                if not tid:
                    self._json(400, {"ok": False, "error": "expected {op:'delete-thread', thread}"})
                    return
                delete_thread(tid)
                self._json(200, {"ok": True, "deleted": tid})
                return
            if op == "stop-run":
                # Cooperative stop for a running run-stage (triage/remediate): write the stop-signal
                # file the agent polls at each PACKAGE boundary. It finishes the current package
                # cleanly (so the plan is never left inconsistent), then halts; the drainer clears
                # the flag when it resolves the run. Bridge-direct so it works even mid-agent-run.
                try:
                    p = stop_signal_path()
                    p.parent.mkdir(parents=True, exist_ok=True)
                    p.write_text("stop", encoding="utf-8")
                    self._json(200, {"ok": True, "stopping": True})
                except OSError as e:
                    self._json(500, {"ok": False, "error": str(e)})
                return
            # Stop a running plan from the report: cancel every still-pending action in the
            # batch. Done bridge-side so it works even if the Claude session is stuck/offline.
            batch = str(data.get("batch", "")) if isinstance(data, dict) else ""
            if op != "cancel" or not batch:
                self._json(400, {"ok": False, "error": "expected {op:'cancel', batch}, {op:'stop-run'} or {op:'delete-thread', thread}"})
                return
            n = 0
            for r in load_state().values():
                # The batch's `rescan:<batch>` tracker is not a task, and only the application
                # that runs the batch writes it: after a Stop it still re-scans what already ran,
                # or settles the tracker failed "Stopped by user" when nothing did. Cancelling it
                # here left "cancelled", which the plan bar reads as a re-scan still running, so
                # the plan never ended (LOCAL PATCH - upstream rl-protect-skills cancels it).
                if r.get("action") == "rescan":
                    continue
                if r.get("batch") == batch and r.get("status") == "pending":
                    resolve_event(r["id"], "cancelled", "cancelled by user")
                    n += 1
            self._json(200, {"ok": True, "cancelled": n})
            return
        if path == "/profile":
            override = data.get("path") if isinstance(data, dict) else None
            profile = data.get("profile") if isinstance(data, dict) and "profile" in data else data
            ok, msg = save_profile(profile, override)
            # A gear-editor save is durable on its own (the profile is written here), but the
            # plan won't reflect the new acceptance/overrides until they're re-applied. We do NOT
            # queue a reapply here: the report stages a 'Reapply profile' task into the plan bar
            # instead, so it joins any other staged work and rides the single Execute-plan
            # re-scan (only if overrides changed). The save just returns the written path.
            self._json(200 if ok else 400,
                       {"ok": ok, **({"path": msg} if ok else {"error": msg})})
            return
        action = str(data.get("action", "")).strip()
        if action not in ACTIONS:
            self._json(400, {"ok": False,
                             "error": f"unknown action: {action or '(empty)'}"})
            return
        if action == "remove-version":
            # Bridge-direct: no scanner, so we drop the candidate + regenerate here (no queue,
            # no Claude). The report's trash button gets an immediate success/error back.
            ok, msg = run_remove_version(str(data.get("purl", "")), str(data.get("target", "")))
            self._json(200 if ok else 400,
                       {"ok": ok, **({"message": msg} if ok else {"error": msg})})
            return
        if len(pending_actions()) >= MAX_PENDING:  # backlog guard (flood / runaway)
            self._json(429, {"ok": False, "error": "too many pending actions"})
            return
        kind = (str(data.get("kind", "")).strip() or "cve")
        if kind not in KINDS:
            self._json(400, {"ok": False, "error": f"unknown kind: {kind}"})
            return
        prof = data.get("profile")
        rec = enqueue_action(
            action,
            kind=kind,
            target=str(data.get("target", "")),
            purl=str(data.get("purl", "")),
            manifest=str(data.get("manifest", "")),
            label=str(data.get("label", "")),
            note=str(data.get("note", "")),
            thread=str(data.get("thread", "")),
            profile=prof if isinstance(prof, dict) else None,
            batch=str(data.get("batch", "")),
            to=str(data.get("to", "")),
            reverted=str(data.get("reverted", "")),
            rescan=bool(data.get("rescan")),
            retriage=bool(data.get("retriage")),
            screenshot=str(data.get("screenshot", "")),
            orig=str(data.get("orig", "")),
            fingerprint=str(data.get("fingerprint", "")),
        )
        self._json(200, {"ok": True, "id": rec["id"]})

    def log_message(self, *args):  # silence default stderr request logging
        return


def make_http_server(port: int) -> ThreadingHTTPServer:
    return ThreadingHTTPServer(("127.0.0.1", port), _BridgeHTTPHandler)


def _idle_watchdog(httpd: ThreadingHTTPServer, timeout: float) -> None:
    """Stop `httpd` after `timeout` seconds without a /ping. The open report pings
    every 5s, so a closed report tab stops the pings and the bridge winds itself
    down; a reload resumes pinging within 5s, so it survives reloads. Runs as a
    daemon thread; shutdown() must be called from a thread other than serve_forever."""
    _touch_heartbeat()  # measure from when serving began (gives the report time to open)
    step = min(5.0, max(1.0, timeout / 4))
    while True:
        time.sleep(step)
        if _seconds_since_ping() >= timeout:
            print(f"[bridge] no report ping for {timeout:.0f}s; shutting down (idle)",
                  file=sys.stderr)
            httpd.shutdown()
            return


def start_http_thread(port: int) -> "ThreadingHTTPServer | None":
    """Best-effort background HTTP listener. Returns None if the port is taken
    (another bridge already owns it) — the MCP server still works over stdio."""
    try:
        httpd = make_http_server(port)
    except OSError as exc:
        print(f"[bridge] HTTP listener not started on :{port} ({exc}); "
              f"stdio MCP only", file=sys.stderr)
        return None
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    print(f"[bridge] HTTP listening on http://127.0.0.1:{port}", file=sys.stderr)
    return httpd


# ---------------------------------------------------------------------------
# MCP side — queue to Claude (minimal JSON-RPC 2.0 over stdio)
# ---------------------------------------------------------------------------

_TOOLS = [
    {
        "name": "list_pending_actions",
        "description": "List finding actions the user queued from the HTML "
                       "security report (Triage / Suppress / Accept risk / Fix). "
                       "Each item names the action, the CVE, and the affected "
                       "package purl. Fulfil each with the usual plan.py / appsec "
                       "skills, then call resolve_action.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "get_action",
        "description": "Return the full record for one queued action by id.",
        "inputSchema": {
            "type": "object",
            "properties": {"id": {"type": "string", "description": "Action id."}},
            "required": ["id"],
            "additionalProperties": False,
        },
    },
    {
        "name": "resolve_action",
        "description": "Mark a queued action handled so it leaves the pending "
                       "list. Call this once you have triaged/suppressed/accepted/"
                       "fixed the finding. For an `ask` action use answer_action "
                       "instead so the reply reaches the browser.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "id": {"type": "string", "description": "Action id."},
                "status": {"type": "string",
                           "enum": ["done", "failed", "dismissed", "not_applicable"]},
                "note": {"type": "string", "description": "Optional outcome note."},
            },
            "required": ["id", "status"],
            "additionalProperties": False,
        },
    },
    {
        "name": "answer_action",
        "description": "Answer an `ask` action so the reply renders in the user's "
                       "browser conversation panel. Markdown is supported. This also "
                       "resolves the action. For follow-ups, read prior turns with "
                       "get_thread first so the answer stays in context.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "id": {"type": "string", "description": "Action id of the ask."},
                "answer": {"type": "string", "description": "Markdown answer text."},
            },
            "required": ["id", "answer"],
            "additionalProperties": False,
        },
    },
    {
        "name": "progress_action",
        "description": "Post a short 'what I'm doing now' status (5-8 words) for an "
                       "in-flight `ask` while you work — it shows in the user's waiting "
                       "bubble. Does NOT resolve the action; call answer_action when done. "
                       "Post 1-3 of these for anything that takes more than a moment.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "id": {"type": "string", "description": "Action id of the ask."},
                "text": {"type": "string", "description": "Short status line."},
            },
            "required": ["id", "text"],
            "additionalProperties": False,
        },
    },
    {
        "name": "get_thread",
        "description": "Return all questions and answers in one conversation thread "
                       "(oldest first) so a follow-up can be answered in context.",
        "inputSchema": {
            "type": "object",
            "properties": {"thread": {"type": "string", "description": "Thread id."}},
            "required": ["thread"],
            "additionalProperties": False,
        },
    },
]


def _tool_list_pending(_args):
    items = pending_actions()
    if not items:
        return "No pending actions queued from the report."
    batches = {r.get("batch") for r in items if r.get("batch")}
    head = f"{len(items)} pending action(s)"
    if batches:
        head += (f" — {len(batches)} 'Execute plan' batch(es) present; apply each batch's "
                 "actions together and re-scan ONCE at the end, not per action")
    lines = [head + ":"]
    for r in items:
        lines.append(
            f"- id={r['id']} action={r['action']} kind={r.get('kind', 'cve')} "
            f"target={r.get('target') or '-'} purl={r.get('purl') or '-'}"
            + (f" batch={r['batch']}" if r.get("batch") else "")
            + (f" thread={r['thread']}" if r.get("thread") else "")
            + (f"\n  question: {r['note']}" if r.get("action") == "ask" and r.get("note")
               else (f" note={r['note']}" if r.get("note") else ""))
            + ("\n  (has draft profile: edit it via get_action, not the saved file)"
               if isinstance(r.get("profile"), dict) else "")
            + f"\n  intent: {ACTIONS.get(r['action'], '')}"
        )
    return "\n".join(lines)


def _tool_answer(args):
    aid = args.get("id", "")
    if aid not in load_state():
        return f"No action with id={aid}."
    answer_event(aid, args.get("answer", ""))
    return f"Answered {aid}; it will appear in the browser conversation."


def _tool_progress(args):
    aid = args.get("id", "")
    if aid not in load_state():
        return f"No action with id={aid}."
    progress_event(aid, args.get("text", ""))
    return "ok"


def _tool_get_thread(args):
    msgs = thread_messages(args.get("thread", ""))
    if not msgs:
        return "No messages in that thread."
    out = []
    for m in msgs:
        out.append(f"Q ({m.get('target') or m.get('kind')}): {m.get('note', '')}")
        if m.get("answer"):
            out.append(f"A: {m['answer']}")
    return "\n".join(out)


def _tool_get_action(args):
    aid = args.get("id", "")
    rec = load_state().get(aid)
    if not rec:
        return f"No action with id={aid}."
    return json.dumps(rec, indent=2)


def _tool_resolve(args):
    aid = args.get("id", "")
    status = args.get("status", "")
    if status not in _RESOLVE_STATUSES:
        return f"Invalid status: {status!r} (use {'/'.join(sorted(_RESOLVE_STATUSES))})."
    if aid not in load_state():
        return f"No action with id={aid}."
    resolve_event(aid, status, args.get("note", ""))
    return f"Action {aid} marked {status}."


_TOOL_IMPL = {
    "list_pending_actions": _tool_list_pending,
    "get_action": _tool_get_action,
    "resolve_action": _tool_resolve,
    "answer_action": _tool_answer,
    "progress_action": _tool_progress,
    "get_thread": _tool_get_thread,
}


def handle_rpc(msg: dict) -> "dict | None":
    """Handle one JSON-RPC request. Returns a response dict, or None for
    notifications (messages without an id)."""
    method = msg.get("method")
    mid = msg.get("id")
    is_notification = "id" not in msg

    def ok(result):
        return None if is_notification else {"jsonrpc": "2.0", "id": mid, "result": result}

    def err(code, message):
        return None if is_notification else {
            "jsonrpc": "2.0", "id": mid, "error": {"code": code, "message": message}}

    if method == "initialize":
        params = msg.get("params") or {}
        client_ver = params.get("protocolVersion")
        return ok({
            "protocolVersion": client_ver or MCP_PROTOCOL_VERSION,
            "capabilities": {"tools": {"listChanged": False}},
            "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
        })
    if method in ("notifications/initialized", "initialized"):
        return None
    if method == "ping":
        return ok({})
    if method == "tools/list":
        return ok({"tools": _TOOLS})
    if method == "tools/call":
        params = msg.get("params") or {}
        name = params.get("name")
        impl = _TOOL_IMPL.get(name)
        if not impl:
            return err(-32602, f"unknown tool: {name}")
        try:
            text = impl(params.get("arguments") or {})
            return ok({"content": [{"type": "text", "text": text}], "isError": False})
        except Exception as exc:  # surface tool failure as an error result
            return ok({"content": [{"type": "text", "text": f"error: {exc}"}],
                       "isError": True})
    return err(-32601, f"method not found: {method}")


def run_mcp_stdio():
    out = sys.stdout
    for raw in sys.stdin:
        raw = raw.strip()
        if not raw:
            continue
        try:
            msg = json.loads(raw)
        except json.JSONDecodeError:
            continue
        resp = handle_rpc(msg)
        if resp is not None:
            out.write(json.dumps(resp) + "\n")
            out.flush()


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def _extract_opt(argv, name):
    """Pop `--name VALUE` / `--name=VALUE` from argv; return (value or None, rest)."""
    rest, val, i = [], None, 0
    while i < len(argv):
        a = argv[i]
        if a == name and i + 1 < len(argv):
            val = argv[i + 1]; i += 2; continue
        if a.startswith(name + "="):
            val = a[len(name) + 1:]; i += 1; continue
        rest.append(a); i += 1
    return val, rest


def main(argv=None):
    global REPORT_FILE
    argv = list(sys.argv[1:] if argv is None else argv)
    report_opt, argv = _extract_opt(argv, "--report")
    if report_opt:
        REPORT_FILE = Path(report_opt).resolve()
    keep_token = "--keep-token" in argv
    argv = [a for a in argv if a != "--keep-token"]
    mode = argv[0] if argv else "mcp"
    port = bridge_port()

    if mode == "serve":
        httpd = make_http_server(port)
        if REPORT_FILE and not keep_token:
            renew_bridge_token()
        served = f"; report at http://127.0.0.1:{port}/" if REPORT_FILE else ""
        print(f"[bridge] HTTP listening on http://127.0.0.1:{port} "
              f"(queue: {queue_path()}){served}", file=sys.stderr)
        timeout = idle_timeout()
        if timeout:
            print(f"[bridge] idle auto-shutdown after {timeout:.0f}s without a report ping",
                  file=sys.stderr)
            threading.Thread(target=_idle_watchdog, args=(httpd, timeout),
                             daemon=True).start()
        try:
            httpd.serve_forever()
        except KeyboardInterrupt:
            httpd.shutdown()
        return 0

    if mode == "mcp":
        start_http_thread(port)  # best-effort; stdio MCP runs regardless
        run_mcp_stdio()
        return 0

    if mode == "pending":
        print(json.dumps(pending_actions(), indent=2))
        return 0

    if mode == "resolve":
        if len(argv) < 3:
            print("usage: bridge.py resolve ID STATUS [NOTE]", file=sys.stderr)
            return 2
        action_id, status = argv[1], argv[2]
        note = argv[3] if len(argv) > 3 else ""
        if status not in _RESOLVE_STATUSES:
            print(f"status must be {'/'.join(sorted(_RESOLVE_STATUSES))} (got {status!r})", file=sys.stderr)
            return 2
        if action_id not in load_state():
            print(f"no action with id={action_id}", file=sys.stderr)
            return 1
        resolve_event(action_id, status, note)
        print(f"action {action_id} marked {status}")
        return 0

    if mode == "answer":
        if len(argv) < 3:
            print("usage: bridge.py answer ID TEXT", file=sys.stderr)
            return 2
        action_id, text = argv[1], argv[2]
        if action_id not in load_state():
            print(f"no action with id={action_id}", file=sys.stderr)
            return 1
        answer_event(action_id, text)          # prose (default format)
        print(f"answered {action_id}")
        return 0

    if mode == "answer-actions":
        if len(argv) < 4:
            print("usage: bridge.py answer-actions ID SUMMARY ACTIONS_JSON_FILE_OR_INLINE",
                  file=sys.stderr)
            return 2
        action_id, summary, actions_arg = argv[1], argv[2], argv[3]
        if action_id not in load_state():
            print(f"no action with id={action_id}", file=sys.stderr)
            return 1
        raw = (Path(actions_arg).read_text(encoding="utf-8")
               if Path(actions_arg).exists() else actions_arg)
        try:
            actions = json.loads(raw)
        except (json.JSONDecodeError, ValueError) as exc:
            print(f"invalid actions JSON: {exc}", file=sys.stderr)
            return 2
        ok, err = answer_actions_event(action_id, summary, actions)
        if not ok:
            print(f"rejected: {err}", file=sys.stderr)      # validated -> bad payload never lands
            return 2
        print(f"answered {action_id} with {len(actions)} staged action(s)")
        return 0

    if mode == "thread":
        if len(argv) < 2:
            print("usage: bridge.py thread THREAD_ID", file=sys.stderr)
            return 2
        print(json.dumps(thread_messages(argv[1]), indent=2))
        return 0

    if mode == "threads":
        print(json.dumps(thread_summaries(), indent=2))
        return 0

    if mode == "progress":
        if len(argv) < 3:
            print("usage: bridge.py progress ID TEXT", file=sys.stderr)
            return 2
        action_id, text = argv[1], argv[2]
        if action_id not in load_state():
            print(f"no action with id={action_id}", file=sys.stderr)
            return 1
        progress_event(action_id, text)
        return 0

    if mode == "rescan":
        if len(argv) < 3:
            print("usage: bridge.py rescan BATCH STATUS [TEXT]  (status: scanning|done|failed)",
                  file=sys.stderr)
            return 2
        batch, status = argv[1], argv[2]
        text = argv[3] if len(argv) > 3 else ""
        if status not in ("scanning", "done", "failed"):
            print(f"status must be scanning/done/failed (got {status!r})", file=sys.stderr)
            return 2
        rescan_event(batch, status, text)
        print(f"rescan {batch} -> {status}")
        return 0

    print(f"usage: bridge.py [mcp|serve|pending|resolve|answer|progress|rescan|thread]  (got {mode!r})",
          file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
