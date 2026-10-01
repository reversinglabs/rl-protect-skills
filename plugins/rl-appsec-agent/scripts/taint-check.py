#!/usr/bin/env python3
"""
taint-check.py - opengrep-backed dataflow/taint reachability check for a single CVE sink.

The triager's Step 3 grep proves only that a vulnerable function is *called*. This tool asks the
sharper question: does attacker-controlled input actually reach that call (exploitable), reach it
but get sanitized first (inline mitigation), or not reach it at all (called with constant/internal
arguments only)? It answers by running two variants of one opengrep taint rule -- one WITH
`pattern-sanitizers`, one WITHOUT -- and comparing which fired:

    with-variant fires  -> exploitable                       (tainted, unguarded)
    only without fires  -> not_affected / inline_mitigations_already_exist  (tainted, sanitized)
    neither fires       -> not_affected / no_tainted_dataflow_to_sink       (called, not tainted)

The first two outcomes are positive evidence and carry confidence "taint_confirmed". The third
is absence of evidence from an INTRAPROCEDURAL engine (cross-function flows are invisible to
opengrep taint mode), so it carries the default "heuristic" confidence instead.

opengrep is OPTIONAL infrastructure. If the binary is missing or errors out, this tool exits 3
with a machine-readable reason; the triager treats exit 3 as "fall back to plain-grep behavior".

The `--trace-callers` mode answers the question the intraprocedural taint engine cannot: is the
function that CONTAINS the sink reachable, ACROSS call boundaries, from an untrusted entry point
(an HTTP route, a CLI command, a background job) -- and which actor drives it? It is a purely
structural walk over the project source (no opengrep, no dataflow proof), so its verdicts stay
"heuristic" -- but it sees the cross-function flow that taint mode misses. See trace_callers().

Usage:
    python taint-check.py --project-root PATH --language {python,javascript,ruby} \
        --sink-pattern PATTERN [--sink-pattern PATTERN ...] [--sink-label TEXT] \
        [--file-glob GLOB ...] [--opengrep-bin PATH] [--timeout 60] [--keep-tmp]

    python taint-check.py --project-root PATH --language {python,javascript,ruby} \
        --trace-callers --sink-site FILE:LINE [--sink-site FILE:LINE ...] [--max-depth 3]

Always prints one JSON object to stdout. Exit codes: 0 success, 2 usage error,
3 opengrep unavailable/failed (taint mode only -- --trace-callers never needs opengrep).

Taint mode:  {"ok": true, "state": "...", "justification": ...,
           "confidence": "taint_confirmed" | "heuristic" (heuristic = the no-flow verdict),
           "call_sites": ["file:line", ...], "taint_path": [{"role","file","line","label"}, ...]}
Trace mode:  {"ok": true, "mode": "trace-callers", "reached_entry": bool,
           "entry_points": [{"file","line","func","kind","actor"}, ...],
           "caller_chains": [[{"file","line","func"}, ...], ...], "searched_depth": N}
Failure:  {"ok": false, "reason": "binary_not_found|engine_error|timeout|bad_output|bad_usage",
           "detail": "..."}
"""

import argparse
import fnmatch
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

sys.stdout.reconfigure(encoding="utf-8", errors="replace")
sys.stderr.reconfigure(encoding="utf-8", errors="replace")

_SCRIPTS_DIR = Path(__file__).resolve().parent
_RULES_DIR = _SCRIPTS_DIR.parent / "data" / "opengrep-rules"

sys.path.insert(0, str(_SCRIPTS_DIR))
import layout  # noqa: E402

LANGUAGES = ("python", "javascript", "ruby")
_SINK_TOKEN = "__RL_SINK_PLACEHOLDER__"
_WITH_RULE_ID = "rl-taint-with-sanitizers"
_WITHOUT_RULE_ID = "rl-taint-without-sanitizers"

# Default file globs per language -- the rule's own `languages:` already restricts file types,
# so these are only used when the caller wants to further narrow the scan with --file-glob.
_DEFAULT_GLOBS = {
    "python": ("*.py",),
    "javascript": ("*.js", "*.jsx", "*.ts", "*.tsx"),
    "ruby": ("*.rb",),
}


# ---------------------------------------------------------------------------
# pure helpers (unit-testable without opengrep installed)
# ---------------------------------------------------------------------------

def resolve_opengrep_bin(explicit=None):
    """--opengrep-bin flag -> RL_OPENGREP_BIN env var -> `opengrep` on PATH -> None."""
    if explicit:
        return explicit
    env = os.environ.get("RL_OPENGREP_BIN")
    if env:
        return env
    return shutil.which("opengrep")


def render_rule(template_text, sink_patterns):
    """Substitute the single sentinel line ('- pattern: __RL_SINK_PLACEHOLDER__') with one
    '- pattern: <sink>' line per sink pattern, preserving the sentinel's indentation. Sink
    patterns are single-quoted with YAML single-quote escaping (a literal ' becomes '')."""
    if not sink_patterns:
        raise ValueError("at least one sink pattern is required")
    sentinel = f"- pattern: {_SINK_TOKEN}"
    out, replaced = [], False
    for line in template_text.splitlines():
        # Match only the real YAML sentinel item, not a prose mention of the token in a comment.
        if line.strip() == sentinel:
            indent = line[: len(line) - len(line.lstrip())]
            for pat in sink_patterns:
                out.append(f"{indent}- pattern: '{pat.replace(chr(39), chr(39) * 2)}'")
            replaced = True
        else:
            out.append(line)
    if not replaced:
        raise ValueError(f"template is missing the {_SINK_TOKEN} sentinel line")
    return "\n".join(out) + "\n"


def parse_opengrep_json(stdout):
    """opengrep --json stdout -> the `results` list, or None if it can't be parsed (which the
    caller turns into a bad_output / engine_error fallback)."""
    try:
        data = json.loads(stdout)
    except (json.JSONDecodeError, TypeError, ValueError):
        return None
    if not isinstance(data, dict):
        return None
    results = data.get("results")
    return results if isinstance(results, list) else None


def split_by_rule(results, with_id=_WITH_RULE_ID, without_id=_WITHOUT_RULE_ID):
    """Partition results into (with_sanitizer_hits, without_sanitizer_hits) by check_id. opengrep
    may prefix check_id with the rule-file stem, so match on suffix; test the more specific
    'without' id first so 'with' can never swallow it."""
    with_hits, without_hits = [], []
    for r in results:
        cid = (r or {}).get("check_id") or ""
        if cid.endswith(without_id):
            without_hits.append(r)
        elif cid.endswith(with_id):
            with_hits.append(r)
    return with_hits, without_hits


def _relpath(path, project_root=None):
    """Normalise an opengrep result path to a forward-slash path relative to the project root
    when possible (so it matches the plan's 'scrapers/base.py:34' call-site convention)."""
    if not path:
        return path
    if project_root:
        try:
            rp = os.path.relpath(path, project_root).replace("\\", "/")
            if not rp.startswith(".."):
                return rp
        except ValueError:
            pass
    return str(path).replace("\\", "/")


def call_sites_from(results, project_root=None):
    """Deduped, sorted 'file:line' list from the reported sink locations of every result."""
    sites = set()
    for r in results:
        r = r or {}
        path = r.get("path")
        line = (r.get("start") or {}).get("line")
        if path and line:
            sites.add(f"{_relpath(path, project_root)}:{line}")
    return sorted(sites)


def _short(text, limit=80):
    if not text:
        return text
    text = " ".join(str(text).split())
    return text if len(text) <= limit else text[: limit - 3] + "..."


def _as_location(node):
    """Best-effort (path, line) from a semgrep/opengrep dataflow node whose exact shape varies
    across versions -- it may be a location dict, a {location, content} wrapper, or a
    ['Tag', payload] tuple. Returns None when no location can be recovered."""
    if isinstance(node, dict):
        if "location" in node:
            loc = _as_location(node["location"])
            if loc:
                return loc
        path = node.get("path")
        start = node.get("start")
        if path and isinstance(start, dict) and isinstance(start.get("line"), int):
            return (path, start["line"])
        return None
    if isinstance(node, (list, tuple)):
        for el in node:
            loc = _as_location(el)
            if loc:
                return loc
    return None


def _content_of(node):
    """Best-effort source-snippet string from a dataflow node of unknown shape. Skips bare string
    tags (e.g. the leading 'Call'/'CliLoc' in a ['Tag', payload] tuple) so the snippet, not the
    tag, is returned; recognises the ['[location]', 'content'] pair shape explicitly."""
    if isinstance(node, dict):
        c = node.get("content")
        return c if isinstance(c, str) else None
    if isinstance(node, (list, tuple)):
        if len(node) == 2 and isinstance(node[1], str) and _as_location(node[0]):
            return node[1]
        for el in node:
            if isinstance(el, (list, tuple, dict)):
                c = _content_of(el)
                if c:
                    return c
    return None


def _node_step(node, role, fallback_label, project_root=None):
    loc = _as_location(node)
    if not loc:
        return None
    path, line = loc
    content = _content_of(node)
    return {
        "role": role,
        "file": _relpath(path, project_root),
        "line": line,
        "label": _short(content) if content else fallback_label,
    }


def dataflow_trace_to_taint_path(result, sink_label, project_root=None):
    """Map one opengrep result's dataflow_trace into an ordered source -> step* -> sink chain of
    {role, file, line, label} dicts. Defensive at every level: returns [] when no dataflow_trace
    is present, and falls back to the result's own reported location for the sink if the trace
    lacks an explicit taint_sink."""
    result = result or {}
    dft = (result.get("extra") or {}).get("dataflow_trace")
    if not isinstance(dft, dict):
        return []
    steps = []
    src = _node_step(dft.get("taint_source"), "source", "external input", project_root)
    if src:
        steps.append(src)
    inter = dft.get("intermediate_vars")
    if isinstance(inter, list):
        for iv in inter:
            st = _node_step(iv, "step", "propagates", project_root)
            if st:
                steps.append(st)
    sink = _node_step(dft.get("taint_sink"), "sink", sink_label, project_root)
    if not sink:
        path = result.get("path")
        line = (result.get("start") or {}).get("line")
        if path and line:
            sink = {"role": "sink", "file": _relpath(path, project_root),
                    "line": line, "label": _short(sink_label)}
    if sink:
        steps.append(sink)
    return steps


def classify(with_hits, without_hits):
    """(state, justification, confidence) from which rule variants fired. See module docstring.

    The "neither fired" verdict is deliberately NOT taint_confirmed: opengrep taint tracking is
    intraprocedural, so a flow that crosses a function boundary (source read in main(), sink
    called in a helper) is invisible to it -- the norm in real code, not the exception. A hit is
    positive evidence (taint_confirmed); no hit is only absence of intra-function evidence, so it
    reports the default heuristic confidence and the triager weighs it like grep evidence, not
    proof."""
    if with_hits:
        return ("exploitable", None, "taint_confirmed")
    if without_hits:
        return ("not_affected", "inline_mitigations_already_exist", "taint_confirmed")
    return ("not_affected", "no_tainted_dataflow_to_sink", "heuristic")


# ---------------------------------------------------------------------------
# structural caller / entry-point trace (pure; no opengrep, no dataflow proof)
#
# opengrep taint mode is intraprocedural, so a flow whose untrusted SOURCE (an HTTP route, a CLI
# arg, a job payload) reaches the sink only after crossing a function boundary is invisible to it.
# This trace fills exactly that gap: starting at the sink's enclosing function it walks BACKWARD
# through callers, up to a hop limit, and asks whether any function on the way IS an untrusted entry
# point. It proves nothing about data (a caller edge is not a taint edge), so its results stay
# "heuristic" -- but "the sink lives N calls below an anonymous HTTP handler" is precisely the signal
# the intraprocedural verdict cannot supply.
# ---------------------------------------------------------------------------

_SRC_EXTS = {
    "python": (".py",),
    "javascript": (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"),
    "ruby": (".rb",),
}
# Directories that never hold first-party application code we reason about (vendored deps, build
# output, VCS), plus test trees (CVE reachability ignores test-only call paths, matching the grep).
_PRUNE_DIRS = {
    "node_modules", ".venv", "venv", "env", ".git", "dist", "build", "__pycache__",
    ".tox", ".mypy_cache", ".pytest_cache", "site-packages", ".rl-protect", "vendor",
    "target", "coverage", ".next", ".gradle", "test", "tests", "__tests__", "spec", "specs", "e2e",
}
_MAX_TRACE_FILES = 6000        # backstop against pathological trees
_MAX_TRACE_BYTES = 2_000_000   # skip files larger than this (generated/minified bundles)
_MAX_TRACE_NODES = 4000        # backstop on the backward-BFS frontier
_DECORATOR_LOOKBACK = 6        # lines above a def scanned for route/auth/cli decorators

# A function definition line, per language. `name` may be absent for an anonymous JS function.
_DEF_PATTERNS = {
    "python": [re.compile(r"^(?P<indent>\s*)(?:async\s+)?def\s+(?P<name>[A-Za-z_]\w*)\s*\(")],
    "javascript": [
        re.compile(r"^(?P<indent>\s*)(?:export\s+)?(?:default\s+)?(?:async\s+)?"
                   r"function\s*\*?\s*(?P<name>[A-Za-z_$][\w$]*)?\s*\("),
        re.compile(r"^(?P<indent>\s*)(?:export\s+)?(?:const|let|var)\s+(?P<name>[A-Za-z_$][\w$]*)"
                   r"\s*=\s*(?:async\s+)?(?:function\b|\([^)]*\)\s*=>|[A-Za-z_$][\w$]*\s*=>)"),
        re.compile(r"^(?P<indent>\s*)(?P<name>[A-Za-z_$][\w$]*)\s*\([^;{]*\)\s*\{"),  # method
    ],
    "ruby": [re.compile(r"^(?P<indent>\s*)def\s+(?:self\.)?(?P<name>[A-Za-z_]\w*[?!=]?)")],
}

# Entry-point signatures matched against a small window (the def line + a few lines above it).
# Each is (compiled_regex, kind, actor). More-trusted actors WIN for the same handler: an auth or
# admin decorator on a route narrows it, so those are picked over a bare `anonymous_web` route.
_ENTRY_SIGNATURES = {
    "python": [
        (re.compile(r"@\w[\w.]*\.route\b"),                                 "http_route", "anonymous_web"),
        (re.compile(r"@\w[\w.]*\.(?:get|post|put|patch|delete|websocket)\b"), "http_route", "anonymous_web"),
        (re.compile(r"\bdef\s+\w+\s*\(\s*(?:self\s*,\s*)?request\b"),        "http_view", "anonymous_web"),
        (re.compile(r"@(?:login_required|jwt_required|requires?_auth|authenticated|token_required|permission_required)\b"),
         "http_route_auth", "authenticated_web"),
        (re.compile(r"@(?:admin_required|staff_member_required|superuser_required|is_admin)\b"),
         "http_route_admin", "admin_web"),
        (re.compile(r"@(?:click\.command|click\.group|app\.command|cli\.command|command)\b"),
         "cli", "operator_cli"),
        (re.compile(r"@(?:shared_task|celery\.task|app\.task|\w+\.task|periodic_task)\b"),
         "background_job", "background_job"),
    ],
    "javascript": [
        (re.compile(r"\b(?:app|router|server|fastify|api)\.(?:get|post|put|patch|delete|use|all|route)\s*\("),
         "http_route", "anonymous_web"),
        (re.compile(r"\(\s*req(?:uest)?\b[^)]*\bres(?:ponse|ply)?\b"),       "http_handler", "anonymous_web"),
        (re.compile(r"\bhandler\s*\(\s*req\b"),                              "http_handler", "anonymous_web"),
        (re.compile(r"\b(?:requireAuth|ensureAuthenticated|isAuthenticated|passport\.authenticate|verifyToken)\b"),
         "http_route_auth", "authenticated_web"),
        (re.compile(r"\b(?:requireAdmin|isAdmin|ensureAdmin)\b"),            "http_route_admin", "admin_web"),
        (re.compile(r"\b(?:yargs|commander|process\.argv)\b"),               "cli", "operator_cli"),
    ],
    "ruby": [
        (re.compile(r"^\s*(?:get|post|put|patch|delete)\s+['\"]"),          "http_route", "anonymous_web"),
        (re.compile(r"\b(?:before_action|authenticate_user!)\b.*(?:authenticate|login|require)"),
         "http_route_auth", "authenticated_web"),
    ],
}
# Path fragments that reveal an entry-point layer even without a decorator (cross-language, cheap).
_PATH_ROLE_HINTS = (
    (("controllers", "handlers", "routes", "views", "endpoints", "resources", "web"), "http_route", "anonymous_web"),
    (("management/commands", "commands", "cli", "bin", "scripts", "console"), "cli", "operator_cli"),
    (("tasks", "jobs", "workers", "consumers"), "background_job", "background_job"),
)
# Reduce many matched actors to one. Higher rank wins (narrower / more-privileged, so it beats a bare
# anonymous route on the same handler); cli/job sit alongside the web ladder and only win if no web
# actor matched.
_ACTOR_ORDER = ("admin_web", "authenticated_web", "anonymous_web", "operator_cli", "background_job")
# An UPGRADED severity signal for the triager: an untrusted, unauthenticated actor can reach the sink.
UNTRUSTED_ACTORS = frozenset({"anonymous_web", "background_job"})


def _match_def(line, language):
    """(name, indent_len) for a function-definition line, or None. name is '<anonymous>' for an
    unnamed JS function."""
    for pat in _DEF_PATTERNS.get(language, ()):
        m = pat.match(line)
        if m:
            return (m.groupdict().get("name") or "<anonymous>", len(m.group("indent")))
    return None


def enclosing_function(lines, lineno, language):
    """Best-effort {func, line, indent} for the function that contains 1-indexed `lineno`, or None.
    Walks upward for the nearest def whose indentation is shallower than the target line's (the
    enclosing def is outdented relative to its body); falls back to the nearest preceding def when
    none is strictly shallower (e.g. the target line IS the def)."""
    idx = lineno - 1
    if idx < 0 or idx >= len(lines):
        return None
    target = lines[idx]
    target_indent = len(target) - len(target.lstrip()) if target.strip() else 1 << 30
    fallback = None
    for i in range(idx, -1, -1):
        md = _match_def(lines[i], language)
        if not md:
            continue
        name, indent = md
        node = {"func": name, "line": i + 1, "indent": indent}
        if indent < target_indent:
            return node
        if fallback is None:
            fallback = node
    return fallback


def classify_function(lines, def_line, language, path=""):
    """{kind, actor} when the function defined at 1-indexed `def_line` is an untrusted entry point,
    else None. Reads the def line plus a few lines above it (decorators) and, as a cheap
    cross-language backstop, the file path layer."""
    idx = def_line - 1
    if 0 <= idx < len(lines):
        window = "\n".join(lines[max(0, idx - _DECORATOR_LOOKBACK): idx + 1])
    else:
        window = ""
    hits = []
    for pat, kind, actor in _ENTRY_SIGNATURES.get(language, ()):
        if pat.search(window):
            hits.append((kind, actor))
    norm = path.replace("\\", "/").lower()
    for fragments, kind, actor in _PATH_ROLE_HINTS:
        if any(f"/{fr}/" in f"/{norm}/" or norm.endswith(f"/{fr}") or fr in norm.split("/")
               for fr in fragments):
            hits.append((kind, actor))
    if not hits:
        return None
    by_actor = {actor: kind for kind, actor in hits}
    for actor in _ACTOR_ORDER:
        if actor in by_actor:
            return {"kind": by_actor[actor], "actor": actor}
    return None


def find_callers(files, func_name):
    """[(file, line), ...] call sites of `func_name` across `files` (relpath -> list of lines).
    Matches `name(` and `.name(` as a whole word; skips the definition line itself. Structural
    string match, not a resolved call graph -- good enough to seed a backward walk."""
    if not func_name or func_name == "<anonymous>":
        return []
    call = re.compile(r"(?<![\w.])" + re.escape(func_name) + r"\s*\(")
    method = re.compile(r"\.\s*" + re.escape(func_name) + r"\s*\(")
    defn = re.compile(r"^\s*(?:async\s+)?(?:def|function)\s+" + re.escape(func_name) + r"\b")
    out = []
    for path, lines in files.items():
        for i, line in enumerate(lines):
            if defn.match(line):
                continue
            if call.search(line) or method.search(line):
                out.append((path, i + 1))
    return out


def load_source_files(project_root, language, file_globs=None):
    """{relpath: [lines]} for first-party source of `language`, pruning vendored/build/test dirs.
    Impure (touches the filesystem) but side-effect-free; kept out of the BFS so trace_callers is
    a pure function of its inputs."""
    exts = _SRC_EXTS.get(language, ())
    files, count = {}, 0
    for root, dirs, names in os.walk(project_root):
        dirs[:] = [d for d in dirs if d.lower() not in _PRUNE_DIRS and not d.startswith(".")]
        for name in names:
            if not name.endswith(exts):
                continue
            abspath = os.path.join(root, name)
            rel = os.path.relpath(abspath, project_root).replace("\\", "/")
            if file_globs and not any(fnmatch.fnmatch(rel, g) or fnmatch.fnmatch(name, g)
                                      for g in file_globs):
                continue
            try:
                if os.path.getsize(abspath) > _MAX_TRACE_BYTES:
                    continue
                files[rel] = Path(abspath).read_text(encoding="utf-8", errors="replace").splitlines()
            except OSError:
                continue
            count += 1
            if count >= _MAX_TRACE_FILES:
                return files
    return files


def _parse_sink_site(site):
    """'app.py:34' -> ('app.py', 34); returns None on a malformed value."""
    if ":" not in site:
        return None
    path, _, lineno = site.rpartition(":")
    if not path or not lineno.isdigit():
        return None
    return (path.replace("\\", "/"), int(lineno))


def trace_callers(files, sink_sites, language, max_depth=3):
    """Backward-BFS from each sink's enclosing function through its callers, up to `max_depth` hops,
    classifying every function reached. Pure: `files` is {relpath: [lines]}, `sink_sites` is a list
    of (relpath, lineno). Returns {reached_entry, entry_points, caller_chains, searched_depth}.

    Each node is {file, func, def_line, call_line, parent}. Seeds are the sink-enclosing functions
    (call_line = the sink line). A node's callers become its parents' *children* one hop out. Entry
    points are nodes whose function classifies as an untrusted entry; a chain is that node walked
    back down through `parent` to the sink (entry -> ... -> sink), i.e. the exploit direction."""
    seeds = []
    for path, lineno in sink_sites:
        lines = files.get(path)
        if lines is None:
            continue
        enc = enclosing_function(lines, lineno, language)
        if enc:
            seeds.append({"file": path, "func": enc["func"], "def_line": enc["line"],
                          "call_line": lineno, "parent": None})
    frontier = seeds
    visited = {(n["file"], n["func"]) for n in seeds}
    entry_nodes, depth = [], 0
    for node in seeds:
        hit = classify_function(files[node["file"]], node["def_line"], language, node["file"])
        if hit:
            entry_nodes.append((node, hit))
    while frontier and depth < max_depth and len(visited) < _MAX_TRACE_NODES:
        depth += 1
        nxt = []
        for node in frontier:
            for cpath, cline in find_callers(files, node["func"]):
                enc = enclosing_function(files[cpath], cline, language)
                if not enc:
                    continue
                key = (cpath, enc["func"])
                if key in visited:
                    continue
                visited.add(key)
                child = {"file": cpath, "func": enc["func"], "def_line": enc["line"],
                         "call_line": cline, "parent": node}
                nxt.append(child)
                hit = classify_function(files[cpath], child["def_line"], language, cpath)
                if hit:
                    entry_nodes.append((child, hit))
                if len(visited) >= _MAX_TRACE_NODES:
                    break
        frontier = nxt

    entry_points, chains, seen_entry = [], [], set()
    for node, hit in entry_nodes:
        ekey = (node["file"], node["func"])
        if ekey in seen_entry:
            continue
        seen_entry.add(ekey)
        entry_points.append({"file": node["file"], "line": node["def_line"],
                             "func": node["func"], "kind": hit["kind"], "actor": hit["actor"]})
        chain, cur = [], node
        while cur:
            chain.append({"file": cur["file"], "line": cur["call_line"], "func": cur["func"]})
            cur = cur["parent"]
        chains.append(chain)
    # Most-untrusted entry first, so the triager reads the worst case at index 0.
    order = {a: i for i, a in enumerate(_ACTOR_ORDER)}
    ranked = sorted(range(len(entry_points)), key=lambda i: order.get(entry_points[i]["actor"], 99))
    entry_points = [entry_points[i] for i in ranked]
    chains = [chains[i] for i in ranked]
    return {
        "reached_entry": bool(entry_points),
        "entry_points": entry_points,
        "caller_chains": chains,
        "searched_depth": depth,
    }


# ---------------------------------------------------------------------------
# impure seam -- the ONLY function that touches subprocess (monkeypatched in tests)
# ---------------------------------------------------------------------------

def run_opengrep(cmd, timeout):
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)


# ---------------------------------------------------------------------------
# orchestration
# ---------------------------------------------------------------------------

def _template_text(language, variant):
    return (_RULES_DIR / f"{language}-{variant}-sanitizers.yaml").read_text(encoding="utf-8")


def _fail(reason, detail):
    """Emit the failure JSON contract and return exit code 3."""
    print(json.dumps({"ok": False, "reason": reason, "detail": detail}))
    return 3


def _stderr_tail(proc, n=3):
    text = (proc.stderr or proc.stdout or "").strip()
    return " / ".join(text.splitlines()[-n:]) if text else ""


def _run_trace_callers(args, project_root):
    """--trace-callers mode: no opengrep, pure file scan + backward BFS. Always prints one JSON
    object; returns 0 on success, 2 on a usage error (malformed --sink-site)."""
    sink_sites, bad = [], []
    for raw in (args.sink_site or []):
        parsed = _parse_sink_site(raw)
        (sink_sites.append(parsed) if parsed else bad.append(raw))
    if not args.sink_site:
        print(json.dumps({"ok": False, "reason": "bad_usage",
                          "detail": "--trace-callers requires at least one --sink-site FILE:LINE"}))
        return 2
    if bad:
        print(json.dumps({"ok": False, "reason": "bad_usage",
                          "detail": f"malformed --sink-site value(s): {', '.join(bad)}"}))
        return 2

    files = load_source_files(project_root, args.language, args.file_glob or None)
    result = trace_callers(files, sink_sites, args.language, max_depth=args.max_depth)
    print(json.dumps({
        "ok": True,
        "mode": "trace-callers",
        "language": args.language,
        "sink_sites": [f"{p}:{n}" for p, n in sink_sites],
        "max_depth": args.max_depth,
        **result,
    }))
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(description="opengrep taint reachability check for one CVE sink.")
    ap.add_argument("--project-root", required=True, metavar="PATH")
    ap.add_argument("--language", required=True, choices=LANGUAGES)
    ap.add_argument("--sink-pattern", action="append", default=[], dest="sink_pattern",
                    metavar="PATTERN",
                    help="Repeatable. One opengrep sink pattern per flag, e.g. 'requests.get(...)'. "
                         "Required for taint mode (the default); ignored by --trace-callers.")
    ap.add_argument("--sink-label", default=None,
                    help="Human label for taint_path sink steps (default: first --sink-pattern).")
    ap.add_argument("--trace-callers", action="store_true",
                    help="Structural mode: walk backward from --sink-site through callers to find "
                         "untrusted entry points. No opengrep needed. See module docstring.")
    ap.add_argument("--sink-site", action="append", default=[], dest="sink_site", metavar="FILE:LINE",
                    help="Repeatable. A sink call site (e.g. 'api/views.py:34'), project-relative. "
                         "Required by --trace-callers.")
    ap.add_argument("--max-depth", type=int, default=3, metavar="N",
                    help="--trace-callers: maximum backward call hops to search (default 3).")
    ap.add_argument("--file-glob", action="append", default=[], dest="file_glob", metavar="GLOB",
                    help="Repeatable. Narrow the scan to these globs (opengrep --include). The "
                         "rule's own language gate already restricts file types, so this is "
                         "optional; defaults to none.")
    ap.add_argument("--opengrep-bin", default=None,
                    help="Path to the opengrep binary (overrides RL_OPENGREP_BIN and PATH).")
    ap.add_argument("--timeout", type=int, default=60, metavar="SECONDS")
    ap.add_argument("--keep-tmp", action="store_true",
                    help="Do not delete the rendered rule files (debugging aid).")
    args = ap.parse_args(argv)

    project_root = os.path.abspath(args.project_root)

    if args.trace_callers:
        return _run_trace_callers(args, project_root)

    if not args.sink_pattern:
        print(json.dumps({"ok": False, "reason": "bad_usage",
                          "detail": "--sink-pattern is required in taint mode (or use --trace-callers)"}))
        return 2

    sink_label = args.sink_label or args.sink_pattern[0]

    bin_path = resolve_opengrep_bin(args.opengrep_bin)
    if not bin_path:
        return _fail("binary_not_found",
                     "opengrep not found; set RL_OPENGREP_BIN, pass --opengrep-bin, or install it")

    try:
        with_text = render_rule(_template_text(args.language, "with"), args.sink_pattern)
        without_text = render_rule(_template_text(args.language, "without"), args.sink_pattern)
    except (OSError, ValueError) as e:
        return _fail("engine_error", f"could not build rule files: {e}")

    tmp_base = layout.tmp_dir(project_root)
    try:
        tmp_base.mkdir(parents=True, exist_ok=True)
    except OSError:
        tmp_base = None  # fall back to the system temp dir

    tmp = tempfile.mkdtemp(prefix="rl-taint-", dir=str(tmp_base) if tmp_base else None)
    try:
        with_path = os.path.join(tmp, "with-sanitizers.yaml")
        without_path = os.path.join(tmp, "without-sanitizers.yaml")
        Path(with_path).write_text(with_text, encoding="utf-8")
        Path(without_path).write_text(without_text, encoding="utf-8")

        cmd = [bin_path, "--json", "--quiet",
               "--config", with_path, "--config", without_path]
        for g in (args.file_glob or []):
            cmd += ["--include", g]
        cmd.append(project_root)

        try:
            proc = run_opengrep(cmd, args.timeout)
        except FileNotFoundError:
            return _fail("binary_not_found", f"opengrep binary not runnable: {bin_path}")
        except subprocess.TimeoutExpired:
            return _fail("timeout", f"opengrep exceeded {args.timeout}s")
        except OSError as e:
            return _fail("engine_error", f"opengrep failed to run: {e}")

        results = parse_opengrep_json(proc.stdout)
        if results is None:
            reason = "bad_output" if proc.returncode == 0 else "engine_error"
            return _fail(reason, _stderr_tail(proc) or "opengrep produced no parsable JSON")
    finally:
        if not args.keep_tmp:
            shutil.rmtree(tmp, ignore_errors=True)
        else:
            print(f"[keep-tmp] rendered rules in {tmp}", file=sys.stderr)

    with_hits, without_hits = split_by_rule(results)
    state, justification, confidence = classify(with_hits, without_hits)
    call_sites = call_sites_from(with_hits or without_hits, project_root)
    representative = (with_hits or without_hits or [None])[0]
    taint_path = (dataflow_trace_to_taint_path(representative, sink_label, project_root)
                  if representative else [])

    print(json.dumps({
        "ok": True,
        "engine": "opengrep",
        "language": args.language,
        "sink_patterns": args.sink_pattern,
        "state": state,
        "justification": justification,
        "confidence": confidence,
        "call_sites": call_sites,
        "taint_path": taint_path,
    }))
    return 0


if __name__ == "__main__":
    sys.exit(main())
