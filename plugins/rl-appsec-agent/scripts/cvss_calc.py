#!/usr/bin/env python3
"""
cvss_calc.py — CVSS vector parsing, base scores, and the environmental re-score.

Pure stdlib, no I/O. Shared by plan.py (import-time vector check, triage-lookup, export)
and make-report.py (render), so the arithmetic and the derivation rules live in ONE place.
Named cvss_calc, not cvss, so it never shadows the PyPI `cvss` package.

Scope
-----
- Parses CVSS 2, 3.0, 3.1 and 4.0 vectors (`parse_vector`).
- Computes base and environmental scores for **3.0 and 3.1 only**, per the FIRST
  specifications (the two versions differ in Roundup and in the scope-changed modified
  impact term). CVSS 4.0 environmental scoring needs the MacroVector tables and is not
  implemented; 2.0 is legacy. Both return None, never an approximation.

Environmental re-score (`environmental`)
----------------------------------------
Context from the pipeline becomes CVSS Environmental metrics. Two kinds of input, by design:

1. **Reachability-derived metrics** come from a fixed table over the finding's stored
   reachability (`entry_actor`, from the triager's caller trace). Nothing chooses them.
2. **Threat-model metrics** are the only ones the triager supplies. Each must carry a reason
   and a verbatim quote that appears in the project's CURRENT threat model; a metric whose
   quote no longer matches (the model was edited) is dropped. A threat-model metric never
   overrides a reachability-derived one on the same metric (evidence beats prose).

The score is recomputed on every call from the current base vector, reachability and threat
model, so it can never go stale against any of them. A finding that is not exploitable
(`not_affected`, `false_positive`, `resolved`) gets no environmental score.
"""

from __future__ import annotations

import math
import re

# ---------------------------------------------------------------------------
# Vector parsing
# ---------------------------------------------------------------------------

_V3_BASE = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")
_V3_VALUES = {
    "AV": "NALP", "AC": "LH", "PR": "NLH", "UI": "NR", "S": "UC",
    "C": "HLN", "I": "HLN", "A": "HLN",
    "E": "XUPFH", "RL": "XOTWU", "RC": "XURC",
    "CR": "XLMH", "IR": "XLMH", "AR": "XLMH",
    "MAV": "XNALP", "MAC": "XLH", "MPR": "XNLH", "MUI": "XNR", "MS": "XUC",
    "MC": "XHLN", "MI": "XHLN", "MA": "XHLN",
}
_V2_BASE = ("AV", "AC", "Au", "C", "I", "A")
_V2_VALUES = {"AV": "LAN", "AC": "HML", "Au": "MSN", "C": "NPC", "I": "NPC", "A": "NPC"}
_V4_RE = re.compile(r"^CVSS:4\.0(/[A-Z]{1,3}:[A-Z][A-Za-z]*)+$")

# The modifiable metrics a threat model may set, and the base metric each one modifies
# (None for the Security Requirements, which have no base counterpart).
ENV_METRICS = {
    "MAV": "AV", "MAC": "AC", "MPR": "PR", "MUI": "UI", "MS": "S",
    "MC": "C", "MI": "I", "MA": "A", "CR": None, "IR": None, "AR": None,
}


def parse_vector(vector) -> "dict | None":
    """{version: '2'|'3.0'|'3.1'|'4.0', metrics: {...}, vector: normalised string} or None.

    Fail-open on anything malformed (the vector is external input): unknown prefixes,
    duplicate or unknown metrics, invalid values, or missing mandatory base metrics all
    return None rather than raising."""
    if not isinstance(vector, str):
        return None
    v = vector.strip()
    if not v:
        return None
    if v.startswith("CVSS:4.0/"):
        if not _V4_RE.match(v):
            return None
        metrics = dict(part.split(":", 1) for part in v.split("/")[1:])
        return {"version": "4.0", "metrics": metrics, "vector": v}
    if v.startswith("CVSS:3.0/") or v.startswith("CVSS:3.1/"):
        version = v[5:8]
        parts = v.split("/")[1:]
        metrics: dict = {}
        for part in parts:
            key, sep, val = part.partition(":")
            if not sep or key in metrics or key not in _V3_VALUES or len(val) != 1 or val not in _V3_VALUES[key]:
                return None
            metrics[key] = val
        if any(k not in metrics for k in _V3_BASE):
            return None
        return {"version": version, "metrics": metrics, "vector": v}
    # Bare CVSS v2 (NVD style, optionally parenthesised)
    body = v.strip("()")
    parts = body.split("/")
    metrics = {}
    for part in parts:
        key, sep, val = part.partition(":")
        if not sep or key in metrics:
            return None
        metrics[key] = val
    if (set(metrics) == set(_V2_BASE)
            and all(len(metrics[k]) == 1 and metrics[k] in _V2_VALUES[k] for k in _V2_BASE)):
        return {"version": "2", "metrics": metrics, "vector": body}
    return None


def vector_major(parsed: "dict | None") -> "int | None":
    """3 for '3.0'/'3.1', 4 for '4.0', 2 for '2' — the plan's integer `cvss.version`."""
    if not parsed:
        return None
    return int(parsed["version"].split(".")[0])


def format_vector(version: str, metrics: dict) -> str:
    """Canonical 3.x vector: base metrics in spec order, then any others in spec order,
    omitting every metric whose value is X (Not Defined)."""
    order = list(_V3_BASE) + ["E", "RL", "RC", "CR", "IR", "AR",
                              "MAV", "MAC", "MPR", "MUI", "MS", "MC", "MI", "MA"]
    parts = [f"{k}:{metrics[k]}" for k in order if k in metrics and metrics[k] != "X"]
    return f"CVSS:{version}/" + "/".join(parts)


# ---------------------------------------------------------------------------
# CVSS 3.x arithmetic
# ---------------------------------------------------------------------------

_W_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
_W_AC = {"L": 0.77, "H": 0.44}
_W_PR_U = {"N": 0.85, "L": 0.62, "H": 0.27}
_W_PR_C = {"N": 0.85, "L": 0.68, "H": 0.5}
_W_UI = {"N": 0.85, "R": 0.62}
_W_CIA = {"H": 0.56, "L": 0.22, "N": 0.0}
_W_E = {"X": 1.0, "U": 0.91, "P": 0.94, "F": 0.97, "H": 1.0}
_W_RL = {"X": 1.0, "O": 0.95, "T": 0.96, "W": 0.97, "U": 1.0}
_W_RC = {"X": 1.0, "U": 0.92, "R": 0.96, "C": 1.0}
_W_REQ = {"X": 1.0, "L": 0.5, "M": 1.0, "H": 1.5}


def _roundup(x: float, version: str) -> float:
    if version == "3.0":
        # 3.0's Roundup is a plain ceil to one decimal; round first so a product like
        # 2.5 * 0.92 (= 2.3000000000000003) doesn't ceil to 2.4.
        return math.ceil(round(x * 10, 6)) / 10
    # CVSS 3.1 Appendix A: integer arithmetic avoids floating-point artefacts.
    i = int(round(x * 100000))
    if i % 10000 == 0:
        return i / 100000.0
    return (math.floor(i / 10000) + 1) / 10.0


def base_score(parsed: "dict | None") -> "float | None":
    """CVSS 3.0/3.1 base score, or None for any other version or a None input."""
    if not parsed or parsed["version"] not in ("3.0", "3.1"):
        return None
    m, ver = parsed["metrics"], parsed["version"]
    changed = m["S"] == "C"
    iss = 1 - (1 - _W_CIA[m["C"]]) * (1 - _W_CIA[m["I"]]) * (1 - _W_CIA[m["A"]])
    if changed:
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    else:
        impact = 6.42 * iss
    pr = (_W_PR_C if changed else _W_PR_U)[m["PR"]]
    exploitability = 8.22 * _W_AV[m["AV"]] * _W_AC[m["AC"]] * pr * _W_UI[m["UI"]]
    if impact <= 0:
        return 0.0
    if changed:
        return _roundup(min(1.08 * (impact + exploitability), 10), ver)
    return _roundup(min(impact + exploitability, 10), ver)


def environmental_score(parsed: "dict | None", env: dict) -> "float | None":
    """CVSS 3.0/3.1 environmental score of `parsed` with the modified metrics in `env`
    (keys from ENV_METRICS; an absent key or X means "use the base value"). The base
    vector's own temporal metrics (E/RL/RC) are honoured. None for other versions."""
    if not parsed or parsed["version"] not in ("3.0", "3.1"):
        return None
    m, ver = parsed["metrics"], parsed["version"]

    def mod(key):
        val = env.get(key) or m.get(key) or "X"
        base_key = ENV_METRICS.get(key)
        return m[base_key] if val == "X" and base_key else val

    mav, mac, mpr, mui, ms = mod("MAV"), mod("MAC"), mod("MPR"), mod("MUI"), mod("MS")
    mc, mi, ma = mod("MC"), mod("MI"), mod("MA")
    cr, ir, ar = (_W_REQ[mod(k)] for k in ("CR", "IR", "AR"))
    changed = ms == "C"
    miss = min(1 - (1 - cr * _W_CIA[mc]) * (1 - ir * _W_CIA[mi]) * (1 - ar * _W_CIA[ma]), 0.915)
    if changed:
        if ver == "3.0":
            impact = 7.52 * (miss - 0.029) - 3.25 * (miss - 0.02) ** 15
        else:
            impact = 7.52 * (miss - 0.029) - 3.25 * (miss * 0.9731 - 0.02) ** 13
    else:
        impact = 6.42 * miss
    pr = (_W_PR_C if changed else _W_PR_U)[mpr]
    exploitability = 8.22 * _W_AV[mav] * _W_AC[mac] * pr * _W_UI[mui]
    if impact <= 0:
        return 0.0
    temporal = _W_E[m.get("E", "X")] * _W_RL[m.get("RL", "X")] * _W_RC[m.get("RC", "X")]
    if changed:
        inner = _roundup(min(1.08 * (impact + exploitability), 10), ver)
    else:
        inner = _roundup(min(impact + exploitability, 10), ver)
    return _roundup(inner * temporal, ver)


def severity(score: "float | None") -> "str | None":
    """Qualitative severity rating (CVSS 3.x/4.0 scale)."""
    if score is None:
        return None
    if score == 0:
        return "none"
    if score < 4.0:
        return "low"
    if score < 7.0:
        return "medium"
    if score < 9.0:
        return "high"
    return "critical"


def check_base(vector, claimed) -> "tuple[dict | None, bool]":
    """(parsed vector, mismatch) — mismatch is True when the vector's computed 3.x base score
    differs from the claimed score by more than 0.1. Never True for a version we can't score."""
    parsed = parse_vector(vector)
    computed = base_score(parsed)
    if computed is None or claimed is None:
        return parsed, False
    try:
        return parsed, abs(computed - float(claimed)) > 0.1
    except (TypeError, ValueError):
        return parsed, False


# ---------------------------------------------------------------------------
# Environmental derivation rules
# ---------------------------------------------------------------------------

ENTRY_ACTORS = {"anonymous_web", "authenticated_web", "admin_web", "operator_cli", "background_job"}
_NO_ENV_STATES = {"not_affected", "false_positive", "resolved"}
_QUOTE_MIN_CHARS = 12

# Lowering-direction rank per metric: a higher rank is less severe. Used to tell whether a
# derived metric lowers the score (which a heuristic trace may only do with a label).
_LESS_SEVERE = {
    "AV": "NALP", "PR": "NLH",
}

# entry_actor -> [(metric, value, reason)]. Applied only where the value differs from base.
# - anonymous_web: an unauthenticated route reaches the sink -> network, no privileges.
# - authenticated_web: a logged-in user is needed -> low privileges.
# - admin_web: an admin session is needed -> high privileges.
# - operator_cli: only a local operator can drive it -> local vector. Privileges are left
#   alone: whether the operator is privileged is the threat model's call.
# - background_job: the job's input is untrusted and its origin unknown -> no change.
_ACTOR_RULES = {
    "anonymous_web": [("MAV", "N", "reached from an unauthenticated web entry point"),
                      ("MPR", "N", "reached from an unauthenticated web entry point")],
    "authenticated_web": [("MPR", "L", "reached only from an authenticated web entry point")],
    "admin_web": [("MPR", "H", "reached only from an admin-only web entry point")],
    "operator_cli": [("MAV", "L", "reached only from a local operator CLI entry point")],
    "background_job": [],
}


def _norm(text: str) -> str:
    return re.sub(r"\s+", " ", (text or "")).strip().lower()


def validate_tm_metrics(entries, version: "str | None" = None) -> "str | None":
    """Shape check for triager-supplied threat-model metrics. Returns an error or None."""
    if not isinstance(entries, list):
        return "env_metrics must be a list"
    seen = set()
    for i, e in enumerate(entries):
        if not isinstance(e, dict):
            return f"env_metrics[{i}] must be an object"
        bad = set(e) - {"metric", "to", "reason", "quote"}
        if bad:
            return f"env_metrics[{i}] has unknown fields {sorted(bad)} — allowed: metric, to, reason, quote"
        metric, to = e.get("metric"), e.get("to")
        if metric not in ENV_METRICS:
            return f"env_metrics[{i}].metric {metric!r} must be one of {sorted(ENV_METRICS)}"
        if metric in seen:
            return f"env_metrics[{i}]: {metric} is set twice"
        seen.add(metric)
        if not isinstance(to, str) or len(to) != 1 or to not in _V3_VALUES[metric] or to == "X":
            return f"env_metrics[{i}].to {to!r} is not a valid {metric} value ({_V3_VALUES[metric].replace('X', '')})"
        if not (e.get("reason") or "").strip():
            return f"env_metrics[{i}] needs a reason"
        quote = (e.get("quote") or "").strip()
        if len(quote) < _QUOTE_MIN_CHARS:
            return f"env_metrics[{i}] needs a verbatim quote from the threat model (at least {_QUOTE_MIN_CHARS} characters)"
    return None


def environmental(vector, reachability: "dict | None", tm_metrics, threat_model: str) -> "dict | None":
    """The environmental re-score for one finding, or None when there is nothing to show.

    vector        the finding's base CVSS vector (the scanner's, or the lookup's)
    reachability  the finding's stored reachability (state, confidence, entry_actor)
    tm_metrics    the triager's threat-model metrics [{metric, to, reason, quote}]
    threat_model  the project's CURRENT threat model prose

    Returns {version, base_vector, base_score, base_severity, env_vector, score, severity,
    confidence, metrics:[{metric, from, to, source, reason, quote?}], dropped:[{metric, reason}]}.
    `confidence` is "heuristic" when any score-lowering metric came from a heuristic caller
    trace, else "evidence"."""
    parsed = parse_vector(vector)
    if not parsed or parsed["version"] not in ("3.0", "3.1"):
        return None
    reach = reachability or {}
    if reach.get("state") in _NO_ENV_STATES:
        return None
    base = parsed["metrics"]
    applied: dict = {}
    metrics: list = []
    dropped: list = []
    heuristic = False

    def current(metric):
        """The vector's value for a modifiable metric: its own modified value when it carries
        one (rare: scanner/NVD vectors are base-only), else the base metric's."""
        own = base.get(metric)
        if own and own != "X":
            return own
        base_key = ENV_METRICS[metric]
        return base[base_key] if base_key else "X"

    # Every metric the caller trace speaks to is claimed by it, including when its value equals
    # the vector's (an anonymous route on an AV:N/PR:N vector): the trace still wins, so a
    # threat-model entry on that metric is dropped rather than lowering an anonymously
    # reachable CVE.
    claimed: set = set()
    actor = reach.get("entry_actor")
    for metric, value, reason in _ACTOR_RULES.get(actor, []):
        claimed.add(metric)
        before = current(metric)
        if before == value:
            continue
        applied[metric] = value
        metrics.append({"metric": metric, "from": before, "to": value,
                        "source": "caller_trace", "reason": reason})
        order = _LESS_SEVERE.get(ENV_METRICS[metric])
        lowers = order and order.index(value) > order.index(before)
        if lowers and reach.get("confidence", "heuristic") == "heuristic":
            heuristic = True

    model = _norm(threat_model)
    for e in tm_metrics or []:
        if not isinstance(e, dict):
            continue
        metric, to = e.get("metric"), e.get("to")
        if metric not in ENV_METRICS or not isinstance(to, str) or to not in _V3_VALUES.get(metric, ""):
            continue
        if metric in claimed:
            dropped.append({"metric": metric, "reason": "the caller trace already sets this metric"})
            continue
        quote = _norm(e.get("quote") or "")
        if len(quote) < _QUOTE_MIN_CHARS or not model or quote not in model:
            dropped.append({"metric": metric, "reason": "its quote is not in the current threat model"})
            continue
        before = current(metric)
        if to == before:
            continue
        applied[metric] = to
        metrics.append({"metric": metric, "from": before, "to": to, "source": "threat_model",
                        "reason": (e.get("reason") or "").strip(), "quote": (e.get("quote") or "").strip()})

    if not metrics:
        return None
    b = base_score(parsed)
    s = environmental_score(parsed, applied)
    return {
        "version": parsed["version"],
        "base_vector": parsed["vector"],
        "base_score": b,
        "base_severity": severity(b),
        "env_vector": format_vector(parsed["version"], {**base, **applied}),
        "score": s,
        "severity": severity(s),
        "confidence": "heuristic" if heuristic else "evidence",
        "metrics": metrics,
        "dropped": dropped,
    }
