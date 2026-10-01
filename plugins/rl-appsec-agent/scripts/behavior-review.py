"""Behavior review tiers for candidate-version upgrades.

Every behavior indicator a candidate version adds is placed in one of three tiers, keyed on the
OSS prevalence statistics vendored in ``data/rl-oss-metadata/behavior-prevalence.json`` (refreshed by
``npm run import:behaviors``):

* ``review`` - the ecosystem flags the behavior as malicious, anomalous or important; a human
  decides, no override.
* ``benign`` - common in the ecosystem, outside the sensitive categories, and not on the
  always-judge list; applied automatically and listed in the record.
* ``judge`` - everything else (uncommon, sensitive-category commons, no data for the ecosystem,
  unknown ids, the always-judge list); the candidate triager judges it as ``expected`` or
  ``review`` and the verdict is recorded on the candidate card under ``behavior_review``.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
from urllib.parse import unquote

DATA_FILE = Path(os.environ.get("RL_BEHAVIOR_PREVALENCE") or (Path(__file__).resolve().parent.parent / "data" / "rl-oss-metadata" / "behavior-prevalence.json"))
ECOSYSTEMS = ("npm", "pypi", "gem", "nuget")
REVIEW_LABELS = frozenset({"malicious", "anomalous", "important"})
SENSITIVE_CATEGORIES = frozenset({"steal", "evasion", "stealth", "autostart", "disable", "exploit", "payload", "monitor"})
ALWAYS_JUDGE = frozenset({"BH15332", "BH15182"})
VERDICTS = ("expected", "review")
TIERS = ("review", "benign", "judge")

_cache: dict = {}


def load_prevalence(path: "Path | str | None" = None) -> dict:
    key = str(path or DATA_FILE)
    data = _cache.get(key)
    if data is None:
        try:
            with open(key, encoding="utf-8") as handle:
                data = json.load(handle)
        except (OSError, ValueError):
            data = {}
        if not isinstance(data, dict):
            data = {}
        _cache[key] = data
    return data


def ecosystem_of(purl: str) -> str:
    body = str(purl or "")
    if body.startswith("pkg:"):
        body = body[4:]
    kind = body.split("/", 1)[0].strip().lower()
    return kind if kind in ECOSYSTEMS else ""


def _percent(value) -> str:
    try:
        number = float(value)
    except (TypeError, ValueError):
        return "0%"
    return ("%.2f" % number).rstrip("0").rstrip(".") + "%"


def classify(purl: str, indicator_id: str, prevalence: "dict | None" = None) -> dict:
    data = prevalence if prevalence is not None else load_prevalence()
    ecosystem = ecosystem_of(purl)
    record = ((data.get("behaviors") or {}).get(indicator_id)) or {}
    stats = ((record.get("ecosystems") or {}).get(ecosystem)) if ecosystem else None
    labels = list((stats or {}).get("prevalence") or [])
    category = str(record.get("category") or "")
    out = {
        "id": indicator_id,
        "label": str(record.get("label") or ""),
        "category": category,
        "frequency": (stats or {}).get("frequency"),
        "top": list((stats or {}).get("top") or []),
        "prevalence": labels,
        "maliciousness": record.get("maliciousness"),
        "ecosystem": ecosystem,
    }
    flagged = sorted(REVIEW_LABELS.intersection(labels))
    if flagged:
        out.update(tier="review", reason="flagged %s on %s" % (" and ".join(flagged), ecosystem))
        return out
    if not record:
        out.update(tier="judge", reason="behavior id unknown to the catalogue")
        return out
    if not ecosystem:
        out.update(tier="judge", reason="no prevalence data for this package ecosystem")
        return out
    if not stats:
        out.update(tier="judge", reason="never seen on %s" % ecosystem)
        return out
    if indicator_id in ALWAYS_JUDGE:
        out.update(tier="judge", reason="always judged (obfuscation)")
        return out
    if "common" not in labels:
        out.update(tier="judge", reason="uncommon on %s (%s of packages)" % (ecosystem, _percent(stats.get("frequency"))))
        return out
    if category in SENSITIVE_CATEGORIES:
        out.update(tier="judge", reason="sensitive category %s, common on %s (%s of packages)" % (category, ecosystem, _percent(stats.get("frequency"))))
        return out
    top = out["top"]
    top_thousand = top[1] if len(top) > 1 else 0
    out.update(tier="benign", reason="common on %s (%s of packages, %s of the top 1,000)" % (ecosystem, _percent(stats.get("frequency")), top_thousand))
    return out


def classify_added(purl: str, added: "list | None", judged: "dict | None" = None, prevalence: "dict | None" = None) -> list:
    out = []
    verdicts = judged if isinstance(judged, dict) else {}
    for entry in added or []:
        if isinstance(entry, dict):
            indicator_id = str(entry.get("id") or "")
            description = str(entry.get("description") or "")
        else:
            indicator_id = str(entry or "")
            description = ""
        if not indicator_id:
            continue
        item = classify(purl, indicator_id, prevalence)
        if description and not item["label"]:
            item["label"] = description
        item["description"] = description or item["label"]
        verdict = verdicts.get(indicator_id) if isinstance(verdicts.get(indicator_id), dict) else None
        if item["tier"] == "judge" and verdict and verdict.get("verdict") in VERDICTS:
            item["tier"] = "benign" if verdict["verdict"] == "expected" else "review"
            item["reason"] = str(verdict.get("reason") or "") or ("judged %s by the candidate triager" % verdict["verdict"])
            item["judged"] = verdict["verdict"]
        out.append(item)
    return out


def review_summary(behaviors: list) -> str:
    flagged = [item for item in behaviors if item.get("tier") == "review"]
    if not flagged:
        return ""
    names = "; ".join(item.get("description") or item.get("label") or item.get("id") or "" for item in flagged)
    return "%d behavior%s to review: %s" % (len(flagged), "" if len(flagged) == 1 else "s", names)


def judge_summary(behaviors: list) -> str:
    pending = [item for item in behaviors if item.get("tier") == "judge"]
    if not pending:
        return ""
    return "%d behavior%s to check" % (len(pending), "" if len(pending) == 1 else "s")


def display_name(purl: str) -> str:
    body = str(purl or "")
    if body.startswith("pkg:"):
        body = body[4:]
    body = body.split("/", 1)[1] if "/" in body else body
    name = body.rsplit("@", 1)[0] if "@" in body else body
    return unquote(name.split("?")[0])
