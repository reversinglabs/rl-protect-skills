#!/usr/bin/env python3
"""
Look up Spectra Assure policy details from the local rl-scanner-metadata catalogue.

Usage:
  lookup-policy.py<POLICY_ID>              look up one policy (e.g. SQ31101, TH15101)
  lookup-policy.py--search <keyword>       search labels and descriptions across all policies
  lookup-policy.py--category <name>        list all policies in a category
  lookup-policy.py--list                   list all categories with policy counts
  lookup-policy.py--ranges [CATEGORY]      list code ranges from catalogue (all or one category)
  lookup-policy.py[command] --json         output as JSON instead of formatted text

Exit codes: 0 success, 1 not found / no results, 2 file error
"""

import argparse
import json
import os
import sys
from collections import Counter

DATA_DIR = os.path.join(os.path.dirname(__file__), "..", "data", "rl-scanner-metadata")


STATUS_ICON = {
    "pass":    "✅",
    "warning": "⚠️",
    "fail":    "❌",
}

OUTCOME_LABEL = {
    "fail":    "❌ FAIL",
    "warning": "⚠️ WARNING",
    "pass":    "✅ PASS",
}

SEVERITY_ICON = {
    "critical": "🔴",
    "high":     "🟠",
    "medium":   "🟡",
    "low":      "🟢",
}

# Box dimensions for single-policy view
LC = 12        # left (label) column display width
RC = 54        # right (value) column display width
BOX_W = LC + RC + 1   # inner box width (between outer │ chars)
CONTENT_W = BOX_W - 2  # usable width in single-col rows


# ---------------------------------------------------------------------------
# Display-width helpers (ported from summarize.py)
# ---------------------------------------------------------------------------

_DOUBLE_WIDTH_RANGES = [
    (0x1100,  0x115F),
    (0x2600,  0x27BF),
    (0x2E80,  0x303E),
    (0x3041,  0x33BF),
    (0x3400,  0x9FFF),
    (0xA000,  0xA4CF),
    (0xAC00,  0xD7AF),
    (0xF900,  0xFAFF),
    (0xFE10,  0xFE1F),
    (0xFE30,  0xFE4F),
    (0xFF01,  0xFF60),
    (0xFFE0,  0xFFE6),
    (0x1B000, 0x1B0FF),
    (0x1F004, 0x1F004),
    (0x1F0CF, 0x1F0CF),
    (0x1F200, 0x1F2FF),
    (0x1F300, 0x1F9FF),
    (0x1FA00, 0x1FAFF),
    (0x20000, 0x2EBEF),
    (0x2F800, 0x2FA1F),
]
_VS16 = 0xFE0F


def char_width(c):
    cp = ord(c)
    if cp == _VS16:
        return 0
    for lo, hi in _DOUBLE_WIDTH_RANGES:
        if lo <= cp <= hi:
            return 2
    return 1


def dw(s):
    return sum(char_width(c) for c in s)


def rpad(s, width):
    return s + " " * max(0, width - dw(s))


def wrap(text, width):
    if not text or width <= 0:
        return []
    if dw(text) <= width:
        return [text]
    words = text.split(" ")
    lines = []
    current = ""
    for word in words:
        candidate = (current + " " + word) if current else word
        if dw(candidate) <= width:
            current = candidate
        else:
            if current:
                lines.append(current)
            current = word
    if current:
        lines.append(current)
    return lines or [text]


# ---------------------------------------------------------------------------
# Generic box-drawing table
# ---------------------------------------------------------------------------

def render_table(rows, headers):
    """Render rows as a Unicode box-drawing table with auto-sized columns."""
    col_widths = [dw(h) for h in headers]
    for row in rows:
        for i, cell in enumerate(row):
            col_widths[i] = max(col_widths[i], dw(str(cell)))

    def row_line(cells):
        return "│" + "│".join(
            f" {rpad(str(c), col_widths[i])} " for i, c in enumerate(cells)
        ) + "│"

    top    = "┌" + "┬".join("─" * (w + 2) for w in col_widths) + "┐"
    mid    = "├" + "┼".join("─" * (w + 2) for w in col_widths) + "┤"
    bottom = "└" + "┴".join("─" * (w + 2) for w in col_widths) + "┘"

    lines = [top, row_line(headers), mid]
    for row in rows:
        lines.append(row_line(row))
    lines.append(bottom)
    return lines


# ---------------------------------------------------------------------------
# Catalogue loading
# ---------------------------------------------------------------------------

def load_catalogue():
    path = os.path.join(DATA_DIR, "catalogue.json")
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, json.JSONDecodeError) as e:
        print(f"Error loading catalogue.json: {e}", file=sys.stderr)
        sys.exit(2)


def load_ranges() -> "dict[str, list[dict]]":
    """Return {category: [{label, prefix, first, last}, ...]} from catalogue.json enumeration."""
    catalogue = load_catalogue()
    result: "dict[str, list[dict]]" = {}
    for issue in catalogue["ui-display"]["issues"]:
        cat = issue["category"]
        enum = issue.get("enumeration", {})
        prefix = enum.get("prefix", "")
        if not prefix:
            continue
        ranges = [
            {
                "label":  r.get("id-label"),
                "prefix": prefix,
                "first":  r["id-first"],
                "last":   r["id-last"],
            }
            for r in enum.get("ranges", [])
        ]
        if ranges:
            result[cat] = ranges
    return result


def find_range_for_code(code: str) -> "dict | None":
    """Return range info if code falls within a catalogue range, else None.

    Returns: {category, label (may be None), prefix, first, last}
    """
    i = 0
    while i < len(code) and code[i].isalpha():
        i += 1
    if i == 0 or i >= len(code):
        return None
    prefix = code[:i]
    try:
        num = int(code[i:])
    except ValueError:
        return None
    for cat, cat_ranges in load_ranges().items():
        for r in cat_ranges:
            if r["prefix"] == prefix and r["first"] <= num <= r["last"]:
                return {"category": cat, "label": r["label"], "prefix": prefix, "first": r["first"], "last": r["last"]}
    return None


def load_all_policies():
    catalogue = load_catalogue()
    policies = {}
    for issue in catalogue["ui-display"]["issues"]:
        category = issue["category"]
        for fname in issue["policies"]:
            path = os.path.join(DATA_DIR, fname)
            try:
                with open(path, encoding="utf-8") as f:
                    data = json.load(f)
            except (OSError, json.JSONDecodeError) as e:
                print(f"Error loading {fname}: {e}", file=sys.stderr)
                sys.exit(2)
            for pid, pdata in data.items():
                policies[pid] = (category, pdata)
    return policies


# ---------------------------------------------------------------------------
# Localization helpers
# ---------------------------------------------------------------------------

def get_en_label(localization_list):
    for loc in localization_list:
        if loc.get("language") == "en-US":
            return loc.get("label", "")
    return localization_list[0].get("label", "") if localization_list else ""


def get_en_policy(localization_list):
    for loc in localization_list:
        if loc.get("language") == "en-US":
            return loc
    return localization_list[0] if localization_list else {}


# ---------------------------------------------------------------------------
# Single-policy box rendering
# ---------------------------------------------------------------------------

def format_policy(pid, category, pdata):
    q          = pdata.get("quality") or {}
    assessment = pdata.get("assessment") or {}
    policy     = pdata.get("policy") or {}

    assessment_label = get_en_label(assessment.get("localization", []))
    pol_loc          = get_en_policy(policy.get("localization", []))
    pol_label        = pol_loc.get("label", "")
    pol_desc         = pol_loc.get("description", "")
    steps            = pol_loc.get("steps", [])

    status     = assessment.get("status", "—")
    severity   = q.get("severity", "—")
    safe_level = q.get("rl-level")
    effort     = q.get("effort", "—")
    priority   = q.get("priority")

    status_icon    = STATUS_ICON.get(status, "📄")
    severity_icon  = SEVERITY_ICON.get(severity, "")
    severity_str   = f"{severity_icon} {severity.capitalize()}".strip() if severity_icon else severity.capitalize()
    safe_level_str = str(safe_level) if safe_level is not None else "—"

    def meta(label, value):
        return f"│ {rpad(label, LC - 1)}│ {rpad(value, RC - 1)}│"

    def single(text):
        return f"│ {rpad(text, CONTENT_W)} │"

    def hsep_two():
        return f"├{'─' * LC}┴{'─' * RC}┤"

    def hsep_one():
        return f"├{'─' * BOX_W}┤"

    out = []
    outcome_str  = OUTCOME_LABEL.get(status, "📄 INFORMATIONAL")
    priority_str = f"{'🔴' if priority == 0 else '🟢'} P{priority}" if priority is not None else "—"

    def hsep_vert():
        return f"├{'─' * LC}┼{'─' * RC}┤"

    out.append(f"┌{'─' * BOX_W}┐")
    risk_label = f"RISK: {assessment_label}" if assessment_label else "RISK: No associated risk"
    out.append(meta(f"{status_icon} {pid}".strip(), risk_label))
    out.append(hsep_vert())
    out.append(meta("Category",   category))
    out.append(meta("Priority",   priority_str))
    out.append(meta("Outcome",    outcome_str))
    out.append(meta("Severity",   severity_str))
    out.append(meta("SAFE Level", safe_level_str))
    out.append(meta("Effort",     effort.capitalize() if effort != "—" else effort))

    if pol_label or pol_desc:
        out.append(hsep_two())
        if pol_label:
            for line in wrap(pol_label, CONTENT_W):
                out.append(single(line))
        if pol_desc:
            if pol_label:
                out.append(single(""))
            for line in wrap(pol_desc, CONTENT_W):
                out.append(single(line))

    if steps:
        out.append(hsep_one())
        out.append(single("Remediation steps:"))
        out.append(single("─" * dw("Remediation steps:")))
        for n, step in enumerate(steps, 1):
            step_content = step.get("content", "")
            prefix       = f"  {n}. "
            prefix_w     = dw(prefix)
            wrap_w       = max(1, CONTENT_W - prefix_w)
            first = True
            for line in wrap(step_content, wrap_w) or [step_content]:
                if first:
                    out.append(single(prefix + line))
                    first = False
                else:
                    out.append(single(" " * prefix_w + line))

    out.append(f"└{'─' * BOX_W}┘")
    return "\n".join(out)


# ---------------------------------------------------------------------------
# JSON serialisation
# ---------------------------------------------------------------------------

def policy_to_dict(pid, category, pdata):
    q          = pdata.get("quality") or {}
    assessment = pdata.get("assessment") or {}
    policy     = pdata.get("policy") or {}
    pol_loc    = get_en_policy(policy.get("localization", []))
    return {
        "id":               pid,
        "category":         category,
        "severity":         q.get("severity"),
        "blocker":          q.get("blocker"),
        "safe_level":       q.get("rl-level"),
        "effort":           q.get("effort"),
        "status":           assessment.get("status"),
        "assessment_label": get_en_label(assessment.get("localization", [])),
        "label":            pol_loc.get("label", ""),
        "description":      pol_loc.get("description", ""),
        "steps":            pol_loc.get("steps", []),
        "range":            find_range_for_code(pid),
    }


# ---------------------------------------------------------------------------
# Table row helpers
# ---------------------------------------------------------------------------

def policy_table_row(pid, category, pdata, include_category=False):
    q          = pdata.get("quality") or {}
    assessment = pdata.get("assessment") or {}
    label      = get_en_label(assessment.get("localization", []))
    severity   = q.get("severity", "—")
    blocker    = q.get("blocker", "—")
    sev_icon   = SEVERITY_ICON.get(severity, "")
    sev_str    = f"{sev_icon} {severity}".strip() if sev_icon else severity
    blk_str    = "❌" if blocker == "fail" else "·"
    if include_category:
        return (pid, category, sev_str, blk_str, label)
    return (pid, sev_str, blk_str, label)


# ---------------------------------------------------------------------------
# Commands
# ---------------------------------------------------------------------------

def cmd_ranges(args):
    cat_filter = args.ranges.lower() if args.ranges else None
    all_ranges = load_ranges()

    if cat_filter:
        if cat_filter not in all_ranges:
            available = ", ".join(sorted(all_ranges.keys()))
            print(f"Category '{cat_filter}' not found. Available: {available}", file=sys.stderr)
            sys.exit(1)
        to_show = {cat_filter: all_ranges[cat_filter]}
    else:
        to_show = all_ranges

    if args.json:
        out = []
        for cat, ranges in to_show.items():
            for r in ranges:
                out.append({"category": cat, "label": r["label"], "prefix": r["prefix"],
                            "first": r["first"], "last": r["last"]})
        print(json.dumps(out, indent=2))
        return

    catalogue = load_catalogue()
    cat_labels = {
        issue["category"]: get_en_label(issue.get("localization", []))
        for issue in catalogue["ui-display"]["issues"]
    }
    rows = []
    for cat, ranges in to_show.items():
        desc = cat_labels.get(cat, "")
        for r in ranges:
            rows.append((cat, r["label"] or "—", r["prefix"], str(r["first"]), str(r["last"]), desc))
    for line in render_table(rows, ("Category", "Sub-range", "Prefix", "First", "Last", "Description")):
        print(line)


def cmd_lookup(args):
    policies = load_all_policies()
    pid = args.policy_id.upper()
    if pid not in policies:
        print(f"Policy ID not found: {pid}", file=sys.stderr)
        sys.exit(1)
    category, pdata = policies[pid]
    if args.json:
        print(json.dumps(policy_to_dict(pid, category, pdata), indent=2))
    else:
        print(format_policy(pid, category, pdata))


def cmd_search(args):
    keyword  = args.search.lower()
    policies = load_all_policies()
    results  = []
    for pid, (category, pdata) in policies.items():
        assessment = pdata.get("assessment") or {}
        policy     = pdata.get("policy") or {}
        pol_loc    = get_en_policy(policy.get("localization", []))
        text = " ".join([
            get_en_label(assessment.get("localization", [])),
            pol_loc.get("label", ""),
            pol_loc.get("description", ""),
        ]).lower()
        if keyword in text:
            results.append((pid, category, pdata))

    if not results:
        print(f"No policies found matching: {args.search}", file=sys.stderr)
        sys.exit(1)

    if args.json:
        print(json.dumps([policy_to_dict(p, c, d) for p, c, d in results], indent=2))
        return

    n = len(results)
    print(f"  {n} polic{'y' if n == 1 else 'ies'} matching '{args.search}'\n")
    rows = [policy_table_row(p, c, d, include_category=True) for p, c, d in results]
    for line in render_table(rows, ("Policy", "Category", "Severity", "Blocker", "Description")):
        print(line)


def cmd_category(args):
    cat_filter = args.category.lower()
    policies   = load_all_policies()
    results    = [(pid, pdata) for pid, (cat, pdata) in policies.items() if cat.lower() == cat_filter]

    if not results:
        all_cats = sorted({cat for _, (cat, _) in policies.items()})
        print(f"Category '{args.category}' not found. Available: {', '.join(all_cats)}", file=sys.stderr)
        sys.exit(1)

    results.sort(key=lambda x: x[0])

    if args.json:
        print(json.dumps([policy_to_dict(pid, cat_filter, pd) for pid, pd in results], indent=2))
        return

    n = len(results)
    print(f"  {cat_filter}  —  {n} polic{'y' if n == 1 else 'ies'}\n")
    rows = [policy_table_row(pid, cat_filter, pdata) for pid, pdata in results]
    for line in render_table(rows, ("Policy", "Severity", "Blocker", "Description")):
        print(line)


def cmd_list(args):
    policies  = load_all_policies()
    counts    = Counter(cat for _, (cat, _) in policies.items())
    catalogue = load_catalogue()
    ordered   = [issue["category"] for issue in catalogue["ui-display"]["issues"]]

    if args.json:
        out = [
            {
                "category": cat,
                "count":    counts.get(cat, 0),
                "label":    get_en_label(
                    next((i["localization"] for i in catalogue["ui-display"]["issues"] if i["category"] == cat), [])
                ),
            }
            for cat in ordered if cat in counts
        ]
        print(json.dumps(out, indent=2))
        return

    rows = []
    for cat in ordered:
        if cat not in counts:
            continue
        label = ""
        for issue in catalogue["ui-display"]["issues"]:
            if issue["category"] == cat:
                label = get_en_label(issue.get("localization", []))
                break
        rows.append((cat, str(counts[cat]), label))
    for line in render_table(rows, ("Category", "Policies", "Description")):
        print(line)


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main():
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

    parser = argparse.ArgumentParser(
        description="Look up Spectra Assure policy details from the local catalogue.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("policy_id", nargs="?", help="Policy ID to look up (e.g. SQ31101)")
    parser.add_argument("--search",   metavar="KEYWORD",   help="Search policy labels and descriptions")
    parser.add_argument("--category", metavar="NAME",      help="List all policies in a category")
    parser.add_argument("--list",     action="store_true", help="List all categories with policy counts")
    parser.add_argument("--ranges",   nargs="?", const="", default=None, metavar="CATEGORY",
                        help="List code ranges from catalogue (optionally filter by category)")
    parser.add_argument("--json",     action="store_true", help="Output as JSON")

    args = parser.parse_args()

    if args.list:
        cmd_list(args)
    elif args.ranges is not None:
        cmd_ranges(args)
    elif args.search:
        cmd_search(args)
    elif args.category:
        cmd_category(args)
    elif args.policy_id:
        cmd_lookup(args)
    else:
        parser.print_help()
        sys.exit(1)


if __name__ == "__main__":
    main()
