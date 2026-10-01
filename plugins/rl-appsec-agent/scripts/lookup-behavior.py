#!/usr/bin/env python3
"""
Look up a behavior indicator's OSS prevalence and its upgrade-review tier from the vendored
rl-oss-metadata statistics (data/rl-oss-metadata/behavior-prevalence.json).

Usage:
  lookup-behavior.py BH13529 [BH13852 ...]          one or more indicator ids
  lookup-behavior.py BH13529 --purl pkg:npm/x@1.0   tier for that package's ecosystem
  lookup-behavior.py BH13529 --ecosystem pypi       tier for an ecosystem (npm, pypi, gem, nuget)
  lookup-behavior.py --search keystroke             search behavior labels
  lookup-behavior.py --sources                      when and from what the data was imported
  lookup-behavior.py [command] --json               output as JSON instead of formatted text

Exit codes: 0 success, 1 not found / no results, 2 data file error
"""

import argparse
import importlib.util
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))


def _module():
    spec = importlib.util.spec_from_file_location("behavior_review", os.path.join(HERE, "behavior-review.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _percent(value):
    if value is None:
        return "-"
    return ("%.2f" % float(value)).rstrip("0").rstrip(".") + "%"


def _record(review, data, indicator, ecosystem, purl):
    behavior = (data.get("behaviors") or {}).get(indicator)
    tier = review.classify(purl or ("pkg:%s/x@0" % ecosystem if ecosystem else ""), indicator, data)
    out = {"id": indicator, "found": behavior is not None}
    if behavior is not None:
        out.update(category=behavior.get("category") or "", label=behavior.get("label") or "",
                   maliciousness=behavior.get("maliciousness"), ecosystems=behavior.get("ecosystems") or {})
    if ecosystem or purl:
        out["tier"] = {"ecosystem": tier["ecosystem"], "tier": tier["tier"], "reason": tier["reason"]}
    return out


def _print_record(record):
    print("%s  %s" % (record["id"], record.get("label") or "(not in the catalogue)"))
    if not record.get("found"):
        return
    print("  category: %s    maliciousness (all platforms): %s" % (record.get("category") or "-", _percent(record.get("maliciousness"))))
    for ecosystem, stats in sorted((record.get("ecosystems") or {}).items()):
        top = (list(stats.get("top") or []) + [0, 0, 0])[:3]
        print("  %-6s %7s of packages   top-100 %3d  top-1k %4d  top-10k %5d   %s" % (
            ecosystem, _percent(stats.get("frequency")), top[0], top[1], top[2], ", ".join(stats.get("prevalence") or []) or "-"))
    tier = record.get("tier")
    if tier:
        print("  tier on %s: %s - %s" % (tier["ecosystem"] or "(no ecosystem)", tier["tier"].upper(), tier["reason"]))


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("indicators", nargs="*", help="Behavior indicator ids (e.g. BH13529)")
    parser.add_argument("--purl", default=None, help="Classify for this package's ecosystem")
    parser.add_argument("--ecosystem", default=None, choices=("npm", "pypi", "gem", "nuget"), help="Classify for this ecosystem")
    parser.add_argument("--search", metavar="KEYWORD", help="Search behavior labels")
    parser.add_argument("--sources", action="store_true", help="Print the import provenance")
    parser.add_argument("--json", action="store_true", help="Output as JSON")
    args = parser.parse_args()

    review = _module()
    data = review.load_prevalence()
    if not data.get("behaviors"):
        print("Error: %s is missing or unreadable - run `npm run import:behaviors`" % review.DATA_FILE, file=sys.stderr)
        return 2

    if args.sources:
        sources = data.get("sources") or {}
        if args.json:
            print(json.dumps({"generated": data.get("generated"), "sources": sources}, indent=2))
        else:
            print("generated %s" % data.get("generated"))
            for name, source in sources.items():
                print("  %-9s %s" % (name, " ".join(str(source.get(key)) for key in ("file", "repository", "timestamp", "packages", "behaviors") if source.get(key) is not None)))
        return 0

    if args.search:
        needle = args.search.lower()
        hits = [(indicator, behavior) for indicator, behavior in sorted((data.get("behaviors") or {}).items())
                if needle in (behavior.get("label") or "").lower()]
        if args.json:
            print(json.dumps([{"id": indicator, "category": behavior.get("category") or "", "label": behavior.get("label") or ""} for indicator, behavior in hits], indent=2))
        else:
            for indicator, behavior in hits:
                print("%s  %-12s %s" % (indicator, behavior.get("category") or "-", behavior.get("label") or ""))
        return 0 if hits else 1

    if not args.indicators:
        parser.print_usage()
        return 1
    records = [_record(review, data, indicator.upper(), args.ecosystem, args.purl) for indicator in args.indicators]
    if args.json:
        print(json.dumps(records if len(records) > 1 else records[0], indent=2))
    else:
        for record in records:
            _print_record(record)
    return 0 if all(record["found"] for record in records) else 1


if __name__ == "__main__":
    sys.exit(main())
