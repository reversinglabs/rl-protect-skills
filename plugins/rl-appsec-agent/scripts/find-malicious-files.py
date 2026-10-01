#!/usr/bin/env python3
"""
find-malicious-files.py — search a project tree for files matching malicious hashes

Reads an rl-protect JSON report or a remediation plan DB, extracts all hashes
from every malicious classification for the specified package, then walks the
project root comparing each file's hashes against that set. Preference order:
SHA-256 → SHA-512 → SHA-1 → MD5. The strongest available algorithm is used
for each classification.

Usage:
    python find-malicious-files.py --report <path> --package <purl> --root <path>
                                   [--skip <dir> ...] [--json] [--no-error-code]
    python find-malicious-files.py --plan <path> --package <purl> --root <path>
                                   [--skip <dir> ...] [--json] [--no-error-code]

Options:
    --report  <path>    Path to the rl-protect JSON report file.
                        Default: rl-protect.report.json
    --plan    <path>    Path to rl-protect.remediation-plan.db (alternative to --report).
    --package <purl>    Package PURL or name (substring match, required).
    --root    <path>    Project root directory to search. Default: current directory.
    --skip    <dir>     Directory name to skip (repeatable).
                        Default: .git, node_modules, .cache, dist, build
    --json              Output results as JSON instead of a formatted table.
    --no-error-code     Suppress exit code 1 when matches are found.

Exit codes:
    0   No matching files found.
    1   One or more matching files found.
    2   Report/plan file not found, invalid JSON/DB, or package not found.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sqlite3
import sys
from pathlib import Path

sys.stdout.reconfigure(encoding="utf-8", errors="replace")
sys.stderr.reconfigure(encoding="utf-8", errors="replace")

DEFAULT_SKIP = {
    ".git",
    # npm
    "node_modules",
    # Python
    ".venv", "venv", "env", "__pycache__",
    # Ruby (bundler project-local install)
    "vendor", ".bundle",
    # Generic output / cache
    ".cache", "dist", "build",
}

# Preference order: stronger algorithms first.
ALGO_PREFERENCE = ["sha256", "sha512", "sha1", "md5"]

# Maps normalised algo name → hashlib constructor name (they happen to match).
_HASHLIB_NAME = {"sha256": "sha256", "sha512": "sha512", "sha1": "sha1", "md5": "md5"}


def _normalise_algo(raw: str) -> "str | None":
    """Map any casing / punctuation variant to a canonical name, or None if unknown."""
    key = raw.lower().replace("-", "").replace("_", "")
    return key if key in _HASHLIB_NAME else None


def _extract_hashes(report: dict, package: str) -> "tuple[dict[str, tuple[str,str]], set[str]]":
    """
    Return:
      index   — {hexdigest: (algo, classification_result)} for every malicious hash,
                with one entry per classification using the strongest available algorithm.
      algos   — set of algorithm names actually present (drives what we compute per file).
    """
    index: dict[str, tuple[str, str]] = {}
    algos: set[str] = set()

    for pkg in report.get("analysis", {}).get("report", {}).get("packages", []):
        purl = pkg.get("purl", "")
        if package.lower() not in purl.lower():
            continue
        for c in (pkg.get("analysis", {}).get("classifications") or []):
            if c.get("status") not in ("Malicious", "Suspicious"):
                continue
            raw_hashes = c.get("hashes") or {}
            if isinstance(raw_hashes, list):
                raw_hashes = dict(raw_hashes)
            result = c.get("result", "unknown")

            # Collect all valid (algo, value) pairs for this classification.
            available: dict[str, str] = {}
            for raw_algo, value in raw_hashes.items():
                algo = _normalise_algo(raw_algo)
                if algo and value:
                    available[algo] = value.lower()
                    algos.add(algo)

            # Index using the strongest available algorithm.
            for preferred in ALGO_PREFERENCE:
                if preferred in available:
                    index[available[preferred]] = (preferred, result)
                    break

    return index, algos


def _extract_hashes_from_plan(plan_path: Path, package: str) -> "tuple[dict[str, tuple[str,str]], set[str]]":
    """
    Read classifications from the plan DB and extract malicious/suspicious hashes.

    Return:
      index   — {hexdigest: (algo, classification_result)}
      algos   — set of algorithm names present
    """
    index: dict[str, tuple[str, str]] = {}
    algos: set[str] = set()

    if not plan_path.exists():
        print(f"Error: plan file not found: {plan_path}", file=sys.stderr)
        sys.exit(2)

    try:
        conn = sqlite3.connect(str(plan_path))
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            "SELECT purl, classifications FROM packages "
            "WHERE purl=? OR purl LIKE ? ESCAPE '\\' OR instr(purl,?)>0",
            (package, package.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "?%", package),
        ).fetchall()
        conn.close()
    except sqlite3.Error as exc:
        print(f"Error: cannot read plan DB: {exc}", file=sys.stderr)
        sys.exit(2)

    for row in rows:
        purl = row["purl"]
        if package.lower() not in purl.lower():
            continue
        classifications = json.loads(row["classifications"] or "[]")
        for c in classifications:
            raw_hashes = c.get("hashes") or {}
            if isinstance(raw_hashes, list):
                raw_hashes = dict(raw_hashes)
            result = c.get("result", "unknown")

            available: dict[str, str] = {}
            for raw_algo, value in raw_hashes.items():
                algo = _normalise_algo(raw_algo)
                if algo and value:
                    available[algo] = value.lower()
                    algos.add(algo)

            for preferred in ALGO_PREFERENCE:
                if preferred in available:
                    index[available[preferred]] = (preferred, result)
                    break

    return index, algos


def _hash_file(path: Path, algos: "set[str]") -> "dict[str, str]":
    """Compute all requested hashes for a file in a single read pass."""
    hashers = {algo: hashlib.new(_HASHLIB_NAME[algo]) for algo in algos if algo in _HASHLIB_NAME}
    try:
        with open(path, "rb") as fh:
            for chunk in iter(lambda: fh.read(65536), b""):
                for h in hashers.values():
                    h.update(chunk)
        return {algo: h.hexdigest() for algo, h in hashers.items()}
    except OSError:
        return {}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--report", default=None, metavar="PATH")
    parser.add_argument("--plan", default=None, metavar="PATH")
    parser.add_argument("--package", required=True, metavar="PURL")
    parser.add_argument("--root", default=".", metavar="PATH")
    parser.add_argument("--skip", action="append", default=[], metavar="DIR")
    parser.add_argument("--json", action="store_true", dest="json_out")
    parser.add_argument("--no-error-code", action="store_true", dest="no_error_code")
    args = parser.parse_args()

    if args.plan:
        index, algos = _extract_hashes_from_plan(Path(args.plan), args.package)
    else:
        report_file = args.report or "rl-protect.report.json"
        report_path = Path(report_file)
        if not report_path.exists():
            print(f"Error: report file not found: {report_path}", file=sys.stderr)
            sys.exit(2)
        try:
            report = json.loads(report_path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError) as exc:
            print(f"Error: {exc}", file=sys.stderr)
            sys.exit(2)
        index, algos = _extract_hashes(report, args.package)

    if not index:
        print(f"No malicious hashes found for package matching '{args.package}'.",
              file=sys.stderr)
        sys.exit(0)

    skip = DEFAULT_SKIP | set(args.skip)
    root = Path(args.root).resolve()
    matches: list[dict] = []

    for dirpath, dirnames, filenames in _walk(root):
        dirnames[:] = [d for d in dirnames if d not in skip]
        for fname in filenames:
            fpath = Path(dirpath) / fname
            file_hashes = _hash_file(fpath, algos)
            for algo in ALGO_PREFERENCE:
                value = file_hashes.get(algo)
                if value and value in index:
                    matched_algo, classification = index[value]
                    matches.append({
                        "path": str(fpath),
                        "algorithm": matched_algo,
                        "hash": value,
                        "classification": classification,
                    })
                    break  # one match per file is enough

    if args.json_out:
        print(json.dumps({
            "package": args.package,
            "malicious_hashes": len(index),
            "algorithms": sorted(algos),
            "matches": matches,
        }, indent=2))
    else:
        print(f"Malicious hashes for '{args.package}': {len(index)}  "
              f"(algorithms: {', '.join(sorted(algos))})")
        if matches:
            print(f"\n{'FILE':<60}  {'SHA256':<64}  CLASSIFICATION")
            print("-" * 140)
            for m in matches:
                try:
                    rel = str(Path(m["path"]).relative_to(root))
                except ValueError:
                    rel = m["path"]
                sha256 = m["hash"] if m["algorithm"] == "sha256" else f"({m['algorithm']}: {m['hash']})"
                print(f"{rel:<60}  {sha256:<64}  {m['classification']}")
        else:
            print("No matching files found in project tree.")

    sys.exit(1 if matches and not args.no_error_code else 0)


def _walk(root: Path):
    import os
    for dirpath, dirnames, filenames in os.walk(root):
        yield dirpath, dirnames, filenames


if __name__ == "__main__":
    main()
