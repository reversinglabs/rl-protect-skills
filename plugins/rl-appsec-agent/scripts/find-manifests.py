#!/usr/bin/env python3
"""find-manifests.py — deterministic manifest/lock-file discovery for the appsec pipeline.

The assessor no longer has to *guess* which file to scan, and the remediator no longer has to
hand-roll the "which source manifest pairs with this lock, and how do I regenerate it" logic. Both
share this one script so the preference table has a single source of truth.

Why prefer lock files: a lock file pins every direct and transitive package to an **exact, already
resolved version**. rl-protect still needs ``--check-deps=transitive`` to walk the tree (``release``
alone returns roughly the direct deps — empirically verified on rl-protect 1.0.6.0 for both uv.lock and
pnpm-lock), but on a lock that walk is **cheap and exact**: the scanner reads the lock's pre-resolved,
pinned entries instead of re-resolving from the network. So for a lock target we recommend
``release,transitive`` by default (full production tree, affordably); for a source manifest the
transitive walk means slow network resolution, so it stays opt-in (``release`` only). Findings map to
the exact installed version, and scans are reproducible. When a supported lock file exists we prefer it
over the source manifest.

Two verbs:

  discover --project DIR
      Walk DIR (pruning vendor/build dirs) and print, per ecosystem-root, the single preferred scan
      target. A lock file wins over its source manifest. JSON array of:
        {ecosystem, root, scan_target, kind:"lock"|"manifest", source_manifest, lock_regen,
         recommended_scope, supersedes:[...]}
      recommended_scope is "release,transitive" for a lock (cheap+exact walk) and "release" for a
      source manifest (transitive is slow network resolution — opt-in).

  source-of --lock PATH
      The reverse map the remediator needs: given a lock file, print its paired source manifest and
      the command that regenerates the lock. JSON object:
        {ecosystem, lock, source_manifest, lock_regen}

Only files the scanner parses are eligible (npm package-lock.json / pnpm-lock.yaml / yarn.lock,
PyPI poetry.lock / uv.lock, gem Gemfile.lock, the source manifests; Maven and NuGet need
rl-protect 1.3.0). Files still in development (Pipfile, Bun) are intentionally ignored.

Pure stdlib, no plan DB — discovery runs *before* a plan exists.
"""
from __future__ import annotations

import argparse
import fnmatch
import json
import os
import re
import sys
from pathlib import Path

# ---------------------------------------------------------------------------
# The preference table — the single source of truth
# ---------------------------------------------------------------------------
# Per ecosystem, in priority order:
#   locks     : lock files to prefer (highest priority first); each carries its paired source
#               manifest + the command that regenerates it.
#   manifests : source manifests to fall back to when no lock is present (highest priority first).
#               An entry may be a glob (e.g. "*.gemspec").
# Only QA-released files appear here — files still in development are omitted on purpose.

ECOSYSTEMS: dict[str, dict] = {
    "pypi": {
        "locks": [
            {"file": "poetry.lock", "source": "pyproject.toml", "regen": "poetry lock"},
            {"file": "uv.lock", "source": "pyproject.toml", "regen": "uv lock"},
        ],
        "manifests": ["pyproject.toml", "setup.cfg", "requirements.txt", "*requirements*.txt"],
    },
    "npm": {
        "locks": [
            {"file": "package-lock.json", "source": "package.json",
             "regen": "npm install --package-lock-only"},
            {"file": "pnpm-lock.yaml", "source": "package.json",
             "regen": "pnpm install --lockfile-only"},
            {"file": "yarn.lock", "source": "package.json", "regen": None},
        ],
        "manifests": ["package.json"],
    },
    "gem": {
        "locks": [
            {"file": "Gemfile.lock", "source": "Gemfile", "regen": "bundle lock --update {name}"},
        ],
        "manifests": ["Gemfile", "*.gemspec"],
    },
    "maven": {"locks": [], "manifests": ["pom.xml"], "min_rl_protect": (1, 3, 0)},
    "nuget": {"locks": [], "manifests": ["packages.config"], "min_rl_protect": (1, 3, 0)},
}

# Lock filename -> (ecosystem, source manifest, regen command). Derived from ECOSYSTEMS so the two
# never drift; used by both verbs.
_LOCK_INDEX: dict[str, dict] = {
    lock["file"]: {"ecosystem": eco, "source": lock["source"], "regen": lock["regen"]}
    for eco, spec in ECOSYSTEMS.items()
    for lock in spec["locks"]
}

# Directories never worth walking into — installed deps, VCS metadata, build output, our own artifacts.
_PRUNE = {
    ".git", ".hg", ".svn", "node_modules", ".venv", "venv", "env", ".env",
    "__pycache__", ".rl-protect", ".tox", ".nox", "dist", "build", ".nx",
    "site-packages", ".mypy_cache", ".pytest_cache", ".ruff_cache", ".idea",
    ".gradle", "target", "vendor", ".bundle", "coverage", ".next", ".cache",
}


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

def _match(present: set[str], pattern: str) -> "str | None":
    """Return the (single, deterministic) present filename matching `pattern` (literal or glob)."""
    if pattern in present:
        return pattern
    if any(ch in pattern for ch in "*?["):
        hits = sorted(fnmatch.filter(present, pattern))
        return hits[0] if hits else None
    return None


def _choose(directory: Path, eco: str, present: set[str]) -> "dict | None":
    """Pick the preferred scan target for one ecosystem in one directory, or None if none present."""
    spec = ECOSYSTEMS[eco]
    superseded: list[str] = []

    # 1) A lock file wins outright.
    for lock in spec["locks"]:
        if lock["file"] in present:
            src = lock["source"] if lock["source"] in present else None
            # Everything else in this ecosystem-root is superseded by the lock.
            for other in spec["locks"]:
                if other["file"] != lock["file"] and other["file"] in present:
                    superseded.append(other["file"])
            for m in spec["manifests"]:
                hit = _match(present.difference(superseded), m)
                if hit:
                    superseded.append(hit)
            return {
                "ecosystem": eco,
                "root": str(directory),
                "scan_target": str(directory / lock["file"]),
                "kind": "lock",
                "source_manifest": str(directory / src) if src else None,
                "lock_regen": lock["regen"],
                "recommended_scope": "release,transitive",
                "supersedes": sorted(set(superseded)),
            }

    # 2) No lock — fall back to the highest-priority source manifest present.
    matched: list[str] = []
    for m in spec["manifests"]:
        hit = _match(present.difference(matched), m)
        if hit:
            matched.append(hit)
    if not matched:
        return None
    chosen, superseded = matched[0], matched[1:]
    return {
        "ecosystem": eco,
        "root": str(directory),
        "scan_target": str(directory / chosen),
        "kind": "manifest",
        "source_manifest": str(directory / chosen),
        "lock_regen": None,
        "recommended_scope": "release",
        "supersedes": sorted(set(superseded)),
    }


# ---------------------------------------------------------------------------
# discover
# ---------------------------------------------------------------------------

def _version_parts(value: object) -> "tuple[int, ...] | None":
    match = re.search(r"(\d+(?:\.\d+)+)", str(value or ""))
    return tuple(int(part) for part in match.group(1).split(".")) if match else None


def _offered(spec: dict, installed: "tuple[int, ...] | None") -> bool:
    minimum = spec.get("min_rl_protect")
    if not minimum:
        return True
    if installed is None:
        return False
    width = max(len(minimum), len(installed))
    return installed + (0,) * (width - len(installed)) >= tuple(minimum) + (0,) * (width - len(minimum))


def withheld_manifest(name: str, rl_protect_version: "str | None" = None) -> bool:
    installed = _version_parts(rl_protect_version)
    return any(not _offered(spec, installed) and any(fnmatch.fnmatch(name, m) for m in spec["manifests"])
               for spec in ECOSYSTEMS.values())


_MAVEN_MODULES = re.compile(r"<modules>(.*?)</modules>", re.S)
_MAVEN_MODULE = re.compile(r"<module>\s*([^<]{1,500}?)\s*</module>")
_MAVEN_FIXTURE_DIRS = (("src", "test", "resources"), ("src", "it"), ("archetype-resources",))


def _maven_fixture(pom: Path, project: Path) -> bool:
    parts = pom.parent.relative_to(project).parts
    return any(parts[i:i + len(seq)] == seq for seq in _MAVEN_FIXTURE_DIRS for i in range(len(parts)))


def _maven_module_poms(pom: Path) -> set[str]:
    text = re.sub(r"<!--.*?-->", "", _read(pom), flags=re.S)
    found: set[str] = set()
    for block in _MAVEN_MODULES.findall(text):
        for name in _MAVEN_MODULE.findall(block):
            target = pom.parent / name
            if target.suffix.lower() != ".xml":
                target = target / "pom.xml"
            found.add(os.path.normcase(os.path.abspath(target)))
    found.discard(os.path.normcase(os.path.abspath(pom)))
    return found


def _without_maven_modules(entries: list[dict], project: Path) -> list[dict]:
    kept = [e for e in entries if e["ecosystem"] != "maven" or not _maven_fixture(Path(e["scan_target"]), project)]
    poms = {os.path.normcase(os.path.abspath(e["scan_target"])): Path(e["scan_target"]) for e in kept if e["ecosystem"] == "maven"}
    modules = {key: _maven_module_poms(pom) & set(poms) for key, pom in poms.items()}
    listed = set().union(*modules.values()) if modules else set()
    reachable: set[str] = set()
    pending = [key for key in poms if key not in listed]
    while pending:
        for module in modules[pending.pop()] - reachable:
            reachable.add(module)
            pending.append(module)
    return [e for e in kept
            if e["ecosystem"] != "maven" or os.path.normcase(os.path.abspath(e["scan_target"])) not in reachable]


def discover(project: Path, rl_protect_version: "str | None" = None) -> list[dict]:
    """Walk `project` and return one preferred scan target per (ecosystem, directory)."""
    installed = _version_parts(rl_protect_version)
    ecosystems = [eco for eco, spec in ECOSYSTEMS.items() if _offered(spec, installed)]
    out: list[dict] = []
    for dirpath, dirnames, filenames in os.walk(project):
        # Prune vendor/build dirs in place, and keep the walk deterministic.
        dirnames[:] = sorted(d for d in dirnames if d not in _PRUNE and not d.startswith(".rl-protect"))
        present = set(filenames)
        here = Path(dirpath)
        for eco in ecosystems:
            entry = _choose(here, eco, present)
            if entry:
                # Artifact selection is PyPI-only, so npm/gem targets carry an explicit null rather
                # than an absent key -- the assessor can then tell "not applicable" from "not run".
                entry["recommended_target"] = detect_target(here) if eco == "pypi" else None
                out.append(entry)
    # Deterministic ordering: by root, then ecosystem.
    out.sort(key=lambda e: (e["root"], e["ecosystem"]))
    return _without_maven_modules(out, project)


# ---------------------------------------------------------------------------
# source-of (reverse map for the remediator)
# ---------------------------------------------------------------------------

YARN_CLASSIC_REGEN = "yarn install --ignore-scripts --non-interactive --modules-folder {tmp_dir}/yarn-modules"
YARN_BERRY_REGEN = "corepack yarn install --mode=update-lockfile"
_YARN_RC_FILES = (".yarnrc", ".yarnrc.yml")
_YARN_REPO_CODE_KEYS = ("yarnpath", "yarn-path", "plugins")


def yarn_lock_regen(lock_path: Path) -> dict:
    for folder in (lock_path.parent, *lock_path.parent.parents):
        for name in _YARN_RC_FILES:
            text = _read(folder / name).lower()
            if any(key in text for key in _YARN_REPO_CODE_KEYS):
                return {"regen": None, "flavour": None, "reason": f"{folder / name} makes yarn run code from the repository"}
    try:
        manager = str(json.loads(_read(lock_path.parent / "package.json") or "{}").get("packageManager") or "")
    except (ValueError, AttributeError):
        manager = ""
    head = _read(lock_path, 4_000)
    if "# yarn lockfile v1" in head:
        if manager.startswith("yarn@") and not manager.startswith("yarn@1."):
            return {"regen": None, "flavour": "classic", "reason": "package.json names a yarn other than 1.x as its packageManager"}
        return {"regen": YARN_CLASSIC_REGEN, "flavour": "classic", "reason": ""}
    if not re.search(r"^__metadata:", head, re.M):
        return {"regen": None, "flavour": None, "reason": f"{lock_path.name} is not a yarn lockfile"}
    if not re.match(r"^yarn@([2-9]|[1-9]\d)", manager):
        return {"regen": None, "flavour": "berry", "reason": "package.json names no yarn 2 or newer packageManager"}
    return {"regen": YARN_BERRY_REGEN, "flavour": "berry", "reason": ""}


def source_of(lock_path: Path) -> "dict | None":
    """Given a lock file, return its paired source manifest + regen command, or None if not a known
    lock filename."""
    info = _LOCK_INDEX.get(lock_path.name)
    if not info:
        return None
    src = lock_path.parent / info["source"]
    return {
        "ecosystem": info["ecosystem"],
        "lock": str(lock_path),
        "source_manifest": str(src) if src.exists() else None,
        "source_manifest_name": info["source"],
        "lock_regen": yarn_lock_regen(lock_path)["regen"] if lock_path.name == "yarn.lock" else info["regen"],
    }


# ---------------------------------------------------------------------------
# artifact target detection (PyPI only)
# ---------------------------------------------------------------------------

_ARCH_ALIASES = {
    "x86_64": "x86_64", "amd64": "x86_64", "x64": "x86_64",
    "aarch64": "arm64", "arm64": "arm64",
    "i686": "x86", "i386": "x86", "x86": "x86", "win32": "x86",
}
# Wheel platform-tag prefixes -> (os, libc). The manylinux/musllinux VERSION is intentionally unused.
_PLATFORM_LIBC = (("manylinux", "glibc"), ("musllinux", "musl"))


def _norm_arch(raw: str) -> "str | None":
    return _ARCH_ALIASES.get((raw or "").strip().lower())


def _read(path: Path, limit: int = 200_000) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="replace")[:limit]
    except OSError:
        return ""


def _floor_version(spec: str) -> "str | None":
    """Lowest Python a version constraint admits: '>=3.9,<4.0' -> 3.9, '^3.11' -> 3.11.

    Prefer an explicit lower-bound operator; only then fall back to the first version seen, so
    '<4.0,>=3.9' cannot be misread as 4.0."""
    if not spec:
        return None
    bounded = re.search(r"(?:>=|\^|~=|==)\s*(\d+\.\d+)", spec)
    if bounded:
        return bounded.group(1)
    loose = re.search(r"(\d+\.\d+)", spec)
    return loose.group(1) if loose else None


def _parse_wheel_tag(tag: str) -> dict:
    """One wheel tag -> the fields it establishes. `py3-none-any` establishes nothing."""
    parts = tag.strip().split("-")
    if len(parts) < 3:
        return {}
    pytag, _abi, platform_tag = parts[0], parts[1], parts[-1]
    out: dict = {}
    m = re.fullmatch(r"([a-z]+)(\d)(\d+)", pytag)
    if m:
        impl, major, minor = m.group(1), m.group(2), m.group(3)
        out["python"] = f"{major}.{minor}"
        if impl != "cp":                     # cp is the scanner's default; only record a deviation
            out["implementation"] = impl
    plat = platform_tag.lower()
    if plat in ("any", "none"):
        return out
    # The arch is the REMAINDER after the platform prefix and its version -- it cannot be taken as
    # "the last _-separated token", because x86_64 itself contains an underscore.
    if plat.startswith("win"):
        out["os"] = "windows"
        out["arch"] = _norm_arch(plat[4:] if plat.startswith("win_") else plat)
    elif plat.startswith("macosx"):
        out["os"] = "macos"
        m = re.fullmatch(r"macosx_\d+_\d+_(.+)", plat)
        out["arch"] = _norm_arch(m.group(1)) if m else None   # universal2 -> None -> a later source fills it
    else:
        m = re.fullmatch(r"(many|musl)linux_\d+_\d+_(.+)", plat)          # manylinux_2_17_x86_64
        legacy = re.fullmatch(r"manylinux(?:1|2010|2014)_(.+)", plat)     # manylinux2014_x86_64
        bare = re.fullmatch(r"linux_(.+)", plat)                          # linux_x86_64
        if m:
            out["os"] = "linux"
            out["libc"] = "musl" if m.group(1) == "musl" else "glibc"
            out["arch"] = _norm_arch(m.group(2))
        elif legacy:
            out["os"], out["libc"] = "linux", "glibc"
            out["arch"] = _norm_arch(legacy.group(1))
        elif bare:
            out["os"] = "linux"              # bare linux_* tag: libc unknown, leave it to a later source
            out["arch"] = _norm_arch(bare.group(1))
    return {k: v for k, v in out.items() if v}


def _from_installed_wheels(root: Path) -> dict:
    """Ground truth: the tags of what is actually installed in the project's virtualenv."""
    for venv in (".venv", "venv", "env"):
        for wheel_file in sorted((root / venv).glob("**/*.dist-info/WHEEL"))[:40]:
            for line in _read(wheel_file, 4_000).splitlines():
                if not line.lower().startswith("tag:"):
                    continue
                fields = _parse_wheel_tag(line.split(":", 1)[1])
                if fields.get("os"):         # skip pure-python wheels; they establish no platform
                    rel = wheel_file.relative_to(root).as_posix()
                    return {k: (v, f"{rel} (Tag: {line.split(':', 1)[1].strip()})")
                            for k, v in fields.items()}
    return {}


def _from_pyvenv_cfg(root: Path) -> dict:
    for venv in (".venv", "venv", "env"):
        cfg = root / venv / "pyvenv.cfg"
        if cfg.exists():
            m = re.search(r"^version\s*=\s*(\d+\.\d+)", _read(cfg, 4_000), re.M)
            if m:
                return {"python": (m.group(1), f"{venv}/pyvenv.cfg version = {m.group(1)}")}
    return {}


def _from_dockerfile(root: Path) -> dict:
    """A Dockerfile states the deployment platform outright -- usually the best non-venv source."""
    for name in ("Dockerfile", "dockerfile", "docker/Dockerfile", "Dockerfile.prod"):
        path = root / name
        if not path.exists():
            continue
        text = _read(path, 60_000)
        out: dict = {}
        # Multi-stage builds end with the RUNTIME stage, which is the one that ships.
        stages = re.findall(r"^\s*FROM\s+(?:--platform=(\S+)\s+)?(\S+)", text, re.M | re.I)
        for plat, image in reversed(stages):
            m = re.match(r"(?:.*/)?python:(\d+\.\d+)", image)
            if m and "python" not in out:
                out["python"] = (m.group(1), f"{name}: FROM {image}")
                out["os"] = ("linux", f"{name}: FROM {image}")
                libc = "musl" if "alpine" in image.lower() else "glibc"
                out["libc"] = (libc, f"{name}: FROM {image}")
            if plat and "arch" not in out:
                arch = _norm_arch(plat.split("/")[-1])
                if arch:
                    out["arch"] = (arch, f"{name}: --platform={plat}")
        if out:
            return out
    return {}


def _from_lock_or_manifest(root: Path) -> dict:
    """`requires-python` / `python-versions` from a lock or pyproject -- a floor, so take the floor."""
    probes = (
        ("uv.lock", r"requires-python\s*=\s*[\"']([^\"']+)[\"']"),
        ("poetry.lock", r"python-versions\s*=\s*[\"']([^\"']+)[\"']"),
        ("pyproject.toml", r"requires-python\s*=\s*[\"']([^\"']+)[\"']"),
        ("pyproject.toml", r"^\s*python\s*=\s*[\"']([^\"']+)[\"']"),   # [tool.poetry.dependencies]
        ("setup.cfg", r"python_requires\s*=\s*(.+)"),
    )
    for name, pattern in probes:
        path = root / name
        if not path.exists():
            continue
        m = re.search(pattern, _read(path), re.M)
        floor = _floor_version(m.group(1)) if m else None
        if floor:
            return {"python": (floor, f"{name}: {m.group(1).strip()} (floor {floor})")}
    return {}


def _from_python_version_file(root: Path) -> dict:
    path = root / ".python-version"
    if path.exists():
        m = re.search(r"(\d+\.\d+)", _read(path, 1_000))
        if m:
            return {"python": (m.group(1), f".python-version: {m.group(1)}")}
    return {}


def _from_ci_matrix(root: Path) -> dict:
    """Lowest python-version a CI matrix tests -- the most conservative reading of "supported"."""
    workflows = sorted((root / ".github" / "workflows").glob("*.y*ml"))[:10]
    versions: list[str] = []
    for wf in workflows:
        lines = _read(wf, 40_000).splitlines()
        for i, line in enumerate(lines):
            m = re.search(r"python-version\s*:\s*(.*)", line)
            if not m:
                continue
            # Inline list (`["3.10", "3.11"]`) -> every version on the line; block list -> the
            # following `- 3.x` lines. Taking only the first match would miss the real minimum.
            found = re.findall(r"(\d+\.\d+)", m.group(1))
            if not found:
                for follow in lines[i + 1:i + 12]:
                    if not follow.strip().startswith("-"):
                        break
                    found += re.findall(r"(\d+\.\d+)", follow)
            versions += found
    if versions:
        low = min(versions, key=lambda v: tuple(int(x) for x in v.split(".")))
        return {"python": (low, f".github/workflows: lowest python-version {low}")}
    return {}


def _host_target() -> dict:
    """Last resort: this machine. Correct often enough for a dev box, and always marked `fallback`
    so the plan and the report can say where the target came from."""
    import platform as _pf
    out = {"python": (f"{sys.version_info.major}.{sys.version_info.minor}",
                      "host interpreter (no project source found)")}
    system = _pf.system().lower()
    host_os = {"linux": "linux", "darwin": "macos", "windows": "windows"}.get(system)
    if host_os:
        out["os"] = (host_os, f"host OS ({_pf.system()})")
    arch = _norm_arch(_pf.machine())
    if arch:
        out["arch"] = (arch, f"host arch ({_pf.machine()})")
    if host_os == "linux":
        libc_name = ""
        try:
            libc_name = (_pf.libc_ver()[0] or "").lower()
        except OSError:
            pass
        out["libc"] = ("glibc" if "glibc" in libc_name or not libc_name else "musl", "host libc")
    if sys.implementation.name != "cpython":
        out["implementation"] = ({"pypy": "pp", "jython": "jy", "ironpython": "ip"}
                                 .get(sys.implementation.name, "py"), "host interpreter")
    return out


# Highest-confidence source first. Each contributes only the fields it genuinely establishes; a
# later source fills what is still missing, so a per-field fallback is the norm, not the exception.
_TARGET_DETECTORS = (
    _from_installed_wheels,
    _from_pyvenv_cfg,
    _from_dockerfile,
    _from_lock_or_manifest,
    _from_python_version_file,
    _from_ci_matrix,
)


def detect_target(root: Path) -> dict:
    """Detect the artifact-selection target for a PyPI project root. ALWAYS returns a complete target
    (python/os/arch), because a partial one would silently select the host platform anyway -- better to
    say so explicitly via `source: "fallback"` than to pretend we selected nothing."""
    fields: dict = {}
    evidence: list = []
    for detector in _TARGET_DETECTORS:
        try:
            found = detector(root)
        except OSError:
            continue                                   # an unreadable file never breaks discovery
        for key, (value, why) in found.items():
            if key not in fields and value:
                fields[key] = value
                evidence.append(why)

    fell_back = False
    for key, (value, why) in _host_target().items():
        if key not in fields and value:
            fields[key] = value
            evidence.append(why)
            if key in ("python", "os", "arch"):
                fell_back = True                       # only a REQUIRED field weakens the source

    target = {k: fields[k] for k in ("python", "os", "arch") if k in fields}
    # libc is Linux-only; carrying it elsewhere would be noise the scanner ignores.
    if fields.get("libc") and target.get("os") == "linux":
        target["libc"] = fields["libc"]
    if fields.get("implementation"):
        target["implementation"] = fields["implementation"]
    target["source"] = "fallback" if fell_back else "detected"
    # One source usually establishes several fields (a Dockerfile gives python+os+libc), so dedupe
    # while preserving order -- the evidence line names each SOURCE once, not each field.
    target["evidence"] = "; ".join(dict.fromkeys(evidence))[:300]
    return target


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Discover preferred manifest/lock scan targets.")
    sub = ap.add_subparsers(dest="cmd", required=True)

    d = sub.add_parser("discover", help="List the preferred scan target per ecosystem-root.")
    d.add_argument("--project", required=True, help="Project directory to scan.")
    d.add_argument("--rl-protect-version", default=None,
                   help="Installed rl-protect version; Maven and NuGet targets need 1.3.0 or newer.")

    s = sub.add_parser("source-of", help="Paired source manifest + lock regen command for a lock file.")
    s.add_argument("--lock", required=True, help="Path to a lock file.")

    t = sub.add_parser("detect-target",
                       help="Detect the PyPI artifact-selection target for a project root "
                            "(always complete; source=fallback when this machine had to fill it in).")
    t.add_argument("--project", required=True, help="Project directory (the PyPI ecosystem root).")

    args = ap.parse_args(argv)

    if args.cmd == "detect-target":
        project = Path(args.project).resolve()
        if not project.is_dir():
            print(f"Error: not a directory: {project}", file=sys.stderr)
            return 2
        print(json.dumps(detect_target(project)))
        return 0

    if args.cmd == "discover":
        project = Path(args.project).resolve()
        if not project.is_dir():
            print(f"Error: not a directory: {project}", file=sys.stderr)
            return 2
        print(json.dumps(discover(project, args.rl_protect_version), indent=2))
        return 0

    if args.cmd == "source-of":
        lock = Path(args.lock).resolve()
        result = source_of(lock)
        if result is None:
            print(json.dumps({"ok": False, "reason": f"not a recognized lock file: {lock.name}"}))
            return 3
        print(json.dumps(result, indent=2))
        return 0

    return 2


if __name__ == "__main__":
    sys.exit(main())
