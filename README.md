# rl-protect-skills

Claude Code skills and agents for [Spectra Assure Community](https://secure.software) -- supply chain security powered by [rl-protect](https://docs.secure.software/).

These skills and agents teach Claude Code to scan open source dependencies for malware, vulnerabilities, and policy violations; interpret the results; triage findings against external advisory databases; investigate malware exposure; implement fixes; and produce reports -- both a shareable Markdown export and an interactive HTML report whose finding actions (Accept / Triage / Fix / Upgrade) drive a live Claude Code session.

---

## Skills

Skills are invoked interactively in Claude Code conversations.

### `rl-protect-audit`
Runs the full AppSec pipeline -- assessor, triager, investigator, remediator -- in a single invocation with full transparency. Each stage agent runs directly in the conversation so all tool calls are visible. Enforces phase gates between stages, asks before applying fixes, and can hand off to `rl-protect-run-report` to open the interactive report for click-to-triage review. Requires `rl-appsec-agent`.

### `rl-protect-install`
Installs the rl-protect CLI from PyPI and configures it for first use. Handles Python and pip detection, installation, PATH verification, and hands off to `rl-protect-connect` on completion.

### `rl-protect-connect`
Connects rl-protect to a Spectra Assure Community (free) or Spectra Assure Portal (enterprise) account. Handles token setup, named connections, proxy configuration, and post-connect verification.

### `rl-protect-scan`
Scans packages and manifest files for supply chain risk before dependency changes are made. Supports single packages, CSV lists, and full manifest scans. Presents findings as a structured report inline in Claude Code.

### `rl-protect-interpret`
Interprets saved `rl-protect.report.json` files to answer questions about vulnerabilities, malware, behavior indicators, policy violations, overrides, governance blocks, and dependency trees. Supports forward and reverse dependency tree visualization.

### `rl-protect-edit-profile`
Creates and modifies rl-protect scanning profiles (`rl-profile.json`). Supports configuring assessment severity levels, adding governance allow/block rules, managing policy overrides, writing risk-acceptance rules, and setting a free-text threat model that steers triage judgment -- all with a full audit trail.

### `rl-protect-report`
Generates structured Markdown reports from `rl-protect.report.json` scan output. Supports three templates -- `concise` (executive summary), `expanded` (full findings with vulnerability tables), and `verbose` (complete audit trail).

### `rl-protect-run-report`
Opens the interactive HTML security report and wires it to the current Claude Code session. Regenerates the report from the remediation plan, starts the local bridge, launches the report in the browser, and arms an event-driven watcher so clicked finding actions (Accept / Triage / Fix / Upgrade / Downgrade) and "Ask an AI" questions are handled automatically. Requires `rl-appsec-agent` and an existing remediation plan (run `rl-protect-audit` first).

---

## Agents

Every open source dependency is a potential supply chain risk. Scanning them is easy. Knowing what to do about the results is not.

Raw scanner output is full of noise -- vulnerabilities in code paths that are never reached, CVEs with no public exploit, transitive dependencies your project never touches. Triaging that list manually takes days. Done carelessly, engineers learn to ignore the backlog entirely.

The rl-appsec agents automate the full AppSec review cycle. They scan your manifests, validate every finding against external advisory databases, check whether vulnerable functions are actually reachable in your code, investigate malware to determine what was exposed, discover which alternate versions resolve findings, and implement fixes -- verifying each new package version with rl-protect before touching the codebase. Every decision is recorded with evidence. The output is a security report that explains what was found, what was fixed, and what risk was accepted and why.

The pipeline runs inside Claude Code with full transparency. Every tool call is visible. Phase gates prevent premature remediation. The agents ask before making changes. The remediation plan doubles as an audit trail.

Agents communicate through a shared **SQLite remediation plan** (`.rl-protect/plan/remediation-plan.db`) and are designed to be invoked in sequence. `plan.py` is the only interface to that database -- agents never read or write it directly.

### The AppSec Pipeline

```
assessor -> triager -> investigator -> (alternate-version explorer) -> remediator
```

Each stage reads findings from the plan, does its work, and writes results back. The plan accumulates structured data at each stage -- reachability assessments, triage verdicts, alternate-version options, malware exposure findings, and remediation actions -- and serves as the single source of truth throughout.

#### `rl-appsec-assessor`
Discovers the manifests/lock files to scan (`find-manifests.py`) and **prefers lock files** — when one is present it scans the fully-resolved tree at `release,transitive`; a plain source manifest is scanned at `release` only (transitive is opt-in). Imports findings into the remediation plan, looks up policy codes, performs import-level reachability checks (is the package imported?), verifies malware package installation status, and marks non-CVE findings as `NOT_CVE`. Reads acceptance rules from a project `rl-profile.json` into the plan when one is present, and records the paired source manifest for a lock-sourced scan. For PyPI it detects the project's **artifact target** (Python version, OS, architecture, libc -- from an installed venv, Dockerfile, lock file, `.python-version` or CI matrix) so behavior findings, hashes and malware verdicts describe the wheel the project actually installs, not an arbitrary default; the target is stored in the plan so every later re-scan resolves the same artifacts. Each package is stamped with its **provenance** (direct / transitive / lock) so the report knows which packages can be fixed through the manifest.

#### `rl-appsec-triager`
Cross-references each CVE against NVD, OSV.dev, and GitHub Advisory Database (fetched live from their public APIs). Performs function-level reachability analysis -- is the specific vulnerable function actually reachable? -- and records call-site evidence. When [opengrep](https://github.com/opengrep/opengrep) is available (optional; see Requirements), it runs true dataflow/taint analysis to tell an *exploitable* flow from one that is *sanitized* or never fed attacker-controlled input; without opengrep it falls back to grep-based reachability. Because opengrep taint is intraprocedural, the triager also walks **backward through callers** to find whether the vulnerable sink is reachable from an untrusted entry point (HTTP route, CLI command, background job) and which actor can reach it -- an anonymous web path raises severity, an admin- or operator-only path lowers it. Before grepping, it rules findings out cheaply when the vulnerable code can't run: a build variant that never executes it, an optional feature that isn't configured, or an installed version outside the advisory's affected range. Trusts rl-protect's transitive roll-up (a CVE rolled up to a host package stays `CONFIRMED`) and skips findings rl-protect itself already cleared (`TRIAGED`). Records triage verdicts and external evidence, and auto-applies matching risk-acceptance rules from the profile. An optional **threat model** on the profile (`configuration.policy.modeling`) gives the triager deployment context -- which inputs are attacker-controlled, whether the service is internet-facing -- that shapes reachability and severity judgments.

#### alternate-version explorer (`explore-versions.py`)
Deterministically discovers which alternate versions resolve a package's findings and measures how far every package is behind its latest release -- with **no registry API calls**. It writes small temporary manifests with version expressions, lets rl-protect resolve and scan them, and diffs each candidate against the current version. Results (`version_options`, `op_risk`) are stored on the plan and consumed by the remediator and the HTML report's version switcher. Runs after the triager and before the remediator, and by default explores only the packages that still carry open, upgrade-fixable findings (staleness is measured for every package). The installed version's triage and acceptance decisions are carried onto every candidate version, so all versions are judged by the same rules; CVEs that are new in a candidate are sent back to the triager for a reachability check.

#### `rl-appsec-investigator`
Investigates malware exposure from packages identified as malicious. Extracts behavioral indicators using rl-protect interpret scripts, runs behavior diffs, searches the project tree for files matching malicious hashes, traces call sites, and records a structured exposure assessment in the plan. Runs only when malware findings exist.

#### `rl-appsec-remediator`
Implements fixes from the triaged plan. Picks the upgrade target from the explorer's scan-validated `version_options`, checks for dependency conflicts, re-scans the new version (a mandatory re-scan gate), runs a behavior diff, edits manifests, runs available tests, and checks for regressions. For a transitive-attributed CVE that no host upgrade resolves, it pins the vulnerable dependency to its fixed version instead of upgrading the host. When the plan was scanned from a **lock file**, it edits the paired source manifest and regenerates the lock (rather than hand-editing the lock), with an offline fallback. Every behavior a candidate version adds is reviewed against OSS prevalence data: common, harmless behaviors are applied automatically, uncommon ones are judged, and behaviors the ecosystem flags as malicious, anomalous or important **block the upgrade until you approve it** in the report's upgrade review. Flagged packages are handled as inert artifacts -- never installed or executed, with lock files regenerated with lifecycle scripts disabled. Generates the final report.

---

## Reports

There are two report surfaces, for two different jobs.

### Markdown report (share / review)

The `rl-protect-report` skill converts an rl-protect **scan JSON** (`rl-protect.report.json`) into a self-contained Markdown document:

```bash
python make_report.py --report rl-protect.report.json --template <concise|expanded|verbose>
```

| Template | Description |
|---|---|
| `concise` | Executive summary -- overall risk, package status table, high/critical CVE list, governance blocks, malware exposure |
| `expanded` | Full findings -- per-package vulnerability tables, reachability, policy violations, and a prioritized version-update plan |
| `verbose` | Complete audit trail -- everything in `expanded` plus every collected indicator and raw detail |

### Interactive HTML report (triage / remediate)

The `rl-appsec-agent` report generator renders the **remediation plan** into an interactive HTML report:

```bash
python make-report.py --plan .rl-protect/plan/remediation-plan.db --output .rl-protect/reports/security-report.html
```

Opened through the `rl-protect-run-report` skill, the report becomes a live control surface. A local bridge (pure-stdlib, loopback-only, capability-token protected) connects each finding's actions menu -- Accept, Triage, Fix, Upgrade, Downgrade, Ask an AI -- and a version switcher back to a Claude Code session that does the work and updates the plan. Highlights:

- **Plan bar** -- stage decisions across many findings, then Execute once; a mixed batch re-scans exactly once at the end.
- **Version switcher** -- re-render any package card as it would look at an alternate version, with signed issue/CVE deltas, then upgrade to the chosen version. When the same package resolves at several versions (version drift), the switcher also lists those **other** versions and jumps to their cards; a package whose scan came back "unavailable" (e.g. just published) can be **re-fetched** on demand.
- **Scan-profile editor** -- a gear-menu form that edits `rl-profile.json` directly (no AI in the loop) -- or, when a project has no profile yet, offers rl-protect's three predefined profiles (minimum / baseline / hardened) to **start from a preset**. It also has a threat-model tab and an "Ask an AI" assistant that applies profile changes for you.
- **Reachability evidence** -- a modal showing call sites (with source snippets) and, when opengrep taint analysis ran, a TAINT-CONFIRMED badge plus the dataflow embedded under the sink line: a collapsible trace where each step is the real source line with the tainted token highlighted, connected by downward flow arrows.
- **Fix with AI (code fixes)** -- for an exploitable CVE, a call site in the reachability evidence can be sent to Claude, which suggests a hardened version of *your* code (e.g. `yaml.load` -> `yaml.safe_load`). You get an Original/Fixed toggle and a Copy button, and can refine the fix in chat. It never edits files.
- **Upgrade mode** -- review pending upgrades one at a time, or approve all safe versions in bulk. An upgrade the remediator blocked on new behaviors opens an **upgrade review** where you decide whether to replace the version or keep the current one.
- **Planning mode** -- a focused, one-package-at-a-time deck for staging decisions, with an **Auto-sort** that routes each package to Upgrade / Accept / Triage for you to review before executing.
- **Chat that acts** -- "Ask an AI" conversations dock in the corner, accept pasted screenshots, link package names to their cards, and can answer with **suggested actions** that are staged into the plan bar (nothing changes until you Execute).
- **Live pipeline progress** -- run any pipeline stage from the report; a progress ribbon shows the package being worked on, counts tick up per package, and long triage/remediation runs can be **stopped** cleanly at a package boundary.
- **Transitive dependencies** -- Fix/Upgrade on a package that can't be edited through the manifest explains why and points you to the direct dependency that brings it in.
- **VEX download** -- export an up-to-date VEX document of your triage and acceptance decisions straight from the report.
- **Scan diff** -- render the report against a previous run (`--diff-baseline`) to highlight new, changed and resolved findings between scans.
- **Offline fallback** -- with no bridge running, the same buttons copy a paste-ready prompt to the clipboard; the one report artifact works both ways.

The report is generated automatically by the remediator as its final step, and can be re-opened any time with `rl-protect-run-report`.

---

## Artifact layout

Everything the pipeline produces lives under `<project>/.rl-protect/`, so the whole working set can be `.gitignore`-d, inspected, or removed as one unit:

```
<project>/.rl-protect/
  rl-profile.json              scan profile (user-editable policy + risk-acceptance rules)
  plan/
    remediation-plan.db        the shared remediation plan (SQLite)
    actions.jsonl              bridge action queue (append-only)
    bridge-token               per-session bridge capability token
    stop-signal                present while a running stage has been asked to stop
  reports/
    security-report.html       interactive HTML report
    rl-protect.vex.json        VEX export
    <ecosystem>.report.json    per-ecosystem rl-protect scan output
  cache/version-cache/         alternate-version explorer scan cache
  tmp/                         ephemeral working dirs
```

To keep a second, parallel set of results (for example, to compare against an existing scan without overwriting it), set `RL_PROTECT_DIRNAME` (e.g. `.rl-protect-new`) for every command in the run.

---

## Requirements

- [Claude Code](https://claude.ai/download) version 2.0 or later (plugin marketplace support)
- Python 3.8 or later and pip (required for `rl-protect-install`)
- rl-protect **1.1.0.0 or later** (the AppSec pipeline uses its PyPI artifact-selection flags; `rl-protect-install` checks this)
- A [Spectra Assure Community](https://secure.software) account (free) or Spectra Assure Portal (enterprise) license
- **Optional:** [opengrep](https://github.com/opengrep/opengrep) on `PATH` (or pointed at by `RL_OPENGREP_BIN`) to enable dataflow/taint-confirmed reachability in the triager. Without it, the triager falls back to grep-based reachability -- nothing else changes.

---

## Installation

### Step 1 -- Add the marketplace

```bash
/plugin marketplace add ReversingLabs/rl-protect-skills
```

### Step 2 -- Install the skills and agents you need

```bash
# Core scanning skills
/plugin install rl-protect-install@rl-protect-skills
/plugin install rl-protect-connect@rl-protect-skills
/plugin install rl-protect-scan@rl-protect-skills
/plugin install rl-protect-interpret@rl-protect-skills
/plugin install rl-protect-edit-profile@rl-protect-skills

# Markdown report generation
/plugin install rl-protect-report@rl-protect-skills

# AppSec pipeline + interactive report (install together)
/plugin install rl-protect-audit@rl-protect-skills
/plugin install rl-protect-run-report@rl-protect-skills
/plugin install rl-appsec-agent@rl-protect-skills
```

### Step 3 -- Activate

```bash
/reload-plugins
```

### Keeping skills up to date

```bash
/plugin marketplace update ReversingLabs/rl-protect-skills
```

---

## Quick start

### Scanning a package before installing

```
I want to add lodash@4.17.21 to the project
```

Claude runs rl-protect automatically before making any changes and reports back with a pass/warn/fail summary.

### Running the full AppSec pipeline

```
Audit this project's supply chain security
```

`rl-protect-audit` runs the agents in sequence -- assessor, triager, (version explorer), investigator (only if malware is found), remediator -- with phase gates, and can open the interactive report at the end for click-to-triage review.

### Opening the interactive report

```
Open the security report
```

`rl-protect-run-report` regenerates the HTML report, starts the bridge, opens it in your browser, and watches for finding actions -- click Accept / Triage / Fix on any finding and Claude does the work.

### Generating a Markdown report

```
Export the scan findings to Markdown
```

`rl-protect-report` runs `make_report.py` and saves a Markdown document you can review or share.

---

## Repository structure

```
rl-protect-skills/
|-- README.md
|-- LICENSE
|-- .claude-plugin/
|   `-- marketplace.json
`-- plugins/
    |-- rl-protect-install/
    |-- rl-protect-connect/
    |-- rl-protect-scan/
    |-- rl-protect-interpret/
    |   `-- skills/rl-protect-interpret/scripts/
    |       |-- summarize.py            # Compact scan summary
    |       |-- interpret.py            # Per-assessment detail
    |       |-- deptree.py              # Dependency tree visualization
    |       `-- diff-behavior.py        # Behavioral diff between versions
    |-- rl-protect-edit-profile/
    |-- rl-protect-report/
    |   `-- skills/rl-protect-report/scripts/
    |       `-- make_report.py          # Markdown report from scan JSON
    |-- rl-protect-audit/               # Transparent pipeline entry point
    |-- rl-protect-run-report/          # Interactive HTML report + bridge + watch loop
    `-- rl-appsec-agent/
        |-- .mcp.json                   # Declares the rl-protect-bridge MCP server
        |-- agents/                     # Source agent definitions (flat name.md files)
        |   |-- rl-appsec-assessor.md
        |   |-- rl-appsec-triager.md
        |   |-- rl-appsec-investigator.md
        |   `-- rl-appsec-remediator.md
        |-- scripts/
        |   |-- plan.py                 # Remediation plan manager (all pipeline commands)
        |   |-- layout.py               # Single source of truth for .rl-protect/ paths
        |   |-- lookup-policy.py        # Policy code reference lookup
        |   |-- validator.py            # rl-profile.json validator
        |   |-- find-malicious-files.py # Hash-based malware search in project tree
        |   |-- explore-versions.py     # Alternate-version explorer
        |   |-- taint-check.py          # opengrep dataflow/taint reachability (optional)
        |   |-- apply-action.py         # Deterministic report-action mechanics
        |   |-- edit-profile.py         # Deterministic rl-profile.json edits
        |   |-- find-manifests.py       # Manifest/lock-file discovery (prefers lock files) + PyPI target detection
        |   |-- finding-state.py        # Shared "is this finding still open work" rule
        |   |-- behavior-review.py      # Upgrade behavior review tiers (review / benign / judge)
        |   |-- lookup-behavior.py      # Behavior indicator prevalence + review tier lookup
        |   |-- bridge.py               # Claude Code report bridge (MCP + HTTP)
        |   |-- export-vex.py           # VEX export from the plan
        |   `-- make-report.py          # Interactive HTML report from the plan
        `-- data/
            |-- rl-scanner-metadata/    # Policy / threat reference data
            |-- rl-oss-metadata/        # OSS behavior prevalence statistics (upgrade review)
            |-- opengrep-rules/         # Generic taint rules (Python / JS / Ruby)
            `-- profiles/               # Embedded rl-protect preset profiles (min/baseline/hardened)
```

---

## Supported ecosystems

| Ecosystem | Manifest files | Lock files (preferred) |
|---|---|---|
| npm | `package.json` | `package-lock.json`, `pnpm-lock.yaml` |
| PyPI | `requirements.txt`, `pyproject.toml`, `setup.cfg` | `poetry.lock`, `uv.lock` |
| RubyGems | `Gemfile`, `*.gemspec` | `Gemfile.lock` |

**Lock files are preferred.** When a supported lock file is present, the assessor scans it instead of
the source manifest — a lock pins the fully-resolved dependency graph, so the scan covers direct **and**
transitive dependencies from the lock's pre-resolved entries (recipe `--check-deps=release,transitive`).
`find-manifests.py` selects the scan target per ecosystem-root (lock over manifest, monorepo-aware);
the paired source manifest is recorded so the remediator edits it and regenerates the lock when applying
a fix. Projects with only a source manifest are scanned exactly as before.

**PyPI artifact selection.** A PyPI release ships many files (a wheel per interpreter and platform, plus
an sdist), and behavior findings, hashes and malware verdicts are per file. The pipeline detects which
artifact the project actually installs and passes it to rl-protect as a scan target; override it with
`plan.py set-target` if the detection is wrong.

---

## License

MIT -- see [LICENSE](LICENSE).

---

## About

Published by [ReversingLabs](https://www.reversinglabs.com). Spectra Assure and rl-protect are products of ReversingLabs.
