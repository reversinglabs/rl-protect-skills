# rl-protect-skills

**Supply chain security that does the triage for you.**

Claude Code skills and agents for [Spectra Assure](https://secure.software), powered by [rl-protect](https://docs.secure.software/). They scan your open source dependencies for malware, vulnerabilities and policy violations, work out which findings actually matter, and fix the ones that do.

---

## Why

Scanning dependencies is easy. Knowing what to do with the results is not.

A typical scan returns hundreds of findings: CVEs in code you never call, transitive packages you never import, vulnerabilities with no realistic attack path. Triaging that by hand takes days, so the backlog gets ignored.

rl-protect-skills closes that gap. Claude scans, verifies every finding against public advisories, checks whether the vulnerable code is reachable from your code, and upgrades only to versions that rl-protect has scanned and cleared. Every decision is recorded with evidence, so the result is an audit trail you can defend, not just a list of CVEs.

## What you get

- **A guard before every install.** Claude scans a package before adding it, upgrading it, or recommending it.
- **Evidence-based triage.** Each CVE is checked against OSV.dev and the GitHub Advisory Database (plus NVD when you set `NVD_API_KEY`), then tested for reachability down to the vulnerable function. With [opengrep](https://github.com/opengrep/opengrep) installed, this includes dataflow (taint) analysis.
- **Malware investigation.** If a malicious package turns up, Claude works out what it does, whether it was installed, and which of your files it touched.
- **Safe upgrades.** The upgrade target is scanned before it's applied, its new behaviors are compared against the current version, and the lock file is regenerated properly.
- **An interactive report.** An HTML report where you can Accept, Triage, Fix or Upgrade any finding with one click, and a live Claude Code session does the work.
- **Policy as code.** Scan profiles, risk-acceptance rules and a threat model live in one file, `rl-profile.json`, with an audit trail.

---

## Quick start

Install the plugins (see [Installation](#installation)), then just ask:

| You say | What happens |
|---|---|
| `Add lodash@4.17.21 to the project` | Claude scans the package first and reports pass / warn / fail before changing anything. |
| `Audit this project's supply chain security` | The full pipeline runs: scan, triage, investigate, find safe versions, remediate. It stops between stages to check with you. |
| `Open the security report` | The interactive report opens in your browser, connected to your Claude session. |
| `Export the scan findings to Markdown` | You get a Markdown report you can share or review. |

---

## Skills

| Skill | What it does |
|---|---|
| `rl-protect-install` | Installs the rl-protect CLI and gets it ready to use. |
| `rl-protect-connect` | Connects rl-protect to a Spectra Assure Community (free) or Portal (enterprise) account. |
| `rl-protect-scan` | Scans packages and manifests **before** any dependency change. |
| `rl-protect-interpret` | Answers questions about a saved scan: CVEs, malware, behaviors, policies, dependency trees. |
| `rl-protect-edit-profile` | Edits `rl-profile.json`: severities, allow/block rules, overrides, risk acceptance, threat model. |
| `rl-protect-report` | Turns a scan into a Markdown report (`concise`, `expanded`, or `verbose`). |
| `rl-protect-audit` | Runs the full AppSec pipeline in the conversation, with every step visible. |
| `rl-protect-run-report` | Opens the interactive HTML report and connects it to your Claude session. |

---

## The AppSec pipeline

```
assessor  ->  triager  ->  investigator  ->  version explorer  ->  remediator
```

The agents (`rl-appsec-agent` plugin) share a SQLite **remediation plan**. Each stage reads it, adds its results, and passes it on, so the plan holds every verdict and the evidence behind it.

| Stage | Job |
|---|---|
| **Assessor** | Finds manifests and lock files (lock files are preferred because they pin the exact versions you install), scans them, and imports the findings. It checks which packages are actually imported, and for PyPI it picks the wheel your project really installs. |
| **Triager** | Checks each CVE against OSV.dev and GitHub (plus NVD with `NVD_API_KEY`). Tests whether the vulnerable function can be reached, and by whom: anonymous web traffic raises severity, admin-only or operator-only access lowers it. Applies your risk-acceptance rules, and uses your threat model to re-score the CVE for your environment. |
| **Investigator** | Runs only when malware is found. Extracts the package's behaviors, searches your project for matching malicious files, and traces call sites. |
| **Version explorer** | Works out which versions fix each finding by scanning candidate versions. No registry API calls are needed. It also measures how far behind each package is. |
| **Remediator** | Upgrades to a version that has been scanned and cleared. It re-scans, compares behaviors, edits the source manifest, regenerates the lock, and runs your tests. New behaviors that look suspicious **block the upgrade until you approve it**. |

Nothing is changed without your approval. Every tool call is visible.

---

## The interactive report

```bash
python make-report.py --plan .rl-protect/plan/remediation-plan.db --output .rl-protect/reports/security-report.html
```

Open it through `rl-protect-run-report` and it becomes a live control surface. A local bridge (loopback-only and token-protected) sends your clicks to Claude Code.

- **One-click actions** on every finding: Accept, Triage, Fix, Upgrade, Downgrade, or Ask an AI.
- **Plan bar.** Stage many decisions, then press Execute once. The whole batch re-scans only once.
- **Version switcher.** See any package card as it would look at another version, with the CVE and issue changes, and upgrade in one click.
- **Planning mode.** Review packages one at a time, or let **Auto-sort** stage a suggestion for each.
- **Reachability evidence.** Call sites with source snippets and step-by-step taint traces.
- **Environmental CVSS score.** Each exploitable CVE shows its CVSS vector and a score adjusted for your project, with every changed metric and the reason for it. This needs an rl-protect release newer than 1.2.0 that reports the CVSS vector; on 1.2.0 the row doesn't appear.
- **Fix with AI.** For an exploitable CVE, get a hardened version of *your* code (e.g. `yaml.load` -> `yaml.safe_load`). It is copy-only and never edits files.
- **Chat that acts.** Ask questions in docked chat windows. Suggested actions are staged into the plan bar for you to review.
- **Profile editor.** Edit `rl-profile.json` directly, or start from the minimum, baseline or hardened preset.
- **Live progress.** Run any pipeline stage from the report, watch it go package by package, and stop it cleanly.
- **VEX export** and **scan diffs** against a previous run.
- **Works offline.** Without the bridge, the same buttons copy a ready-to-paste prompt instead.

Need something to share instead? `rl-protect-report` produces Markdown in three depths: `concise` (executive summary), `expanded` (full findings and an update plan), and `verbose` (complete audit trail).

---

## Supported ecosystems

| Ecosystem | Lock files (preferred) | Manifests |
|---|---|---|
| npm | `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock` | `package.json` |
| PyPI | `poetry.lock`, `uv.lock` | `pyproject.toml`, `requirements.txt` (any `*requirements*.txt`), `setup.cfg` |
| RubyGems | `Gemfile.lock` | `Gemfile`, `*.gemspec` |
| Maven | - | `pom.xml` |
| NuGet | - | `packages.config` |

Monorepos are supported, with one scan target per ecosystem root.

---

## Requirements

- [Claude Code](https://claude.ai/download) 2.0 or later
- Python 3.8 or later, with pip
- rl-protect **1.2.0.0 or later** (`rl-protect-install` checks this)
- A [Spectra Assure Community](https://secure.software) account (free) or a Spectra Assure Portal license
- *Optional:* [opengrep](https://github.com/opengrep/opengrep) on `PATH` (or set `RL_OPENGREP_BIN`) for taint-confirmed reachability. Without it, the triager uses grep-based reachability instead.
- *Optional:* an [NVD API key](https://nvd.nist.gov/developers/request-an-api-key) in `NVD_API_KEY` adds NVD to the triager's advisory lookups. Without it, NVD is skipped.

---

## Installation

```bash
# 1. Add the marketplace
/plugin marketplace add ReversingLabs/rl-protect-skills

# 2. Core scanning skills
/plugin install rl-protect-install@rl-protect-skills
/plugin install rl-protect-connect@rl-protect-skills
/plugin install rl-protect-scan@rl-protect-skills
/plugin install rl-protect-interpret@rl-protect-skills
/plugin install rl-protect-edit-profile@rl-protect-skills
/plugin install rl-protect-report@rl-protect-skills

# 3. AppSec pipeline + interactive report (install together)
/plugin install rl-protect-audit@rl-protect-skills
/plugin install rl-protect-run-report@rl-protect-skills
/plugin install rl-appsec-agent@rl-protect-skills

# 4. Activate
/reload-plugins
```

To update later, run `/plugin marketplace update ReversingLabs/rl-protect-skills`.

---

## Where things live

Everything the pipeline writes goes into one folder, `<project>/.rl-protect/`. Add it to `.gitignore`, look inside it, or delete it when you're done.

```
.rl-protect/
  rl-profile.json          scan profile, acceptance rules, threat model
  plan/                    remediation plan (SQLite) + report action queue
  reports/                 HTML report, VEX export, raw scan output
  cache/                   version-explorer scan cache
```

To keep a second set of results next to the first (for example, to compare runs), set `RL_PROTECT_DIRNAME=.rl-protect-new` for every command in that run.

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
        |-- agents/                     # Agent definitions
        |   |-- rl-appsec-assessor.md
        |   |-- rl-appsec-triager.md
        |   |-- rl-appsec-investigator.md
        |   `-- rl-appsec-remediator.md
        |-- scripts/
        |   |-- plan.py                 # Remediation plan manager (all pipeline commands)
        |   |-- cvss_calc.py            # CVSS vector parsing, base + environmental scores
        |   |-- layout.py               # Single source of truth for .rl-protect/ paths
        |   |-- lookup-policy.py        # Policy code reference lookup
        |   |-- validator.py            # rl-profile.json validator
        |   |-- find-malicious-files.py # Hash-based malware search in project tree
        |   |-- explore-versions.py     # Alternate-version explorer
        |   |-- taint-check.py          # opengrep dataflow/taint reachability (optional)
        |   |-- apply-action.py         # Deterministic report-action mechanics
        |   |-- edit-profile.py         # Deterministic rl-profile.json edits
        |   |-- find-manifests.py       # Manifest/lock-file discovery + PyPI target detection
        |   |-- finding-state.py        # Shared "is this finding still open work" rule
        |   |-- behavior-review.py      # Upgrade behavior review tiers
        |   |-- lookup-behavior.py      # Behavior prevalence + review tier lookup
        |   |-- bridge.py               # Claude Code report bridge (MCP + HTTP)
        |   |-- export-vex.py           # VEX export from the plan
        |   `-- make-report.py          # Interactive HTML report from the plan
        `-- data/
            |-- rl-scanner-metadata/    # Policy / threat reference data
            |-- rl-oss-metadata/        # OSS behavior prevalence statistics
            |-- opengrep-rules/         # Generic taint rules (Python / JS / Ruby)
            `-- profiles/               # rl-protect preset profiles (minimum / baseline / hardened)
```

---

## License

MIT. See [LICENSE](LICENSE).

Published by [ReversingLabs](https://www.reversinglabs.com). Spectra Assure and rl-protect are products of ReversingLabs.
