#!/usr/bin/env python3
"""
make-report.py — generate an HTML security report from a remediation plan

Usage:
    python make-report.py --plan <path> [--output <path>] [--no-error-code]

Options:
    --plan        <path>     Path to rl-protect.remediation-plan.db (required).
    --output      <path>     Write output to file instead of stdout.
    --no-error-code          Suppress exit code 1 when unresolved findings remain.

Exit codes:
    0   Success; no unresolved findings (or --no-error-code).
    1   Success; unresolved findings remain.
    2   File not found or invalid JSON.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import secrets
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from functools import lru_cache
from urllib.parse import quote, unquote

sys.stdout.reconfigure(encoding="utf-8", errors="replace")
sys.stderr.reconfigure(encoding="utf-8", errors="replace")

sys.path.insert(0, str(Path(__file__).resolve().parent))
try:
    import cvss_calc  # noqa: E402  (shared CVSS math + environmental re-score rules)
except ImportError:  # pragma: no cover - a vendored copy without the module gets no re-score
    cvss_calc = None

# The project's threat model (analysis.threat_model), set per build by render_report /
# render_package_card; the environmental re-score re-checks its quotes against it.
_THREAT_MODEL: str = ""

# ---------------------------------------------------------------------------
# CSS
# ---------------------------------------------------------------------------

_CSS = """\
*,*::before,*::after{box-sizing:border-box;margin:0;padding:0}
body{font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',system-ui,sans-serif;font-size:14px;line-height:1.6;color:var(--text);background:var(--bg);transition:background .15s,color .15s}
.report{max-width:1100px;margin:32px auto;padding:0 16px 64px}
h1{font-size:1.7rem;font-weight:700;color:var(--text-heading);margin-bottom:0}
.report-header{display:flex;align-items:center;gap:12px;margin-bottom:16px}
.rl-logo{height:40px;width:auto;flex-shrink:0}
[data-theme="light"] .rl-logo{filter:invert(1)}
h2{font-size:1.1rem;font-weight:600;color:var(--text-heading);margin:32px 0 12px;border-bottom:2px solid var(--border);padding-bottom:6px;text-transform:uppercase;letter-spacing:.04em}
h3{font-size:1rem;font-weight:600;color:var(--text-heading);margin:0 0 8px}
p{margin-bottom:8px}
p:last-child{margin-bottom:0}
code{font-family:'SFMono-Regular',Consolas,monospace;font-size:.85em;background:var(--code-bg);padding:1px 5px;border-radius:3px;color:var(--code-text);word-break:break-all}
code.purl-tip{text-decoration:underline dotted var(--text-muted);text-underline-offset:3px;cursor:help}
code.chain-nolink{text-decoration:underline dashed var(--text-muted);text-underline-offset:3px;text-decoration-thickness:1px;cursor:help;opacity:.75}
a{color:var(--link);text-decoration:none}
a:hover{text-decoration:underline}
a code{color:inherit}
.pkg-card h3 code,.dep-chain code{color:var(--text-heading)}
hr{border:none;border-top:1px solid var(--border);margin:24px 0}
strong{font-weight:600}
em{font-style:italic}
ul{padding-left:20px;margin-bottom:10px}
li{margin-bottom:4px}
/* When a full-viewport modal is live, freeze the page behind it so wheel/touch scroll can't
   chain through the backdrop and move the report. overflow:hidden keeps the current scroll
   position (no jump). Toggled by the rlScrollLock observer (see _JS). Modal-internal scroll
   containers are nested, so they keep scrolling normally. */
html.rl-scroll-lock,html.rl-scroll-lock body{overflow:hidden!important}
/* Disable the browser's scroll anchoring: when a CVE/detail row (or any panel) expands, the
   natural behaviour we want is "keep the viewport where it is and push the content below down".
   Scroll anchoring instead picks an anchor node and can scroll to compensate, which reads as the
   page jumping on a click. Off = the clicked row stays put and the detail opens beneath it. */
/* reserve the scrollbar gutter always, so opening/closing a modal (which sets overflow:hidden via
   rl-scroll-lock) doesn't remove the scrollbar and shift the centered planning card -- the "blink". */
html{overflow-anchor:none;scrollbar-gutter:stable}
html:has(body.rl-planning){scrollbar-gutter:auto}
.top-ctrls{position:fixed;top:16px;right:16px;z-index:100;display:flex;align-items:center;gap:9px}
.rl-browser-notice{position:fixed;bottom:calc(54px + var(--rl-bar-h,0px));left:50%;transform:translateX(-50%);z-index:200;max-width:min(680px,92vw);
  display:flex;align-items:flex-start;gap:10px;padding:10px 12px 10px 14px;border-radius:10px;
  background:var(--surface);color:var(--text);border:1px solid var(--border);box-shadow:0 6px 24px var(--shadow-md,rgba(0,0,0,.18));
  font-size:.82rem;line-height:1.45}
.rl-browser-notice[hidden]{display:none}
.rl-browser-notice .rl-bn-ico{flex:0 0 auto;color:var(--link);line-height:0;margin-top:1px}
.rl-browser-notice .rl-bn-ico .rl-ico{width:18px;height:18px}
.rl-browser-notice .rl-bn-txt{flex:1;min-width:0}
.rl-browser-notice .rl-bn-x{flex:0 0 auto;background:none;border:none;cursor:pointer;color:var(--text-muted);line-height:0;padding:3px;border-radius:6px;margin-top:-1px}
.rl-browser-notice .rl-bn-x:hover{color:var(--text);background:var(--bg)}
.rl-browser-notice .rl-bn-x .rl-ico{width:16px;height:16px}
.theme-toggle{background:var(--surface);border:1px solid var(--border);border-radius:20px;padding:5px 9px;font-size:.85rem;line-height:1;font-weight:600;color:var(--text-muted);cursor:pointer;display:flex;align-items:center;justify-content:center;box-shadow:0 2px 6px var(--shadow);transition:background .15s,border-color .15s}
.theme-toggle:hover{color:var(--text)}
.rl-ico{fill:currentColor;display:inline-block;vertical-align:middle;flex:0 0 auto}
.rl-aistar{fill:url(#rl-ai-grad);display:inline-block;vertical-align:middle;flex:0 0 auto}
.rl-ico-ok{fill:var(--badge-pass-text)}
.rl-ico-acc{fill:var(--risk-accepted-text)}
.rl-ico-bad{fill:var(--badge-fail-text)}
.rl-ico-warn{fill:var(--badge-warn-text)}
.rl-ico-crit{fill:var(--sev-c-bar)}
.rl-ico-high{fill:var(--sev-h-bar)}
.rl-ico-med{fill:var(--sev-m-bar)}
.rl-ico-low{fill:var(--sev-l-bar)}
.rl-emoji{display:inline-block;vertical-align:-0.2em}
.cve-toggle .rl-ico{vertical-align:-3px}
.breakdown-item .rl-ico{margin-right:6px;vertical-align:-3px}
.pkg-header-links .rl-ico{vertical-align:-3px}
.assess-seg-btn .rl-ico,.pkg-table .rl-ico,.callout-txt .rl-ico{vertical-align:-3px}
.badge .rl-ico{vertical-align:-3px}
.pkg-table .rl-dot{vertical-align:-1px}
.callout-title .rl-ico,.pkg-meta .rl-ico,.callout-inv .rl-ico{vertical-align:-3px}
.dep-chain .rl-ico{vertical-align:-2px}
.pipeline-meta{display:flex;align-items:center;gap:8px;flex-wrap:wrap;padding:12px 16px;background:var(--surface);border:1px solid var(--border);border-radius:8px;margin-bottom:20px;font-size:.88rem}
.stage{display:flex;flex-direction:column;align-items:center;justify-content:center;gap:3px;flex:1;min-width:0;text-align:center}
.stage-label{font-weight:600}
.stage-val{white-space:nowrap}
.stage-val .rl-ico{width:13px;height:13px;vertical-align:-2px}
.stage-rel{color:var(--text-muted);font-style:italic;font-size:.88em}
.stage-progress{color:var(--badge-warn-text);font-weight:600}
.stage-sep{color:var(--border);user-select:none;flex:0 0 auto;align-self:center}
/* Per-package: no distribution matched the target, so this card describes the scanner's DEFAULT
   artifact — possibly a file the project never installs. The purl carries the cue (an amber
   underline in place of the usual grey dotted one) and the purl tooltip carries the explanation;
   a standalone badge in the meta line shouted louder than an advisory deserves and sat nowhere
   near the thing it describes.
   Recolour ONLY: bumping the thickness turned the dots into chunky squares. `skip-ink:none` keeps
   the dot rhythm even — by default the underline breaks around descenders, and a purl like
   `pkg:pypi/pyyaml` is mostly descenders, so the amber dots read as random gaps. */
code.purl-tip[data-tmiss]{text-decoration-color:var(--badge-warn-text);text-decoration-skip-ink:none}
.purl-tip-miss{color:var(--badge-warn-text)}
/* far-right kebab on the pipeline strip: launch a single step via its AI agent.
   NOTE: deliberately NOT class `rl-kebab` -- that would also trigger the finding-kebab handler
   (which would pop the wrong, cve-style menu). It has its own base style + handler. */
.pl-actions{position:relative;flex:0 0 auto;align-self:center}
.pl-kebab{font:inherit;line-height:0;cursor:pointer;border:none;background:none;color:var(--text-muted);
  padding:3px 5px;border-radius:5px;display:inline-flex;align-items:center;justify-content:center;
  transition:background .12s,color .12s}
.pl-kebab:hover{background:var(--bg);color:var(--text)}
.pl-kebab .rl-ico{width:18px;height:18px}
.pl-menu{position:absolute;top:calc(100% + 6px);right:0;z-index:40;min-width:236px;padding:4px;
  background:var(--surface);border:1px solid var(--border);border-radius:9px;box-shadow:0 8px 24px rgba(0,0,0,.28)}
.pl-menu-head{padding:7px 12px 5px;font-size:10px;font-weight:700;text-transform:uppercase;letter-spacing:.05em;color:var(--text-muted)}
.pl-step,.pl-vex,.pl-copy,.pl-plan{display:flex;align-items:center;gap:9px;width:100%;font:inherit;font-size:13px;font-weight:500;
  text-align:left;background:none;border:none;cursor:pointer;color:var(--text);padding:8px 12px;border-radius:6px}
.pl-step:hover,.pl-vex:hover,.pl-copy:hover,.pl-plan:hover{background:var(--bg)}
.pl-step .rl-ico,.pl-vex .rl-ico,.pl-copy .rl-ico{width:15px;height:15px;flex:0 0 auto;opacity:.85}
.pl-emoji{width:15px;flex:0 0 auto;font-size:13px;text-align:center;line-height:1}
/* divider before the non-AI download items at the bottom of the pipeline menu */
.pl-sep{height:1px;background:var(--border);margin:5px 6px}
/* the VEX download goes through the bridge (re-export -> serve), so it's bridge-only */
body:not(.rl-online) .pl-vex,body:not(.rl-online) .pl-copy,body:not(.rl-online) .pl-sep{display:none}
/* run-stage progress ribbon: a kebab step (re-assess / triage / remediate / explore) runs for
   minutes via the AI. This full-width row drops in UNDER the stage chips (order:99 + flex-basis:100%
   so it wraps to its own line) and shows live progress polled from /actions -- the standard `.rl-spin`
   busy indicator (same one the plan bar / version-add use), step label, elapsed timer, and the latest
   `progress` phrase. Hidden until a step launches; online-only (offline just copies a prompt, no id to
   poll). NOTE the [hidden] guard: `.pl-run` sets display:flex, which would otherwise OVERRIDE the
   `hidden` attribute's UA display:none and leave the ribbon (and its spinner) visible while idle. */
/* The ribbon is a ROW: the text column (.pl-run-main = title line + phase line, stacked) on the left,
   and the Stop on the right. .pl-run's align-items:center centers the Stop vertically across the
   WHOLE section (both lines), not just the top line. */
.pl-run{flex:0 0 100%;order:99;display:flex;align-items:center;gap:12px;margin-top:4px;padding-top:11px;border-top:1px solid var(--border)}
.pl-run[hidden]{display:none}
.pl-run-main{flex:1 1 auto;min-width:0;display:flex;flex-direction:column;gap:6px}
.pl-run-top{display:flex;align-items:center;gap:7px}
/* title + " . " + elapsed sit together after the spinner (no flex:1 pushing them apart). */
.pl-run-title{font-weight:600;flex:0 1 auto;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.pl-run-dot{color:var(--text-muted);flex:0 0 auto}
.pl-run-time{color:var(--text-muted);font-variant-numeric:tabular-nums;font-size:.92em;flex:0 0 auto}
/* Stop button — red-outline stop, sized to match the "Ask an AI" button (.rl-risk-ask): same
   padding/radius/font/icon. Pushed to the right by .pl-run-main's flex:1, and vertically centered
   across the WHOLE ribbon (both lines) by .pl-run's align-items:center. Only shown for a
   package-iterative step (triage / remediate); posts a cooperative stop the agent honours.
   margin-right:8px aligns its right edge with Ask an AI (.pipeline-meta has 16px side padding vs
   .risk-hero's 24px; both full-width in .report, so 24-16=8 is the exact offset). */
.pl-run-stop{flex:0 0 auto;margin-right:8px;box-sizing:border-box;display:inline-flex;align-items:center;justify-content:center;gap:7px;font:inherit;font-size:.85rem;font-weight:600;cursor:pointer;border:1px solid var(--badge-fail-text);background:none;color:var(--badge-fail-text);padding:9px 16px;border-radius:9px;transition:opacity .12s}
.pl-run-stop:hover{opacity:.75}
.pl-run-stop:disabled{opacity:.5;cursor:default}
.pl-run-stop[hidden]{display:none}
.pl-run-stop .rl-ico{width:16px;height:16px}
.pl-run-phase{color:var(--text-muted);font-size:.92em;min-height:1.2em;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;padding-left:20px}
.assess-filter{display:flex;gap:8px;flex-wrap:wrap;margin-bottom:10px;align-items:center}
.pkg-count{font-size:.78rem;color:var(--text-muted);white-space:nowrap}
/* Scan-provenance info icon beside the package count: which artifact/platform the findings
   describe. It belongs to the package list, not the pipeline header, so it rides here rather than
   in the strip.
   The count and the icon are wrapped in ONE flex item, and the `margin-left:auto` that right-aligns
   the pair lives on that wrapper. Without the wrapper the icon is a sibling flex item, so
   .assess-filter's `gap:8px` is ADDED to the icon's own margin and it drifts visibly farther from
   its text than every other info icon in the report.
   Specificity note: `.warn-info` is defined LATER in this sheet, so its margin would win over a
   bare `.scan-info` rule — the compound selector is what makes this margin stick. 5px is the same
   spacing the SAFE-assessment (.safe-ov) and status (.warn-info) icons use. */
.pkg-count-wrap{margin-left:auto;display:inline-flex;align-items:center;flex:0 0 auto}
.warn-info.scan-info{margin-left:5px}
/* Sliding-thumb segmented control — same design as the Staleness/Security toggle. One highlight pill
   slides under the active option (positioned in JS since the option count is dynamic). Single-select;
   "All issues" is the default. */
.assess-seg{position:relative;display:inline-flex;border:1px solid var(--border);border-radius:8px;background:var(--surface);padding:3px}
.assess-seg-thumb{position:absolute;top:3px;bottom:3px;left:3px;width:0;background:var(--primary);border-radius:6px;z-index:0;transition:left .24s cubic-bezier(.4,0,.2,1),width .24s cubic-bezier(.4,0,.2,1)}
.assess-seg-btn{position:relative;z-index:1;font-size:.78rem;font-weight:600;padding:5px 14px;border:none;background:transparent;color:var(--text-muted);cursor:pointer;font-family:inherit;line-height:1.5;white-space:nowrap;transition:color .18s}
.assess-seg-btn:hover:not(.active){color:var(--text)}
.assess-seg-btn.active{color:#fff}
/* ---------------- planning mode (focused one-package-at-a-time review) ---------------- */
.assess-plan{border:1px solid var(--border);background:var(--surface);cursor:pointer;border-radius:10px;
  padding:1px 8px;font-size:.95rem;line-height:1.5;transition:border-color .12s,background .12s}
.assess-plan:hover{border-color:var(--link);background:var(--bg)}
.rl-exit-plan{color:var(--text-muted)}
body:not(.rl-planning) .rl-exit-plan{display:none}
#rl-plan-ui{display:none}
body.rl-planning #rl-plan-ui{display:block}
/* focus: keep only the package-cards region (#rl-pkgs); hide every other report section */
body.rl-planning .report>*:not(#rl-pkgs){display:none}
body.rl-planning #rl-pkgs .pkg-card:not(.pkg-active){display:none}
/* an explicit walk never presents a blank: the ACTIVE slide shows even when the filter
   pipeline's hidden attribute rides the element (diff scope, manifest filter) */
body.rl-planning #rl-pkgs .pkg-card.pkg-active{display:block}
body.rl-planning #rl-pkgs .pkg-card-ghost.pkg-active{display:flex}
body.rl-planning{overflow-x:hidden}                 /* clip the directional slide; no h-scrollbar */
body:not(.rl-planning) .pkg-card-ghost{display:none} /* the end card never shows in the normal report */
body.rl-planning #rl-bridge-chip,body.rl-planning #rl-refresh,body.rl-planning #themeBtn{display:none}
body.rl-planning .rl-bar{display:flex}   /* keep the plan bar visible even when empty */
/* keep the full report width so cards are NOT squished — same width as the normal report.
   open each card from its TOP (drag handle / header); offset clears the progress pill + top bar */
body.rl-planning .pkg-active{position:relative;margin:6px auto 0;scroll-margin-top:70px;transition:box-shadow .35s ease}
/* directional slide as you move through the deck */
@keyframes rl-slide-r{from{opacity:0;transform:translateX(30px)}to{opacity:1;transform:none}}
@keyframes rl-slide-l{from{opacity:0;transform:translateX(-30px)}to{opacity:1;transform:none}}
body.rl-planning .pkg-active.pkg-slide-r{animation:rl-slide-r .3s ease}
body.rl-planning .pkg-active.pkg-slide-l{animation:rl-slide-l .3s ease}
/* a decided card GLOWS in the COLOUR of the bucket it was sorted into (data-rl-zone) */
body.rl-planning .pkg-active.pkg-decided{box-shadow:0 0 24px 2px var(--badge-pass-text)}
body.rl-planning .pkg-active[data-rl-zone="accept"]{box-shadow:0 0 24px 2px var(--risk-accepted-text)}
body.rl-planning .pkg-active[data-rl-zone="triage"]{box-shadow:0 0 24px 2px var(--link)}
body.rl-planning .pkg-active[data-rl-zone="upgrade"]{box-shadow:0 0 24px 2px var(--sev-h-text)}
body.rl-planning .pkg-active[data-rl-zone="fix"]{box-shadow:0 0 24px 2px var(--badge-pass-text)}
body.rl-planning .pkg-active[data-rl-zone="suppress"]{box-shadow:0 0 24px 2px var(--sev-m-text)}
/* big prev/next circles flanking the focused card */
.rl-plan-nav{position:fixed;top:50%;transform:translateY(-50%);z-index:60;width:52px;height:52px;border-radius:50%;
  border:1px solid var(--border);background:var(--surface);color:var(--text);cursor:pointer;display:flex;
  align-items:center;justify-content:center;box-shadow:0 4px 14px var(--shadow);
  transition:border-color .12s,background .12s,opacity .12s}
.rl-plan-nav:hover{border-color:var(--link);background:var(--bg)}
.rl-plan-nav[disabled]{opacity:.3;cursor:default}
.rl-plan-prev{left:max(12px,calc(50% - 610px))}
.rl-plan-next{right:max(12px,calc(50% - 610px))}
/* progress pill, top-center */
.rl-plan-progress{position:fixed;top:18px;left:50%;transform:translateX(-50%);z-index:60;background:var(--surface);
  border:1px solid var(--border);border-radius:14px;padding:5px 14px;font-size:.8rem;font-weight:600;
  color:var(--text-muted);box-shadow:0 2px 8px var(--shadow)}
/* dashed end-of-deck card */
.pkg-card-ghost{border:2px dashed var(--border);border-radius:12px;background:transparent;box-shadow:none;
  padding:48px 28px;text-align:center;color:var(--text-muted)}
.pkg-card-ghost h3{margin:0 0 6px;color:var(--text);font-size:1.1rem}
/* in planning the end card centers between the arrows and fills more of the viewport */
body.rl-planning .pkg-card-ghost{min-height:64vh;padding:56px 36px;
  display:flex;flex-direction:column;align-items:center;justify-content:center;scroll-margin-top:0}
body.rl-planning .pkg-card-ghost h3{font-size:1.5rem;margin-bottom:10px}
.pkg-ghost-check{width:60px;height:60px;border-radius:50%;background:var(--badge-pass-bg);
  color:var(--badge-pass-text);display:inline-flex;align-items:center;justify-content:center;margin:0 auto 18px}
.pkg-ghost-check .rl-ico{width:34px;height:34px}
.pkg-ghost-sum{display:flex;flex-wrap:wrap;gap:22px;justify-content:center;margin-top:20px}
.pkg-ghost-sum .rl-task-act{font-size:13px;letter-spacing:.03em}
.pkg-ghost-sum .rl-task-act .rl-ico{width:16px;height:16px}
.pkg-ghost-cnt{font-variant-numeric:tabular-nums}
body.rl-planning .pkg-card-ghost .rl-plan-exec{margin-top:24px;padding:12px 26px;font-size:1rem}
.rl-plan-exec{margin-top:18px;font:inherit;font-weight:600;cursor:pointer;background:var(--primary);color:var(--primary-fg);
  border:none;border-radius:8px;padding:10px 20px}
.rl-plan-exec[disabled]{opacity:.5;cursor:default}
/* Auto-sort button (on the plan bar, planning-only) + the per-bucket "fire" flash */
.rl-bar-auto{display:inline-flex;align-items:center;gap:6px;font:inherit;font-size:13px;font-weight:600;cursor:pointer;
  background:transparent;border:1px solid var(--border);border-radius:8px;padding:6px 10px;color:var(--text-muted);
  transition:border-color .12s,color .12s}
.rl-bar-auto .rl-ico{width:16px;height:16px}
.rl-bar-auto:hover{border-color:var(--link);color:var(--link)}
.rl-bar-auto.is-running{border-color:var(--badge-fail-text);color:var(--badge-fail-text)}
body:not(.rl-planning) .rl-bar-auto{display:none}
body.rl-plan-end .rl-bar-auto{display:none}   /* nothing left to auto-sort on the end card */
.rl-bar-autorun .rl-zones{display:flex}
@keyframes rl-zone-fire{0%{transform:none}30%{transform:scale(1.13)}100%{transform:none}}
.rl-zone.rl-zone-fire{animation:rl-zone-fire 1s ease;border-style:solid;background:var(--bg)}
/* the flashed bucket glows in its OWN colour, matching the card's action-colour glow */
.rl-zone-accept.rl-zone-fire{border-color:var(--risk-accepted-text);box-shadow:0 0 16px 2px var(--risk-accepted-text)}
.rl-zone-triage.rl-zone-fire{border-color:var(--link);box-shadow:0 0 16px 2px var(--link)}
.rl-zone-upgrade.rl-zone-fire{border-color:var(--sev-h-text);box-shadow:0 0 16px 2px var(--sev-h-text)}
.rl-zone-fix.rl-zone-fire{border-color:var(--badge-pass-text);box-shadow:0 0 16px 2px var(--badge-pass-text)}
.section-head{display:flex;align-items:baseline;gap:12px;margin:32px 0 12px;border-bottom:2px solid var(--border);padding-bottom:6px}
.section-head h2{margin:0;border:none;padding:0;flex-shrink:0}
.manifest-filter{font-size:.78rem;padding:3px 10px;border-radius:6px;border:1px solid var(--border);background:var(--surface);color:var(--text);cursor:pointer;font-family:inherit}
.dashboard{display:flex;flex-direction:column;gap:12px;margin-bottom:8px}
.risk-hero{display:flex;align-items:center;gap:20px;padding:20px 24px;border-radius:12px;background:var(--dash-risk-bg);border:1px solid var(--dash-risk-bdr)}
.risk-hero.risk-medium{background:linear-gradient(135deg,var(--sev-m-bg),var(--surface));border-color:var(--sev-m-bdr)}
.risk-hero.risk-medium .risk-hero-level{color:var(--sev-m-text)}
.risk-hero.risk-low{background:linear-gradient(135deg,var(--sev-l-bg),var(--surface));border-color:var(--sev-l-bdr)}
.risk-hero.risk-low .risk-hero-level{color:var(--sev-l-text)}
.risk-hero.risk-clear{background:linear-gradient(135deg,var(--badge-pass-bg),var(--surface));border-color:#a3cfbb}
.risk-hero.risk-clear .risk-hero-level{color:var(--badge-pass-text)}
.risk-hero-icon{font-size:2.4rem;line-height:1}
.risk-hero-icon .rl-ico{width:38px;height:38px;vertical-align:middle}
.risk-hero-level{font-size:1.8rem;font-weight:800;letter-spacing:.02em;color:var(--dash-risk-text);line-height:1}
.risk-hero-sub{font-size:.84rem;color:var(--text-muted);margin-top:4px}
.rl-risk-ask{margin-left:auto;flex:0 0 auto;display:inline-flex;align-items:center;gap:7px;
  font:inherit;font-size:.85rem;font-weight:600;cursor:pointer;padding:9px 16px;border-radius:9px;
  border:1px solid var(--border);background:var(--surface);color:var(--text);white-space:nowrap;
  transition:border-color .12s,color .12s,box-shadow .12s;}
.rl-risk-ask:hover{border-color:var(--link);color:var(--link);box-shadow:0 1px 6px var(--shadow);}
.rl-risk-ask .rl-ico,.rl-risk-ask .rl-aistar{width:16px;height:16px;}
.metric-row{display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));gap:10px}
.metric-tile{background:var(--surface);border:1px solid var(--border);border-radius:10px;padding:16px 18px;box-shadow:0 1px 3px var(--dash-tile-shadow);position:relative;overflow:hidden}
.metric-tile::before{content:'';position:absolute;top:0;left:0;right:0;height:3px}
.metric-tile.c::before{background:var(--sev-c-bar)}
.metric-tile.h::before{background:var(--sev-h-bar)}
.metric-tile.m::before{background:var(--sev-m-bar)}
.metric-tile.l::before{background:var(--sev-l-bar)}
.metric-tile.mal::before{background:var(--sev-c-bar)}
.metric-tile.neutral::before{background:var(--border)}
.metric-num{font-size:2.4rem;font-weight:800;line-height:1;margin-bottom:4px;font-variant-numeric:tabular-nums}
.metric-tile.c   .metric-num{color:var(--sev-c-text)}
.metric-tile.h   .metric-num{color:var(--sev-h-text)}
.metric-tile.m   .metric-num{color:var(--sev-m-text)}
.metric-tile.l   .metric-num{color:var(--sev-l-text)}
.metric-tile.mal .metric-num{color:var(--sev-c-text)}
.metric-tile.neutral .metric-num{color:var(--text-heading)}
.metric-lbl{font-size:.74rem;font-weight:600;text-transform:uppercase;letter-spacing:.06em;color:var(--text-muted)}
.breakdown-row{display:grid;grid-template-columns:1fr 1fr;gap:10px}
.breakdown-card{background:var(--surface);border:1px solid var(--border);border-radius:10px;padding:14px 16px;box-shadow:0 1px 3px var(--dash-tile-shadow)}
.breakdown-title{font-size:.72rem;font-weight:700;text-transform:uppercase;letter-spacing:.07em;color:var(--text-muted);margin-bottom:10px}
.breakdown-item{display:flex;align-items:center;justify-content:space-between;padding:3px 0;font-size:.88rem}
.breakdown-item+.breakdown-item{border-top:1px solid var(--border-faint)}
.breakdown-count{font-weight:700;font-variant-numeric:tabular-nums}
.badge{display:inline-block;padding:2px 8px;border-radius:12px;font-size:.76rem;font-weight:600;white-space:nowrap}
.badge-pass{background:var(--badge-pass-bg);color:var(--badge-pass-text)}
.badge-warn{background:var(--badge-warn-bg);color:var(--badge-warn-text)}
.badge-fail{background:var(--badge-fail-bg);color:var(--badge-fail-text)}
table.pkg-table{width:100%;border-collapse:collapse;background:var(--surface);border-radius:10px;overflow:hidden;box-shadow:0 0 0 1px var(--border),0 1px 4px var(--shadow);margin-bottom:16px;font-size:.86rem}
table.pkg-table thead th{background:var(--th-bg);color:var(--th-text);padding:9px 14px;text-align:left;font-weight:700;font-size:.74rem;text-transform:uppercase;letter-spacing:.05em;border-bottom:1px solid var(--border)}
table.pkg-table tbody tr{transition:background .1s}
table.pkg-table tbody tr:hover{background:var(--surface-alt)}
table.pkg-table tbody td{padding:10px 14px;border-bottom:1px solid var(--border-faint);vertical-align:middle}
table.pkg-table td code{color:var(--text-heading);white-space:nowrap}
table.pkg-table td a code{color:inherit}
table.pkg-table tbody tr:last-child td{border-bottom:none}
table.pkg-table th:first-child,table.pkg-table td:first-child{width:1%;white-space:nowrap}
table.pkg-table.impl-table{table-layout:fixed}
table.pkg-table.impl-table th:first-child,table.pkg-table.impl-table td:first-child{width:20%;white-space:normal}
table.pkg-table.impl-table td:first-child code{white-space:normal}
table.pkg-table.impl-table th:nth-child(2),table.pkg-table.impl-table td:nth-child(2){width:14%}
table.pkg-table.impl-table th:nth-child(3),table.pkg-table.impl-table td:nth-child(3){width:30%}
table.cve-table{width:100%;border-collapse:collapse;border-radius:10px;overflow:hidden;margin-bottom:4px;font-size:.86rem;box-shadow:0 0 0 1px var(--border)}
table.cve-table thead th{background:var(--th-bg);color:var(--th-text);padding:8px 12px;text-align:left;font-weight:700;font-size:.72rem;text-transform:uppercase;letter-spacing:.05em;border-bottom:1px solid var(--border)}
table.cve-table thead th:first-child{width:4px;padding:0}
table.cve-table tbody tr{background:var(--surface-alt);transition:background .1s}
table.cve-table tbody tr:hover{background:var(--surface)}
table.cve-table tbody tr+tr{border-top:1px solid var(--border-faint)}
table.cve-table tbody td{padding:10px 12px;vertical-align:middle}
table.cve-table tbody td.sev-bar{padding:0;width:4px}
tr.sev-c td.sev-bar{background:var(--sev-c-bar)}
tr.sev-h td.sev-bar{background:var(--sev-h-bar)}
tr.sev-m td.sev-bar{background:var(--sev-m-bar)}
tr.sev-l td.sev-bar{background:var(--sev-l-bar)}
.cve-row{cursor:pointer}
.cve-row td:not(.sev-bar){transition:background .1s}
.cve-row:hover td:not(.sev-bar),.cve-row-open td:not(.sev-bar){background:var(--surface)}
.cve-toggle{display:inline-block;width:16px;font-size:.65rem;color:var(--text-muted);vertical-align:middle;transition:transform .15s;user-select:none}
.cve-row-open .cve-toggle{transform:rotate(90deg)}
.cve-row-via td:not(.sev-bar){opacity:.55}
.cve-via-summary{font-style:italic;font-size:.82rem}
.cve-via-link{color:var(--link)}
.cve-detail-row td.cve-detail-cell{padding:0;border-top:none}
.cve-detail-inner{padding:14px 16px 16px;background:var(--surface-alt);border-top:1px dashed var(--border)}
.cvss{display:inline-block;padding:3px 9px;border-radius:6px;font-weight:800;font-size:.88rem;font-variant-numeric:tabular-nums;letter-spacing:-.01em}
.cvss-c{background:var(--sev-c-bg);color:var(--sev-c-text);border:1px solid var(--sev-c-bdr)}
.cvss-h{background:var(--sev-h-bg);color:var(--sev-h-text);border:1px solid var(--sev-h-bdr)}
.cvss-m{background:var(--sev-m-bg);color:var(--sev-m-text);border:1px solid var(--sev-m-bdr)}
.cvss-l{background:var(--sev-l-bg);color:var(--sev-l-text);border:1px solid var(--sev-l-bdr)}
.rtag{display:inline-block;padding:2px 7px;border-radius:4px;font-size:.72rem;font-weight:700;letter-spacing:.04em;text-transform:uppercase;white-space:nowrap}
.rtag-exp{background:var(--risk-exploitable-bg);color:var(--risk-exploitable-text);border:1px solid var(--risk-exploitable-bdr)}
.rtag-con{background:var(--risk-confirmed-bg);color:var(--risk-confirmed-text);border:1px solid var(--risk-confirmed-bdr)}
.rtag-dwn{background:var(--risk-downgraded-bg);color:var(--risk-downgraded-text);border:1px solid var(--risk-downgraded-bdr)}
.rtag-nr {background:var(--risk-notreach-bg);color:var(--risk-notreach-text);border:1px solid var(--risk-notreach-bdr)}
.rtag-acc{background:var(--risk-accepted-bg);color:var(--risk-accepted-text);border:1px solid var(--risk-accepted-bdr)}
.rtag-fix{background:var(--badge-pass-bg);color:var(--badge-pass-text);border:1px solid var(--badge-pass-text)}
.stag{display:inline-block;padding:1px 6px;border-radius:4px;font-size:.72rem;font-weight:600;background:var(--signal-bg);color:var(--signal-text);border:1px solid var(--signal-bdr);white-space:nowrap}
.stag .rl-ico{width:12px;height:12px;vertical-align:-2px}
.cve-id{font-weight:600;white-space:nowrap}
.cve-id a{color:var(--link)}
.cve-summary{color:var(--text);font-size:.85rem;line-height:1.45;min-width:240px}
.cve-affects{color:var(--text-muted);font-size:.8rem;white-space:nowrap}
.cve-affects code{font-family:'SFMono-Regular',Consolas,monospace;font-size:.95em;color:var(--text)}
.cve-affects a{color:var(--link);text-decoration:none}
.cve-affects a:hover{text-decoration:underline}
.cve-table thead th:nth-child(2),.cve-table thead th:nth-child(3),.cve-table thead th:nth-child(4),.cve-table thead th:nth-child(5){width:1%;white-space:nowrap}
.cve-table thead th:last-child{width:1%;white-space:nowrap}
.cve-signals{width:1%;white-space:nowrap;vertical-align:middle}.cve-signals div{display:flex;flex-wrap:wrap;gap:3px;align-items:center}
.vsev{display:inline-flex;align-items:center;gap:4px;font-size:.82rem;font-weight:600}
.vsev-tag{padding:0px 5px;border-radius:3px;font-size:.68rem;font-weight:800;letter-spacing:.04em;text-transform:uppercase}
.vsev.c .vsev-tag{background:var(--sev-c-bg);color:var(--sev-c-text);border:1px solid var(--sev-c-bdr)}
.vsev.h .vsev-tag{background:var(--sev-h-bg);color:var(--sev-h-text);border:1px solid var(--sev-h-bdr)}
.vsev.m .vsev-tag{background:var(--sev-m-bg);color:var(--sev-m-text);border:1px solid var(--sev-m-bdr)}
.vsev.l .vsev-tag{background:var(--sev-l-bg);color:var(--sev-l-text);border:1px solid var(--sev-l-bdr)}
.vsev .vsev-count{color:var(--text-heading);min-width:2.8ch;font-variant-numeric:tabular-nums;padding-left:4px}
.vuln-row{display:flex;align-items:center;gap:8px;flex-wrap:wrap;border-top:1px solid var(--border);padding-top:8px;margin-top:2px}
.vuln-row-label{font-size:.72rem;font-weight:700;text-transform:uppercase;letter-spacing:.06em;color:var(--text-muted)}
.callout{padding:10px 14px;border-radius:8px;margin:12px 0;border-left:4px solid var(--callout-border);background:var(--callout-bg);font-size:.87rem}
.callout p{margin-bottom:3px}
.callout-title{font-weight:700;margin-bottom:2px}
.callout-gov    {border-color:var(--callout-gov-bdr);background:var(--callout-gov-bg)}
.callout-gov.gov-accepted{border-color:var(--callout-pol-bdr);background:var(--callout-pol-bg)}
.callout-gov.gov-warning{border-color:var(--callout-inv-bdr);background:var(--callout-inv-bg)}
.callout-malware{border-color:var(--callout-mal-bdr);background:var(--callout-mal-bg)}
.malware-resolved{opacity:.45;filter:grayscale(.4)}
.malware-resolved .threat-name{text-decoration:line-through}
.threat-count,.pol-count{color:var(--text-muted);font-size:.82em;margin-left:.35em}
.callout-inv    {border-color:var(--callout-inv-bdr);background:var(--callout-inv-bg)}
.callout-policy {border-color:var(--callout-pol-bdr);background:var(--callout-pol-bg)}
.pol-thead th{padding:0 0 8px 0;vertical-align:bottom}
.pol-th-title{text-align:left}
.pol-th-title .callout-title{margin:0}
.pol-th-status{width:1%;white-space:nowrap;text-align:right;padding-left:10px!important}
.pol-th-status .pol-filter{display:block}
.pol-filter{position:relative;font-size:.78rem}
.pol-fl-btn{display:inline-flex;align-items:center;gap:5px;width:100%;box-sizing:border-box;cursor:pointer;color:var(--text-muted);border:1px solid var(--border);border-radius:6px;padding:2px 9px;user-select:none;white-space:nowrap;list-style:none}
.pol-fl-btn::-webkit-details-marker{display:none}
/* chevron matches the version dropdown (.pkg-vsel-trigger svg): pushed all the way right, centered */
.pol-fl-btn svg{width:14px;height:14px;margin-left:auto;flex-shrink:0;opacity:.7;transform:rotate(90deg)}
.pol-filter[open] .pol-fl-btn{color:var(--text);border-color:var(--text-muted)}
/* position:fixed escapes the .pkg-card overflow:hidden that clipped an absolute menu low in the card */
.pol-fl-menu{position:fixed;z-index:90;min-width:158px;background:var(--surface);border:1px solid var(--border);border-radius:9px;padding:6px;box-shadow:0 8px 26px rgba(0,0,0,.2)}
.pol-fl-item{display:flex;align-items:center;gap:8px;padding:5px 7px;border-radius:6px;cursor:pointer;color:var(--text);white-space:nowrap}
.pol-fl-item:hover{background:var(--border-faint)}
.pol-fl-item input{cursor:pointer;margin:0}
.policy-table{width:100%;border-collapse:collapse;font-size:.86rem}
.policy-table tr+tr td{border-top:1px solid var(--border-faint)}
.policy-table td{padding:4px 0;vertical-align:middle}
.policy-table td+td{padding-left:10px}
.policy-table td:nth-child(1){white-space:nowrap;width:1%}
.policy-table td:nth-child(2){white-space:nowrap;width:1%}
.policy-table .badge{min-width:54px;text-align:center;box-sizing:border-box}
.policy-table td:nth-child(4){white-space:nowrap;width:1%;color:var(--text-muted);font-size:.76rem}
.policy-code{font-family:'SFMono-Regular',Consolas,monospace;font-size:.78rem;font-weight:700;color:var(--policy-code-text);background:var(--code-bg);padding:1px 6px;border-radius:3px}
.pkg-card{background:var(--surface);border:1px solid var(--border);border-radius:10px;padding:0;margin-bottom:14px;box-shadow:0 1px 4px var(--shadow);overflow:hidden;scroll-margin-top:16px}
/* virtualized findings: top/bottom spacers reserve the scroll height of the off-screen (unmounted) cards */
.rl-vspace{width:100%;margin:0;padding:0;pointer-events:none}
/* Findings empty state (approved variant A): when the one filter pipeline hides EVERY package
   card the deck says WHY and offers each active reducer's release. Quiet centered voice (the
   .rl-hist-empty / .pf-empty precedents); the release actions wear the diff bar's own
   .db-scope link-button recipe. */
.rl-deck-empty{padding:34px 20px 40px;text-align:center}
.rl-deck-empty .rl-de-t{font-size:.95rem;font-weight:700;color:var(--text-heading);margin:0 0 6px}
.rl-deck-empty .rl-de-d{font-size:.84rem;color:var(--text-muted);line-height:1.6;margin:0 auto;max-width:600px}
.rl-deck-empty .rl-de-d b{color:var(--text);font-weight:700}
.rl-deck-empty .rl-de-act{border:0;background:none;padding:0;color:var(--link);font-family:inherit;font-size:.84rem;font-weight:600;cursor:pointer;text-decoration:underline;text-underline-offset:2px}
/* Promote each MOUNTED (virtualized) card to its own compositor layer so a moving fixed overlay
   (the chart tooltips) composites over the card's cached texture instead of forcing the browser to
   re-rasterize the card region every frame — the "cards redraw as the mouse moves" stutter that only
   appears once real cards are mounted under the tooltip. Scoped to #rl-vport so only the on-screen
   handful is promoted (never the small-report path); safe because every fixed overlay (kebab menu,
   purl/info tooltips) is appended to document.body, not inside a card. */
#rl-vport>.pkg-card{will-change:transform}
.pkg-card-header{background:var(--surface-alt);border-bottom:1px solid var(--border);padding:14px 20px;display:flex;flex-direction:column;gap:6px;position:relative}
.pkg-card-reject{border-top:2px solid var(--card-reject-bar)}
.pkg-card-reject>.pkg-card-header{background:var(--card-reject-tint);border-bottom-color:var(--card-reject-tint-bdr)}
.pkg-card-warn{border-top:2px solid var(--card-warn-bar)}
.pkg-card-warn>.pkg-card-header{background:var(--card-warn-tint);border-bottom-color:var(--card-warn-tint-bdr)}
/* caution-tape hazard stripe across the top of a quarantined card */
.pkg-hazard{height:6px;background:repeating-linear-gradient(-45deg,#1a1a1a 0 10px,#f4a300 10px 20px)}
.pkg-card-pass{border-top:2px solid var(--card-pass-bar)}
.pkg-card-pass>.pkg-card-header{background:var(--card-pass-tint);border-bottom-color:var(--card-pass-tint-bdr)}
.pkg-header-row{display:flex;align-items:center;gap:10px;flex-wrap:wrap}
.pkg-header-links{display:flex;flex-direction:column;gap:3px;align-items:flex-start;flex-shrink:0;margin-left:auto;padding-left:14px;border-left:1px solid var(--border);align-self:stretch}
.pkg-link{font-size:.78rem;font-weight:600;color:var(--link);white-space:nowrap;background:none;border:none;cursor:pointer;padding:0;font-family:inherit;line-height:1.4;text-decoration:none;opacity:1}
.pkg-link:hover{text-decoration:underline}
.pkg-header-row h3{margin:0}
.pkg-meta{font-size:.83rem;color:var(--text-muted)}
.pkg-meta span+span::before{content:"·";margin:0 8px;opacity:.4}
/* version switcher: full-width control row below the package header, before the body. Selecting a
   version swaps the whole card to that version's panel (and recolours it); alternates are previews. */
.pkg-vsel-row{display:flex;align-items:center;gap:12px;padding:9px 20px;
  background:var(--surface-alt);border-bottom:1px solid var(--border);font-size:.8rem;position:relative}
.pkg-vsel-label{font-weight:700;color:var(--text-muted);text-transform:uppercase;letter-spacing:.05em;font-size:.64rem}
.pkg-vsel{position:relative}
.pkg-vsel-trigger{display:inline-flex;align-items:center;gap:12px;font:inherit;cursor:pointer;
  background:var(--surface);border:1px solid var(--border);border-radius:7px;padding:6px 12px;
  color:var(--text);min-width:340px}
/* wrench: "apply (upgrade to) the selected version" -- appears only when a non-current version is picked */
.pkg-vapply{font:inherit;line-height:0;cursor:pointer;border:1px solid var(--primary);background:none;
  color:var(--link);padding:5px 8px;border-radius:6px;display:inline-flex;align-items:center;
  transition:background .12s}
.pkg-vapply:hover{background:var(--bg)}
.pkg-vapply .rl-ico{width:14px;height:14px}
.pkg-vsel-trigger .vo-arrow{color:var(--text-muted);margin:0 2px}
.pkg-vsel-trigger:hover{border-color:var(--link)}
.pkg-vsel-trigger svg{width:14px;height:14px;margin-left:auto;flex-shrink:0;opacity:.7;transform:rotate(90deg)}
.pkg-vsel-cur{display:inline-flex;align-items:baseline;gap:8px}
/* dropdown menu = a table: ROLE | VERSION | PUBLISHED | RISK | ISSUES | CVES | (remove) */
.pkg-vsel-menu{position:absolute;top:calc(100% + 4px);left:0;z-index:30;width:720px;max-width:92vw;
  background:var(--surface);border:1px solid var(--border);border-radius:9px;overflow:hidden;
  box-shadow:0 8px 24px rgba(0,0,0,.28)}
.pkg-vsel-head,.pkg-vsel-opt{display:grid;
  grid-template-columns:58px minmax(150px,1fr) 76px 82px 48px 44px 28px;align-items:center;gap:8px}
.pkg-vsel-head{padding:8px 12px;font-size:10px;font-weight:700;text-transform:uppercase;letter-spacing:.05em;
  color:var(--text-muted);background:var(--surface-alt);border-bottom:1px solid var(--border)}
/* the dropdown headers reuse the CVE table's `sortable` mechanism + arrow CSS (see th.sortable);
   tighten the arrow here since these columns are narrow */
.pkg-vsel-head .sortable{display:inline-flex;align-items:center;min-width:0}
.pkg-vsel-head .sortable::after{width:9px;height:9px;margin-left:3px}
.pkg-vsel-opt{position:relative;width:100%;font:inherit;cursor:pointer;background:none;border:none;text-align:left;
  white-space:nowrap;color:var(--text);padding:8px 12px;border-bottom:1px solid var(--border-faint)}
.pkg-vsel-opt:hover{background:var(--bg)}
.pkg-vsel-opt.is-active{background:var(--bg);box-shadow:0 0 0 1px var(--link) inset}
.vo-role{font-weight:700;font-size:.62rem;text-transform:uppercase;letter-spacing:.04em;color:var(--text-muted)}
.pkg-vsel-opt.is-active .vo-role,.pkg-vsel-cur .vo-role{color:var(--link)}
.vo-ver{display:flex;align-items:center;gap:6px;min-width:0;font-variant-numeric:tabular-nums;font-weight:600}
.vo-ver-num{overflow:hidden;text-overflow:ellipsis}
/* registry-status tags in the dropdown (community-style pills): REMOVED / MALICIOUS -- pinned to the
   right of the Version column (margin-left:auto), version number stays left */
.vo-tags{margin-left:auto;display:inline-flex;gap:5px;flex:0 0 auto;padding-left:8px}
.vo-tag{flex:0 0 auto;font-size:.56rem;font-weight:700;letter-spacing:.03em;text-transform:uppercase;
  padding:1px 5px;border-radius:4px;border:1px solid;line-height:1.45;white-space:nowrap}
.vo-tag-removed,.vo-tag-mal{color:var(--sev-c-text);border-color:var(--sev-c-bdr);background:var(--sev-c-bg)}
.vo-tag-drift{color:var(--text-muted);border-color:var(--border);background:var(--bg)}
.pkg-vsel-other .vo-role{color:var(--text-muted)}
.vo-cell{font-size:.72rem;font-variant-numeric:tabular-nums}
.vo-date{color:var(--text-muted)}
.vo-dim{color:var(--text-muted)}
.vo-down{color:var(--badge-pass-text);font-weight:700}
.vo-up{color:var(--sev-h-text);font-weight:700}
.vo-risk{font-size:.6rem;font-weight:700;letter-spacing:.03em;padding:1px 6px;border-radius:9px;border:1px solid}
.vo-risk-pass{color:var(--badge-pass-text);background:var(--badge-pass-bg);border-color:var(--badge-pass-text)}
.vo-risk-warn{color:var(--sev-h-text);background:var(--sev-h-bg);border-color:var(--sev-h-bdr)}
.vo-risk-reject{color:var(--sev-c-text);background:var(--sev-c-bg);border-color:var(--sev-c-bdr)}
/* remove icon on an added version -- styled like the profile editor's override delete (.pf-del) */
.vo-remove{display:inline-flex;align-items:center;justify-content:center;cursor:pointer;color:var(--text-muted);
  border:none;background:none;padding:4px 5px;border-radius:5px;line-height:0;margin-left:auto}
.vo-remove svg{display:block;width:14px;height:14px}
.vo-remove:hover{background:rgba(176,74,47,.13);color:#b04a2f}
/* "Add another version" action row (online only) -- dashed full-width button like the profile editor's
   add-override (.pf-addbtn) */
.pkg-vsel-add{display:block;width:100%;font:inherit;font-size:12px;font-weight:600;text-align:center;
  cursor:pointer;background:none;border:1px dashed var(--border);color:var(--text-muted);
  padding:9px 12px;margin:7px;width:calc(100% - 14px);border-radius:7px;transition:border-color .12s,color .12s}
.pkg-vsel-add:hover{border-color:var(--link);color:var(--link);background:var(--bg)}
.pkg-vsel-add[disabled]{cursor:not-allowed;opacity:.55}
.pkg-vsel-add[disabled]:hover{border-color:var(--border);color:var(--text-muted);background:none}
.pkg-vsel-add svg{width:14px;height:14px;vertical-align:-2px;margin-right:6px}
body:not(.rl-online) .pkg-vsel-add{display:none}
body:not(.rl-online) .vo-remove{display:none}   /* trash is bridge-only too (parity with Add) */
/* pending "adding a version" row: a spinner + the version, shown in the dropdown while the assistant
   scans + triages it (add-version can take a while now). Replaced by the real row on reload. */
.pkg-vsel-pending{display:flex;align-items:center;gap:10px;padding:9px 20px;font-size:12px;color:var(--text-muted);border-top:1px solid var(--border-faint)}
.vo-spinner{width:13px;height:13px;flex-shrink:0;border:2px solid var(--border);border-top-color:var(--link);border-radius:50%;animation:vo-spin .7s linear infinite}
@keyframes vo-spin{to{transform:rotate(360deg)}}
.vo-pending-ver{font-family:'SFMono-Regular',Consolas,monospace;font-weight:700;color:var(--text-heading)}
.vo-pending-msg{min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.pkg-vsel-pending.is-done .vo-spinner{border:2px solid var(--badge-pass-text);border-radius:50%;animation:none}
.pkg-vsel-pending.is-err{color:var(--badge-fail-text)}
.pkg-vsel-pending.is-err .vo-spinner{border-color:var(--badge-fail-text);animation:none}
/* dismiss (x) -- appears only once the add settles (done/err) so a stuck or failed row can be cleared */
.vo-pending-x{display:none;margin-left:auto;flex-shrink:0;background:none;border:none;color:inherit;font-size:16px;line-height:1;cursor:pointer;padding:0 2px;opacity:.6}
.vo-pending-x:hover{opacity:1}
.pkg-vsel-pending.is-done .vo-pending-x,.pkg-vsel-pending.is-err .vo-pending-x{display:inline-flex;align-items:center}
.pkg-vsel-right{margin-left:auto;display:inline-flex;align-items:center;gap:12px}
/* add-a-version modal */
.rl-amodal-bk{position:fixed;inset:0;z-index:120;background:rgba(0,0,0,.45);display:flex;align-items:center;justify-content:center}
.rl-amodal{width:440px;max-width:92vw;background:var(--surface);border:1px solid var(--border);border-radius:11px;
  box-shadow:0 16px 48px rgba(0,0,0,.4);overflow:hidden}
.rl-amodal-h{display:flex;align-items:center;gap:8px;padding:14px 18px;font-weight:700;font-size:.95rem;
  color:var(--text-heading);border-bottom:1px solid var(--border)}
.rl-amodal-b{padding:16px 18px;display:flex;flex-direction:column;gap:8px}
.rl-amodal-b label{font-size:.7rem;font-weight:700;text-transform:uppercase;letter-spacing:.04em;color:var(--text-muted)}
.rl-amodal-in{font:inherit;font-size:.9rem;padding:8px 10px;border-radius:7px;border:1px solid var(--border);
  background:var(--bg);color:var(--text);font-variant-numeric:tabular-nums}
.rl-amodal-in:focus{outline:none;border-color:var(--link)}
.rl-amodal-note{font-size:.76rem;color:var(--text-muted);line-height:1.4}
.rl-amodal-f{display:flex;justify-content:flex-end;gap:8px;padding:12px 18px;border-top:1px solid var(--border)}
.rl-amodal-f button{font:inherit;font-size:.82rem;font-weight:600;padding:7px 14px;border-radius:7px;cursor:pointer;border:1px solid var(--border)}
.rl-amodal-cancel{background:var(--surface);color:var(--text)}
.rl-amodal-f .rl-amodal-add{background:var(--primary);color:var(--primary-fg);border-color:var(--primary)}
/* danger confirm modal (malware/tampering upgrade) */
.rl-amodal-hico{line-height:0;flex:0 0 auto}
.rl-amodal-hico .rl-ico{width:20px;height:20px;color:var(--sev-c-text);fill:var(--sev-c-text)}
.rl-amodal-danger .rl-amodal-h{color:var(--sev-c-text)}
.rl-amodal-f .rl-amodal-danger-btn{background:var(--sev-c-text);color:#fff;border-color:var(--sev-c-text)}
.rl-amodal-f .rl-amodal-danger-btn:hover{filter:brightness(1.08)}
/* ---- Upgrade-review dialog (ported from the app's #upgrade-ack-dialog .ack-*, visually identical) ---- */
.rl-amodal-f .rl-amodal-replace{background:var(--primary);color:var(--primary-fg);border-color:var(--primary)}
.rl-amodal-f .rl-amodal-replace:hover{background:var(--primary-hover);border-color:var(--primary-hover)}
.ack-head{display:block;padding:14px 18px 10px;border-bottom:1px solid var(--border)}
.ack-eyebrow{color:var(--callout-pol-bdr);font-size:10px;font-weight:700;text-transform:uppercase;letter-spacing:.08em}
.ack-title{margin:3px 0 0;color:var(--text-heading);font-size:15px;font-weight:700}
.ack-lede{margin:4px 0 0;color:var(--text-muted);font-size:12px}
.ack-body{display:grid;gap:16px;padding:16px 18px;overflow-y:auto;max-height:72vh}
.ack-versions{display:grid;grid-template-columns:1fr 28px 1fr;align-items:stretch;gap:8px}
.ack-version{display:flex;align-items:baseline;gap:10px;min-width:0;border:1px solid var(--border);border-radius:8px;padding:8px 12px}
.ack-version.bad{border-color:var(--ack-bad-bdr);background:var(--ack-bad-bg)}
.ack-version.ok{border-color:var(--ack-ok-bdr);background:var(--ack-ok-bg)}
.ack-version .v{font:700 18px/1.1 'SFMono-Regular',Consolas,'Liberation Mono',monospace;color:var(--text-heading)}
.ack-version .v a{color:inherit;text-decoration:none;white-space:nowrap}
.ack-version .v a:hover,.ack-version .v a:focus-visible{text-decoration:underline;text-underline-offset:3px}
.ack-version .v a .rl-ico{width:12px;height:12px;margin-left:4px;color:var(--text-muted);vertical-align:baseline;position:relative;top:1px}
.ack-version .v a:hover .rl-ico,.ack-version .v a:focus-visible .rl-ico{color:currentColor}
.ack-version .verdict{font:700 10px/1.4 inherit}
.ack-version.bad .verdict{color:var(--ack-bad)}
.ack-version.ok .verdict{color:var(--ack-ok)}
.ack-version .meta{margin-left:auto;color:var(--text-muted);font-size:10px;white-space:nowrap}
.ack-arrow{display:grid;place-items:center;color:var(--text-muted);font-size:18px}
.ack-section h3{display:flex;align-items:center;margin:0 0 6px;color:var(--text-heading);font-size:12px}
.ack-counts{margin-left:auto;color:var(--text-muted);font-size:10px;font-variant-numeric:tabular-nums}
.ack-counts b.add{color:var(--ack-ok);font-weight:700}.ack-counts b.del{color:var(--ack-bad);font-weight:700}
.ack-list{display:grid;gap:1px;margin:0;padding:0;list-style:none;border:1px solid var(--border);border-radius:8px;max-height:168px;overflow-y:auto}
.ack-row{display:flex;align-items:center;gap:10px;padding:7px 10px;font-size:12px;background:var(--surface)}
.ack-row .sym{flex:none;width:14px;text-align:center;font:700 12px/1 'SFMono-Regular',Consolas,monospace}
.ack-row .code{flex:none;font:700 10px/1.8 'SFMono-Regular',Consolas,monospace}
.ack-row .desc{color:var(--text);min-width:0}
.ack-row .occ{margin-left:auto;flex:none;color:var(--text-muted);font-size:10px;white-space:nowrap}
.ack-row.add{background:var(--ack-ok-bg)}
.ack-row.add .sym,.ack-row.add .code{color:var(--ack-ok)}
.ack-row.del{background:var(--ack-bad-bg)}
.ack-row.del .sym,.ack-row.del .code{color:var(--ack-bad)}
.ack-quiet{margin:0;color:var(--text-muted);font-size:12px}
.ack-statement{box-sizing:border-box;width:100%;min-height:62px;padding:9px 11px;border:1px solid var(--border);border-radius:8px;background:var(--surface);color:var(--text);font:inherit;font-size:12px;line-height:1.5;resize:vertical}
.ack-statement:focus{outline:none;border-color:var(--link);box-shadow:0 0 0 3px var(--focus-ring,rgba(9,105,218,.18))}
/* Upgrade Actions card rows (in the age-card body): one dense line per package. The package,
   version change and summary are a single inline text run so they share one baseline (truly on the
   same line); only the start icon and the action button are box-centred. */
.rl-actions{display:flex;flex-direction:column;margin:0}
.rl-action{display:flex;align-items:center;gap:12px;padding:9px 0;border-bottom:1px solid var(--border-faint)}
.rl-action:first-child{padding-top:2px}
.rl-action:last-child{padding-bottom:2px;border-bottom:none}
.rl-action-ico{flex:none;line-height:0;color:var(--text-muted)}
.rl-action-ico .rl-ico{width:16px;height:16px}
#actions .age-card-median{display:inline-flex;align-items:center;gap:5px}
#actions .age-card-median .rl-aistar{width:14px;height:14px}
.rl-action-text{flex:1;min-width:0;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.rl-action-name{font-weight:600;color:var(--text-heading);font-size:.9rem;margin-right:10px}
.rl-action-vers{font-family:'SFMono-Regular',Consolas,'Liberation Mono',monospace;font-size:.78rem;margin-right:10px}
.rl-action-vers .rl-ico{width:12px;height:12px;color:var(--text-muted);vertical-align:middle;margin:0 3px}
.rl-action-from{color:var(--sev-c-text);font-weight:600}
.rl-action-to{color:var(--badge-pass-text);font-weight:600}
.rl-action-sum{color:var(--text-muted);font-size:.8rem}
.rl-action-btn{flex:none;font:inherit;font-size:.82rem;font-weight:600;padding:7px 14px;border-radius:7px;cursor:pointer;border:1px solid var(--primary);background:var(--primary);color:var(--primary-fg)}
.rl-action-btn:hover{background:var(--primary-hover);border-color:var(--primary-hover)}
.age-card-head .assess-plan{margin-left:auto;flex:none;display:inline-flex;align-items:center;padding:4px 8px}
.ack-head-row{display:flex;align-items:flex-start;justify-content:space-between;gap:12px}
.ack-close{flex:none;border:1px solid transparent;background:transparent;border-radius:7px;padding:4px;line-height:0;cursor:pointer;color:var(--text-muted)}
.ack-close:hover{background:var(--bg);color:var(--text)}
.ack-close .rl-ico{width:17px;height:17px}
.rl-amodal-f .ack-queue-note{margin-right:auto;align-self:center;color:var(--text-muted);font-size:11px;font-variant-numeric:tabular-nums}
/* ---- Reachability evidence browser ---- */
/* the trigger is inline, right after the verdict chip it explains */
.cvd-evid-btn{display:inline-flex;align-items:center;gap:5px;vertical-align:middle;margin:0 6px;font:inherit;
  font-size:.72rem;font-weight:600;cursor:pointer;background:var(--surface);border:1px solid var(--border);
  border-radius:7px;padding:3px 9px;color:var(--link)}
.cvd-evid-btn:hover{border-color:var(--link)}
.cvd-evid-btn .rl-ico{width:13px;height:13px}
/* rendered code blocks in markdown (chat bubbles, Q&A, reachability responses): a themed card with a
   Copy button on top, line-number gutter, and light syntax colours. Fixed dark surface so it reads
   the same in both report themes (the familiar "code editor" look). */
.rl-code{border:1px solid #30363d;border-radius:8px;overflow:hidden;margin:8px 0;background:#0d1117}
.rl-code-hd{display:flex;justify-content:flex-end;padding:4px 6px;background:#161b22;border-bottom:1px solid #30363d}
.rl-code-copy{display:inline-flex;align-items:center;gap:4px;font:inherit;font-size:11px;font-weight:600;
  color:#c9d1d9;background:transparent;border:1px solid #30363d;border-radius:6px;padding:2px 8px;cursor:pointer}
.rl-code-copy:hover{border-color:#58a6ff;color:#58a6ff}
.rl-code-copy .rl-ico{width:12px;height:12px}
.rl-code-bd{margin:0;padding:8px 0;overflow-x:auto;counter-reset:ln;background:#0d1117;
  font-family:'SFMono-Regular',Consolas,'Liberation Mono',monospace;font-size:12.5px;line-height:1.6}
.rl-code-bd code{display:block;background:none;padding:0;color:#c9d1d9;font:inherit}
.rl-cl{display:block;position:relative;padding:0 14px 0 3.4em;white-space:pre;counter-increment:ln;color:#c9d1d9}
.rl-cl::before{content:counter(ln);position:absolute;left:0;width:2.6em;text-align:right;color:#6e7681;
  -webkit-user-select:none;user-select:none}
.rl-code .tk-c{color:#8b949e;font-style:italic}
.rl-code .tk-s{color:#a5d6ff}
.rl-code .tk-n{color:#79c0ff}
.rl-code .tk-k{color:#ff7b72}
.rl-amodal-wide{width:760px;max-width:94vw}
.rl-bulk-up{border:1px solid var(--border);border-radius:8px;overflow:hidden}
.rl-amodal-bulk{width:880px;max-width:94vw}
.rl-bulk-up-head,.rl-bulk-up-row{display:grid;grid-template-columns:24px 110px minmax(0,1fr) 150px;align-items:center;gap:12px;padding:7px 12px}
.rl-bulk-up-head{font-size:10px;font-weight:700;text-transform:uppercase;letter-spacing:.05em;color:var(--text-muted);background:var(--surface-alt);border-bottom:1px solid var(--border)}
.rl-bulk-up-all,.rl-bulk-up-check{cursor:pointer;width:15px;height:15px;margin:0;vertical-align:middle}
.rl-bulk-up-body{max-height:390px;overflow-y:auto}
.rl-bulk-up-row{cursor:pointer;border-bottom:1px solid var(--border-faint);background:var(--surface)}
.rl-bulk-up-row:last-child{border-bottom:none}
.rl-bulk-up-row:hover{background:var(--bg)}
.rl-bulk-up-row .rl-action-name{margin:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.rl-bulk-up-vers{grid-template-columns:minmax(0,1fr) 20px minmax(0,1fr);gap:6px}
.rl-bulk-up-row .ack-version{min-width:0;padding:3px 9px;gap:8px;border-radius:6px}
.rl-bulk-up-row .ack-version .v{font-size:12.5px}
.rl-bulk-up-row .ack-version .verdict{font-size:9px}
.rl-bulk-up-row .ack-version .meta{font-size:9px;min-width:0;overflow:hidden;text-overflow:ellipsis}
.rl-bulk-up-row .rl-action-sum{white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.rl-amodal-f button:disabled{opacity:.5;cursor:default}
.rl-amodal-f .rl-amodal-replace:disabled:hover{background:var(--primary);border-color:var(--primary)}
.rl-bulk-up-row .ack-arrow{font-size:14px}
.rl-reach-modal .rl-amodal-h{justify-content:space-between}
.rl-reach-x{background:none;border:none;cursor:pointer;color:var(--text-muted);line-height:0;padding:3px;border-radius:6px}
.rl-reach-x:hover{color:var(--link);background:var(--bg)}
.rl-reach-x .rl-ico{width:18px;height:18px}
.rl-reach-body{max-height:74vh;overflow:auto;gap:12px}
.reach-vhead{display:flex;align-items:center;gap:10px;flex-wrap:wrap}
.reach-pill{font-weight:800;font-size:.72rem;letter-spacing:.05em;padding:3px 10px;border-radius:999px}
.reach-pill.bad{background:var(--badge-fail-bg);color:var(--badge-fail-text)}
.reach-pill.ok{background:var(--badge-pass-bg);color:var(--badge-pass-text)}
.reach-pill.warn{background:var(--badge-warn-bg);color:var(--badge-warn-text)}
.reach-vsub{font-size:.8rem;font-weight:600;color:var(--text-heading);min-width:0;overflow-wrap:anywhere}
.reach-just{font-size:.74rem;color:var(--text-muted)}
/* opengrep dataflow-confirmed verdict badge -- muted/outlined, distinct from the bad/ok pills */
.reach-conf-badge{font-size:.62rem;font-weight:700;letter-spacing:.05em;text-transform:uppercase;
  padding:2px 8px;border-radius:999px;border:1px solid var(--border);color:var(--text-muted);background:var(--surface)}
/* taint dataflow, embedded as a collapsible block under the matched (sink) line. Renders the full
   source-to-sink path as real code lines with the tainted token highlighted, connected by
   downward flow arrows -- so you can watch the untrusted value move line by line into the call. */
.reach-flow{background:var(--surface-alt);border-top:1px dashed var(--border)}
.reach-flow-toggle{display:flex;align-items:center;gap:7px;width:100%;background:none;border:none;
  cursor:pointer;padding:7px 12px;font:inherit;font-size:.68rem;font-weight:700;text-transform:uppercase;
  letter-spacing:.04em;color:var(--text-muted);text-align:left}
.reach-flow-toggle:hover{color:var(--text-heading)}
.reach-flow-caret{width:0;height:0;border-left:4px solid transparent;border-right:4px solid transparent;
  border-top:5px solid currentColor;display:inline-block;transition:transform .15s;flex:0 0 auto}
.reach-flow[data-open="0"] .reach-flow-caret{transform:rotate(-90deg)}
.reach-flow[data-open="0"] .reach-flow-body{display:none}
.reach-flow-body{padding:8px 12px 10px 12px}
.reach-flow-step{display:flex;align-items:baseline;gap:9px}
.reach-flow-role{flex:0 0 52px;font-size:.56rem;font-weight:700;text-transform:uppercase;
  letter-spacing:.04em;color:var(--text-muted);padding-top:1px}
.reach-flow-source .reach-flow-role{color:var(--badge-pass-text)}
.reach-flow-sink .reach-flow-role{color:var(--badge-fail-text)}
.reach-flow-gut{flex:0 0 34px;text-align:right;font-family:'SFMono-Regular',Consolas,monospace;
  font-size:11px;color:var(--text-muted);user-select:none}
.reach-flow-code{flex:1;min-width:0;font-family:'SFMono-Regular',Consolas,monospace;font-size:12px;
  color:var(--text);white-space:pre-wrap;overflow-wrap:anywhere}
/* the tainted token, highlighted within its line */
.reach-flow-hl{background:var(--badge-fail-bg);color:var(--badge-fail-text);border-radius:3px;padding:0 2px;font-weight:600}
/* downward flow arrow between two code lines, aligned under the code column */
.reach-flow-arrow{width:0;height:0;margin:3px 0 3px 63px;border-left:4px solid transparent;
  border-right:4px solid transparent;border-top:5px solid var(--text-muted)}
.reach-detail{font-size:.86rem;line-height:1.5;color:var(--text)}
/* malware evidence: a red "malicious code" end node (indicator chips live on the Investigation card) */
.reach-node-mal{border-color:var(--badge-fail-text);color:var(--badge-fail-text)}
/* path strip grounded in a panel; relationship labels sit ON the connector line (panel bg cuts it).
   Centered with fixed-width connectors so the chain stays balanced (no flex-grow stretching). */
.reach-path{display:flex;align-items:center;justify-content:center;flex-wrap:nowrap;background:var(--surface-alt);
  border:1px solid var(--border);border-radius:9px;padding:16px 18px;margin:6px 0 2px;overflow:hidden;flex-shrink:0}
.reach-node{flex:0 1 auto;min-width:0;font-size:.76rem;font-weight:700;padding:5px 12px;border-radius:7px;
  border:1px solid var(--border);background:var(--surface);white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
/* the package node is the only user-controlled (possibly very long) label -> cap + ellipsis (full name on hover) */
.reach-node-pkg{max-width:230px}
.reach-node-cve{font-family:'SFMono-Regular',Consolas,monospace}
.reach-path-broken .reach-node-cve{opacity:.5}
/* gated = reached but input trusted (CVE node NOT dimmed -- the code IS reached); pending/unproven =
   undetermined / opengrep blind spot (softly greyed, not a definitive not-reachable) */
.reach-path-gated .reach-node-cve{border-color:var(--badge-warn-text)}
.reach-path-pending .reach-node-cve,.reach-path-unproven .reach-node-cve{opacity:.6}
.reach-conn{flex:0 0 108px;height:2px;background:var(--border);position:relative;margin:0 8px;align-self:center}
.reach-conn.active{background:var(--badge-fail-text)}
/* dashed line drawn as a BACKGROUND (not a border) so it stays inside the 2px box and the
   centered label aligns to it exactly -- a border-top sits above the box and reads ~2px high */
.reach-conn.broken{background:repeating-linear-gradient(90deg,var(--badge-fail-text) 0 6px,transparent 6px 12px)}
.reach-conn.dim{opacity:.35}
/* reached-but-trust-gated: solid AMBER with an arrow -- must NOT read as broken (would contradict the
   embedded taint flow). pending: neutral dashed grey (undetermined, in triage). unproven: dashed AMBER
   (opengrep found no tainted flow, but taint is intraprocedural, so it is not proof). */
.reach-conn.gate{background:var(--badge-warn-text)}
.reach-conn.pending{background:repeating-linear-gradient(90deg,var(--text-muted) 0 5px,transparent 5px 10px);opacity:.7}
.reach-conn.unproven{background:repeating-linear-gradient(90deg,var(--badge-warn-text) 0 6px,transparent 6px 12px)}
.reach-conn.active::after{content:'';position:absolute;right:-1px;top:50%;transform:translateY(-50%);
  width:0;height:0;border-top:4px solid transparent;border-bottom:4px solid transparent;border-left:6px solid var(--badge-fail-text)}
.reach-conn.gate::after{content:'';position:absolute;right:-1px;top:50%;transform:translateY(-50%);
  width:0;height:0;border-top:4px solid transparent;border-bottom:4px solid transparent;border-left:6px solid var(--badge-warn-text)}
/* label sits ON the line, centered; cap its width to the connector so a long label can't spill over
   and overlap the adjacent nodes -- it ellipsizes (full text on hover via title) instead */
.reach-conn-lbl{position:absolute;top:50%;left:50%;transform:translate(-50%,-50%);background:var(--surface-alt);
  padding:0 6px;font-size:.6rem;font-weight:600;text-transform:uppercase;letter-spacing:.04em;
  color:var(--text-muted);white-space:nowrap;line-height:1;
  max-width:104px;overflow:hidden;text-overflow:ellipsis;text-align:center;box-sizing:border-box}
.reach-sec-h{font-size:.7rem;font-weight:700;text-transform:uppercase;letter-spacing:.05em;color:var(--text-muted)}
/* the call-site picker: a section header + a dropdown to choose which site's snippet is shown */
.reach-sites-bar{display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap;margin-top:6px}
.reach-site-sel{font:inherit;font-size:.78rem;font-family:'SFMono-Regular',Consolas,monospace;padding:5px 9px;
  border:1px solid var(--border);border-radius:7px;background:var(--surface);color:var(--text);cursor:pointer;max-width:62%}
.reach-site-sel:focus{outline:none;border-color:var(--link)}
/* one call-site card shown at a time; flex:0 0 auto so the flex-column modal body never shrinks/clips it */
.reach-card{flex:0 0 auto;border:1px solid var(--border);border-radius:9px;overflow:hidden;margin-top:8px}
.reach-card-head{display:flex;align-items:center;gap:7px;padding:8px 11px;background:var(--surface-alt);
  border-bottom:1px solid var(--border);font-size:.78rem}
.reach-card-head .rl-ico{width:13px;height:13px;color:var(--text-muted);flex:0 0 auto}
.reach-card-loc{font-family:'SFMono-Regular',Consolas,monospace;color:var(--text-heading);flex:0 1 auto;min-width:0;
  overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
/* Card-header right side: the Original/Fixed pill (post-fix) + an actions kebab (Copy path / Fix
   with AI / Copy fixed code). The pill reuses the report's sliding-thumb .age-seg control. */
.reach-head-right{margin-left:auto;display:flex;align-items:center;gap:8px;flex:0 0 auto}
.reach-fix-toggle{display:flex;align-items:center}
.reach-fix-toggle[hidden]{display:none}
.reach-kebab-wrap{position:relative;flex:0 0 auto}
.reach-kebab{background:none;border:none;cursor:pointer;color:var(--text-muted);line-height:0;
  padding:3px;border-radius:6px;display:inline-flex}
.reach-kebab:hover{color:var(--link);background:var(--bg)}
.reach-kebab .rl-ico{width:16px;height:16px}
.reach-kebab-menu{position:absolute;right:0;top:calc(100% + 4px);z-index:5;min-width:150px;
  background:var(--surface);border:1px solid var(--border);border-radius:8px;padding:4px;
  box-shadow:0 6px 24px var(--shadow-md);display:flex;flex-direction:column;gap:1px}
.reach-kebab-menu[hidden]{display:none}
.reach-kebab-item{display:flex;align-items:center;gap:7px;width:100%;text-align:left;background:none;
  border:none;cursor:pointer;font:inherit;font-size:12.5px;color:var(--text);padding:7px 10px;border-radius:6px;
  white-space:nowrap}
.reach-kebab-item:hover{background:var(--bg)}
.reach-kebab-item[hidden]{display:none}
.reach-kebab-item .rl-ico{width:14px;height:14px;flex:0 0 auto;color:var(--link)}
.reach-kfix{color:var(--link);font-weight:600}
body:not(.rl-online) .reach-kfix{display:none}   /* Fix with AI needs the bridge */
.reach-kapply{color:var(--link);font-weight:600}
body:not(.rl-online) .reach-kapply{display:none}
/* the Original/Fixed pill in the reach header is a touch smaller than the chart's Staleness control */
.reach-fix-toggle .age-seg-btn{padding:3px 13px;font-size:.74rem}
/* notification bar: below the header, before the code; only while the LLM is working / on error */
.reach-fix-status{display:flex;align-items:center;gap:7px;font-size:12px;color:var(--text-muted);
  padding:8px 12px;background:var(--surface-alt);border-bottom:1px solid var(--border);font-style:italic}
.reach-fix-status[hidden]{display:none}
.reach-fix-status::before{content:"";width:11px;height:11px;flex:0 0 auto;border-radius:50%;
  border:2px solid var(--border);border-top-color:var(--link);animation:reach-spin .7s linear infinite}
.reach-fix-status.err{color:var(--sev-c-text);font-style:normal}
.reach-fix-status.err::before{display:none}
.reach-fix-status.ok{color:var(--text);font-style:normal}
.reach-fix-status.ok::before{display:none}
.reach-fix-status.ok .rl-ico{width:14px;height:14px}
@keyframes reach-spin{to{transform:rotate(360deg)}}
/* AI-response bar: sits under the header (the progress-tracker slot), collapsible via the chevron */
.reach-fix-note{background:var(--surface-alt);border-bottom:1px solid var(--border)}
.reach-fix-note[hidden]{display:none}
.reach-fix-note-toggle{display:flex;align-items:center;gap:7px;width:100%;background:none;border:none;
  cursor:pointer;font:inherit;font-size:11px;font-weight:700;letter-spacing:.04em;text-transform:uppercase;
  color:var(--text-muted);padding:8px 12px}
.reach-fix-note-toggle:hover{color:var(--text)}
.reach-fix-note-toggle .rl-ico{width:13px;height:13px;flex:0 0 auto;transform:rotate(90deg);transition:transform .15s}
.reach-fix-note.collapsed .reach-fix-note-toggle .rl-ico{transform:rotate(0)}
.reach-fix-note-body{padding:2px 14px 12px}
.reach-fix-note.collapsed .reach-fix-note-body{display:none}
.reach-fix-panel{padding:0}   /* holds the Fixed .reach-code, styled exactly like the Original tab */
.reach-fix-panel[hidden]{display:none}
/* explanation: rendered Markdown, so style its inline elements; the note body provides the inset */
.reach-fix-expl{font-size:12.5px;line-height:1.55;color:var(--text)}
.reach-fix-expl>*:first-child{margin-top:0}
.reach-fix-expl>*:last-child{margin-bottom:0}
.reach-fix-expl p{margin:0 0 8px}
.reach-fix-expl ul,.reach-fix-expl ol{margin:0 0 8px;padding-left:20px}
.reach-fix-expl li{margin-bottom:3px}
.reach-fix-expl code{font-family:'SFMono-Regular',Consolas,monospace;font-size:.92em;
  background:var(--bg);border:1px solid var(--border-faint);border-radius:4px;padding:0 4px}
.reach-fix-expl strong{font-weight:650;color:var(--text-heading)}
.reach-fix-expl a{color:var(--link)}
.reach-code{font-family:'SFMono-Regular',Consolas,monospace;font-size:12px;line-height:1.6;
  background:var(--surface);overflow-x:auto}
.reach-ln{display:flex}
.reach-ln-hit{background:var(--badge-fail-bg)}
.reach-gut{flex:0 0 46px;text-align:right;padding:0 10px;color:var(--text-muted);user-select:none;
  border-right:1px solid var(--border-faint)}
.reach-ln-hit .reach-gut{color:var(--badge-fail-text);font-weight:700}
.reach-src{padding:0 12px;white-space:pre;color:var(--text)}
.reach-nosrc{padding:9px 12px;font-size:.78rem;color:var(--text-muted);font-style:italic}
.reach-empty p{font-size:.84rem;line-height:1.5;color:var(--text);margin:6px 0 0}
.pkg-version-kebab.is-idle{opacity:.4}
/* No-alternates version display: same SHAPE as the dropdown trigger (visual consistency) but clearly
   GRAYED OUT + inert -- not the `.pkg-vsel-trigger` class (so the open-menu click handler ignores it),
   muted text/border, cursor default, faded caret -> signals "disabled, nothing to click". */
.pkg-vsel-static{display:inline-flex;align-items:center;gap:12px;font:inherit;background:transparent;
  border:1px solid var(--border-faint);border-radius:7px;padding:6px 12px;color:var(--text-muted);
  min-width:340px;cursor:default;opacity:.7}
.pkg-vsel-static .vo-role,.pkg-vsel-static .vo-ver{color:var(--text-muted)}   /* not link blue -> not clickable-looking */
.pkg-vsel-static svg{width:14px;height:14px;margin-left:auto;flex-shrink:0;opacity:.3;transform:rotate(90deg)}
/* version-status text (colour-coded, no box) */
.pkg-vrisk,.pkg-vok{font-size:.74rem;font-weight:600;white-space:nowrap}
.pkg-vrisk{color:var(--sev-h-text)}
.pkg-vrisk-crit{color:var(--sev-c-text)}   /* outdated (no update in years) -> red, not just behind-orange */
.pkg-vok{color:var(--badge-pass-text)}
/* alternate-version preview panels are read-only: hide interactive affordances */
.pkg-vpanel-preview .rl-kebab,.pkg-vpanel-preview .rl-bulk,.pkg-vpanel-preview .rl-bulk-row{display:none}
/* Read-only preview (alternate version) CVE checkboxes stay visible but are `disabled` and set to
   the native `indeterminate` (dash) state via JS -- they read as greyed "not applicable" boxes. No
   cursor override: this is an intentional read-only state, not a blocked action. */
.dep-chain{font-size:.83rem;color:var(--text-muted);margin-top:1px;display:flex;align-items:baseline;
  flex-wrap:wrap;gap:5px}
/* Prose, chips and notes share ONE baseline (a chip box centred on the row sits its glyphs 2.5px
   above the prose); icons and arrows centre on that line; every chip is one 15px box. */
.dep-chain .rl-emoji,.dep-chain .rl-ico{align-self:center}
.dep-chain .dc-line,.dc-also{display:inline-flex;align-items:baseline;flex-wrap:wrap;gap:4px;min-width:0}
.dep-chain a,.dep-node{display:inline-flex;align-items:baseline}
.dep-chain code{line-height:1.15}
.dep-chain-path{padding-left:23px}
.dc-also::before{content:"·";margin-left:1px;opacity:.4}
.dc-also a{color:var(--link);text-decoration:none}
.dc-also a code{color:var(--link)}
.dc-also a:hover{text-decoration:underline}
.dc-scope{display:inline-flex;align-items:baseline;flex-wrap:wrap;gap:4px;min-width:0}
.dc-scope::before{content:"·";margin-left:1px;opacity:.4}
/* an "{icon} {code/text}" cell -> vertically centre the emoji/SVG icon with the chip (the emoji's
   baseline nudge otherwise leaves it sitting low next to an inline-block code chip). */
.rl-iconcell{display:inline-flex;align-items:center;gap:6px;min-width:0;vertical-align:middle}
.pkg-card-body{padding:16px 20px}
.impl-label{font-size:.72rem;font-weight:700;text-transform:uppercase;letter-spacing:.07em;color:var(--text-muted);margin-bottom:8px}
.impl-files{list-style:none;padding:0;margin:0 0 16px;display:grid;grid-template-columns:max-content 1fr;gap:5px 14px;align-items:baseline}
.impl-files li{display:contents}
.impl-files li code{font-size:.86rem;white-space:nowrap}
.impl-change{font-size:.82rem;color:var(--text-muted)}
.impl-test-result{display:flex;align-items:center;gap:12px;flex-wrap:wrap}
.impl-test-counts{font-size:.88rem}
.impl-test-suite{font-size:.78rem;color:var(--text-muted);padding:1px 7px;border:1px solid var(--border);border-radius:4px}
.dtl-meta{font-size:.83rem;color:var(--text-muted);margin:0 0 10px;display:flex;flex-wrap:wrap;align-items:baseline;line-height:1.9}
.dtl-meta-item+.dtl-meta-item::before{content:"·";margin:0 8px;opacity:.4}
.dtl-meta-key{font-weight:600;margin-right:3px}
.dtl-extra{font-size:.82rem;color:var(--text-muted);margin:0 0 10px;display:flex;flex-direction:column;gap:3px}
.finding-desc{font-size:.87rem;color:var(--text);margin:0 0 12px;padding:6px 12px 6px 10px;border-left:3px solid var(--border);line-height:1.5}
.finding-rem{font-size:.87rem;margin-top:12px;padding-top:10px;border-top:1px solid var(--border)}
.finding-blocker{font-size:.84rem;color:var(--sev-c-text);margin-top:6px;padding:6px 10px;background:var(--sev-c-bg);border-radius:6px;border:1px solid var(--sev-c-bdr)}
.cve-detail-v2{display:flex}
.cvd-left{width:220px;min-width:220px;padding:14px 16px;background:var(--surface-alt);border-right:2px solid var(--border);flex-shrink:0}
.cvd-score-big{display:flex;align-items:baseline;gap:3px;margin-bottom:1px}
.cvd-score-num{font-size:2.2rem;font-weight:800;line-height:1}
.cvd-score-denom{font-size:.9rem;font-weight:600;color:var(--text-muted)}
.cvd-score-big .safe-ov{align-self:center;margin-left:8px}
.cvd-score-label{font-size:.72rem;font-weight:700;color:var(--text-muted);letter-spacing:.02em}
.cvd-vec{text-decoration:underline dotted var(--text-muted);text-underline-offset:3px;cursor:help}
.cvd-av-head{font-size:.65rem;font-weight:700;text-transform:uppercase;letter-spacing:.07em;color:var(--text-muted);margin:10px 0 5px}
.cvd-av-grid{display:grid;grid-template-columns:1fr 1fr;gap:5px 6px}
.cvd-av-item{font-size:.74rem}
.cvd-av-key{color:var(--text-muted);font-size:.67rem;display:block}
.cvd-av-val{font-weight:700}
.cvd-av-val.bad{color:var(--sev-c-text)}
.cvd-av-val.med{color:var(--sev-m-text)}
.cvd-av-val.good{color:var(--text-muted)}
.cvd-right{flex:1;display:flex;flex-direction:column;min-width:0}
.cvd-row{display:flex;align-items:flex-start;padding:9px 14px;border-bottom:1px solid var(--border-faint)}
.cvd-row-label{font-size:.64rem;font-weight:700;text-transform:uppercase;letter-spacing:.06em;color:var(--text-muted);width:110px;min-width:110px;padding-top:3px;flex-shrink:0}
.cvd-row-body{flex:1;font-size:.84rem;line-height:1.5;min-width:0}
.cvd-ver-box{display:inline-flex;align-items:center;padding:1px 9px;border-radius:5px;font-family:'SFMono-Regular',Consolas,monospace;font-weight:700;font-size:.83rem}
.cvd-ver-inst{background:var(--sev-h-bg);color:var(--sev-h-text);border:1px solid var(--sev-h-bdr)}
.cvd-ver-fix{background:var(--badge-pass-bg);color:var(--badge-pass-text);border:1px solid var(--badge-pass-text)}
.cvd-ver-range{color:var(--text-muted);font-size:.77rem;margin-left:8px}
.cvd-reach-dot{display:inline-block;width:6px;height:6px;border-radius:50%;margin-right:5px;vertical-align:1px}
.cvd-reach-dot.bad{background:var(--risk-exploitable-text)}
.cvd-reach-dot.ok{background:var(--risk-notreach-text)}
.cvd-reach-state{font-weight:700}
.cvd-reach-state.bad{color:var(--risk-exploitable-text)}
.cvd-reach-state.ok{color:var(--risk-notreach-text)}
.cvd-sites{display:flex;flex-wrap:wrap;gap:4px;margin-top:5px}
.cvd-sites-inline{display:inline-flex;margin:0;vertical-align:middle}
.cvd-site{font-family:'SFMono-Regular',Consolas,monospace;font-size:.77rem;background:var(--code-bg);color:var(--code-text);padding:1px 6px;border-radius:3px}
button.cvd-site-link{border:1px solid transparent;cursor:pointer;font-weight:inherit}
button.cvd-site-link:hover{border-color:var(--link);color:var(--link)}
button.cvd-site-more{background:transparent;font-style:italic;color:var(--text-muted)}
button.cvd-site-more:hover{color:var(--link)}
.cvd-assessment{border-left:3px solid var(--callout-inv-bdr);padding-left:10px;font-size:.84rem;line-height:1.55}
.cvd-remediation{border-left:3px solid var(--border);padding-left:10px;font-size:.84rem;line-height:1.55}
.cvd-remediation.pending{border-left-color:var(--badge-warn-text)}
.cvd-remediation.resolved{border-left-color:var(--badge-pass-text)}
.cvd-remediation.blocked{border-left-color:var(--badge-fail-text)}
.cvd-rem-line{margin-left:9px}
.cvd-rem-line .cvd-ver-box{margin-left:3px}
.cvd-acceptance{margin-top:8px;padding:6px 10px;border-radius:5px;background:var(--surface-alt);border:1px solid var(--border-faint);font-size:.81rem}
.cvd-acceptance-stmt{color:var(--text);font-style:italic;line-height:1.45;margin-bottom:3px}
.cvd-acceptance-meta{color:var(--text-muted);font-size:.76rem}
.cvd-bottom{display:flex;align-items:center;gap:8px;padding:10px 14px;margin-top:auto;flex-wrap:wrap}
.cvd-rem-label{font-size:.68rem;font-weight:700;text-transform:uppercase;letter-spacing:.05em;color:var(--text-muted);flex-shrink:0}
.cvd-status{display:inline-block;padding:2px 9px;border-radius:4px;font-size:.68rem;font-weight:800;text-transform:uppercase;letter-spacing:.05em;flex-shrink:0}
.cvd-status.pending{background:var(--badge-warn-bg);color:var(--badge-warn-text)}
.cvd-status.resolved{background:var(--badge-pass-bg);color:var(--badge-pass-text)}
.cvd-status.blocked{background:var(--badge-fail-bg);color:var(--badge-fail-text)}
.cvd-status.accepted{background:var(--surface-alt);color:var(--text-muted);border:1px solid var(--border)}
.cvd-status.deferred{background:var(--surface-alt);color:var(--text-muted);border:1px solid var(--border)}
.cvd-bottom-text{flex:1;font-size:.84rem;color:var(--text);min-width:0}
.cvd-advisory-btn{flex-shrink:0;padding:5px 13px;border-radius:6px;border:1px solid var(--border);background:var(--surface);color:var(--text-muted);font-size:.79rem;font-weight:600;cursor:pointer;font-family:inherit;text-decoration:none;display:inline-block;line-height:1.6}
.cvd-advisory-btn:hover{border-color:var(--text-muted);color:var(--text)}
.report-footer{margin-top:48px;padding-top:14px;border-top:1px solid var(--border);font-size:.8rem;color:var(--text-muted)}
th.sortable,.pkg-vsel-head .sortable{cursor:pointer;user-select:none;white-space:nowrap}
th.sortable:hover,.pkg-vsel-head .sortable:hover{opacity:.8}
th.sortable::after,.pkg-vsel-head .sortable::after{content:'';display:inline-block;width:11px;height:11px;margin-left:6px;opacity:.35;vertical-align:-1px;background:currentColor;-webkit-mask:var(--sort-ms) center/contain no-repeat;mask:var(--sort-ms) center/contain no-repeat;--sort-ms:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24'%3E%3Cpath d='M12 5.83L15.17 9l1.41-1.41L12 3 7.41 7.59 8.83 9 12 5.83zm0 12.34L8.83 15l-1.41 1.41L12 21l4.59-4.59L15.17 15 12 18.17z'/%3E%3C/svg%3E")}
th.sort-asc::after,.pkg-vsel-head .sort-asc::after{opacity:.9;--sort-ms:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24'%3E%3Cpath d='M4 12l1.41 1.41L11 7.83V20h2V7.83l5.58 5.59L20 12l-8-8z'/%3E%3C/svg%3E")}
th.sort-desc::after,.pkg-vsel-head .sort-desc::after{opacity:.9;--sort-ms:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24'%3E%3Cpath d='M20 12l-1.41-1.41L13 16.17V4h-2v12.17l-5.58-5.59L4 12l8 8z'/%3E%3C/svg%3E")}
.safe-section{margin-bottom:16px}
.safe-title{font-size:.78rem;font-weight:700;text-transform:uppercase;letter-spacing:.07em;color:var(--text-muted);margin-bottom:10px}
.safe-grid{display:grid;grid-template-columns:repeat(3,1fr);gap:6px 16px;margin-bottom:4px}
.safe-col-header{font-size:.7rem;font-weight:700;text-transform:uppercase;letter-spacing:.07em;color:var(--text-muted);margin-bottom:6px}
.safe-card{display:flex;align-items:stretch;border-radius:6px;overflow:hidden;border:1px solid var(--border);margin-bottom:6px}
.safe-card:last-child{margin-bottom:0}
.safe-card.pass{border-color:#3a9a4a}
.safe-card.warning{border-color:#c96d00}
.safe-card.fail{border-color:#c53030}
.safe-card.neutral{border-color:var(--border)}
.safe-card-disabled{opacity:.9}
.safe-card-disabled .safe-cat-label{color:var(--text-muted)}
.safe-icon-box{width:44px;min-width:44px;display:flex;align-items:center;justify-content:center;color:#fff}
.safe-icon-box.pass{background:#1a7f37}
.safe-icon-box.warning{background:#c96d00}
.safe-icon-box.fail{background:#c53030}
.safe-icon-box.neutral{background:#6e7681;color:#fff}
[data-theme="dark"] .safe-icon-box.neutral{background:#484f58}
.safe-cat-body{padding:7px 10px;flex:1}
.safe-cat-name{font-size:.83rem;font-weight:600;color:var(--text-heading);line-height:1.2}
.safe-cat-label{font-size:.74rem;color:var(--text-muted);line-height:1.3;margin-top:2px}
.safe-card-full{margin-top:6px}
.safe-ov{display:inline-flex;align-items:center;margin-left:5px;vertical-align:middle;cursor:help;opacity:.55;line-height:1;flex-shrink:0}
.pol-usermark{display:inline-flex;align-items:center;margin-left:6px;vertical-align:middle;opacity:.55;line-height:1;flex-shrink:0;position:relative;top:-2px}
.pol-usermark .rl-ico{width:13px;height:13px;display:block}
.policy-table .safe-ov{position:relative;top:-2px}
.callout-txt .safe-ov{position:relative;top:-2px}
.safe-ov:hover{opacity:1}
.safe-ov .rl-ico,.warn-info .rl-ico{width:13px;height:13px;display:block}
.override-tip{position:fixed;z-index:500;background:var(--surface);border:1px solid var(--border);border-radius:8px;padding:10px 14px;font-size:.78rem;line-height:1.55;box-shadow:0 4px 16px var(--shadow-md);max-width:380px;pointer-events:none;display:none}
.override-tip.visible{display:block}
/* the purl tooltip is interactive (hover to reach the copy button); the override tip stays passive */
.override-tip-interactive{pointer-events:auto}
.purl-tip-head{display:flex;align-items:center;gap:10px;justify-content:space-between}
.purl-tip-head .override-tip-change{margin-bottom:0;padding-bottom:0;border-bottom:none;flex:1;min-width:0}
.purl-copy{flex:0 0 auto;display:inline-flex;align-items:center;justify-content:center;width:24px;height:24px;
  padding:0;border:1px solid var(--border);border-radius:6px;background:var(--bg);color:var(--text-muted);cursor:pointer;
  transition:color .12s,border-color .12s}
.purl-copy:hover{color:var(--link);border-color:var(--link)}
.purl-copy.copied{color:var(--badge-pass-text);border-color:var(--badge-pass-text)}
.purl-copied{align-self:center;color:var(--badge-pass-text);font-size:.72rem;font-weight:700;white-space:nowrap}
.purl-copied[hidden]{display:none}
.override-tip-row{display:flex;gap:8px;margin-bottom:3px}
.override-tip-row:last-child{margin-bottom:0}
.override-tip-key{font-weight:700;color:var(--text-muted);flex-shrink:0;min-width:52px}
.override-tip-val{color:var(--text);word-break:break-word}
.override-tip-change{font-weight:700;color:var(--text-heading);margin-bottom:7px;padding-bottom:7px;border-bottom:1px solid var(--border-faint)}
.override-tip-adj .override-tip-key{min-width:104px}
.override-tip-why{font-size:.76rem;color:var(--text-muted)}
.override-tip-table{border-collapse:collapse;width:100%;margin-top:2px}
.override-tip-table td{padding:4px 10px 4px 0;border-top:1px solid var(--border-faint);color:var(--text);vertical-align:baseline}
.override-tip-table tr:first-child td{border-top:none}
.override-tip-table td:last-child{padding-right:0}
.override-tip-code{font-family:'SFMono-Regular',Consolas,monospace;font-size:.74rem;color:var(--text-muted)}
.override-tip-label{font-weight:700;color:var(--text-muted);white-space:nowrap}
@media(max-width:700px){.safe-grid{grid-template-columns:1fr 1fr}}
@media(max-width:420px){.safe-grid{grid-template-columns:1fr}}
@media(prefers-color-scheme:dark){html:not([data-theme="light"]){color-scheme:dark}}
@media print{body{background:white}.report{max-width:none;margin:0;padding:0}.pkg-card{box-shadow:none;break-inside:avoid}.top-ctrls{display:none}}
.deptree-btn{background:none;border:none;cursor:pointer;font-size:.9rem;opacity:.45;padding:0 4px;line-height:1;vertical-align:middle}
.deptree-btn:hover{opacity:1}
.paths-more{font-size:.72rem;color:var(--text-muted);margin-left:4px;line-height:1.15}
.dt-modal{display:none;position:fixed;inset:0;z-index:600;background:rgba(0,0,0,.45);align-items:center;justify-content:center}
.dt-modal.open{display:flex}
.dt-dialog{background:var(--surface);border:1px solid var(--border);border-radius:12px;width:min(860px,95vw);max-height:82vh;display:flex;flex-direction:column;box-shadow:0 8px 32px var(--shadow-md);overflow:hidden}
.dt-header{display:flex;align-items:center;justify-content:space-between;padding:12px 16px;border-bottom:1px solid var(--border);flex-shrink:0}
.dt-title{font-weight:700;font-size:.9rem;color:var(--text-heading)}
.dt-controls{display:flex;gap:6px}
.dt-ctrl-btn{font-size:.78rem;padding:3px 10px;border-radius:6px;border:1px solid var(--border);background:var(--surface);color:var(--text-muted);cursor:pointer;font-family:inherit}
.dt-ctrl-btn:hover{background:var(--surface-alt);color:var(--text)}
.dt-ctrl-btn.active{background:var(--surface-alt);color:var(--text);border-color:var(--text-muted)}
.dt-purl{display:block;padding:6px 16px 4px;font-size:.76rem;color:var(--text-muted);background:var(--surface-alt);flex-shrink:0;font-family:'SFMono-Regular',Consolas,monospace}
.dt-pkg-meta:not(:empty){display:flex;gap:14px;flex-wrap:wrap;padding:2px 16px 7px;background:var(--surface-alt);border-bottom:1px solid var(--border-faint);font-size:.76rem;color:var(--text-muted);flex-shrink:0}
.dt-body{overflow:auto;flex:1;padding:14px 16px}
.dt2-tree{padding:2px 0}
/* Standalone dependency-tree view's page chrome (the --dependency-tree render mode).
   Unused by the full report. */
.dt-standalone{border:1px solid var(--border);border-radius:12px;background:var(--surface);overflow:hidden}
.dt-standalone .dt-body{overflow:visible}
.dt2-manifest{display:flex;align-items:center;gap:8px;padding:7px 10px;border-radius:8px;background:var(--surface-alt);border:1px solid var(--border);margin-bottom:4px;font-size:.84rem;font-weight:600;color:var(--text-heading);font-family:'SFMono-Regular',Consolas,monospace}
.dt2-children{margin-left:10px;padding-left:14px;position:relative;clip-path:inset(0 -3px)}
.dt2-children::before{content:'';position:absolute;left:0;top:0;width:1.5px;height:var(--dt-line-h,9999px);background:var(--border-faint)}
.dt2-node{position:relative}
.dt2-node>.dt2-row{position:relative}
.dt2-node>.dt2-row::before{content:'';position:absolute;left:-14px;top:50%;transform:translateY(-50%);width:10px;height:1.5px;background:var(--border-faint)}
.dt2-row{display:flex;align-items:center;gap:5px;padding:2px 6px;border-radius:5px;min-height:24px;font-size:.8rem;cursor:default;margin:1px 0}
.dt2-row[data-anchor]{cursor:pointer}
.dt2-row[data-anchor] .dt2-name:not(.dt2-r):not(.dt2-w){color:var(--link)}
.dt2-row[data-anchor]:hover .dt2-name{text-decoration:underline}
.dt2-row:hover{background:var(--surface-alt)}
.dt2-row.dt2-target{background:var(--signal-bg);border:1px solid var(--signal-bdr);margin:0 -1px}
.dt2-icon{flex-shrink:0;font-size:.8rem;line-height:1}
.dt2-icon .rl-ico{width:14px;height:14px;vertical-align:middle}
.dt2-pill .rl-ico{width:11px;height:11px;vertical-align:-1px}
.dt2-manifest .rl-ico{width:15px;height:15px;vertical-align:-2px}
.dt2-name{font-family:'SFMono-Regular',Consolas,monospace;flex:1;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;color:var(--text)}
.dt2-name.dt2-r{color:var(--sev-c-text)}
.dt2-name.dt2-w{color:var(--sev-m-text)}
.dt2-pill{font-size:.65rem;font-weight:700;padding:0 5px;border-radius:3px;white-space:nowrap;flex-shrink:0;line-height:1.6}
.dt2-pr{background:var(--sev-c-bg);color:var(--sev-c-text);border:1px solid var(--sev-c-bdr)}
.warn-info{display:inline-flex;align-items:center;color:var(--text-muted);cursor:help;margin-left:5px;opacity:.65;user-select:none;vertical-align:middle;line-height:1;flex-shrink:0}
.warn-info:hover{opacity:1}
.dt2-pm{background:var(--sev-l-bg);color:var(--sev-l-text);border:1px solid var(--sev-l-bdr)}
.dt2-pa{background:var(--badge-pass-bg);color:var(--badge-pass-text)}
.age-card{background:var(--surface);border:1px solid var(--border);border-radius:10px;margin:16px 0;overflow:hidden}
.age-card-head{display:flex;align-items:center;gap:10px;padding:12px 18px;border-bottom:1px solid var(--border);flex-wrap:nowrap}
.age-card-title{font-size:.95rem;font-weight:700;color:var(--text-heading);white-space:nowrap;flex-shrink:0}
.age-card-sep{color:var(--border);user-select:none;flex-shrink:0}
/* single no-wrap row: title/summary/control hold their size; only the (least-critical) median
   headline truncates with an ellipsis when the row gets tight, so nothing wraps to a second line */
.age-card-median{font-size:.82rem;color:var(--text-muted);white-space:nowrap;min-width:0;overflow:hidden;text-overflow:ellipsis}
#age-lens-summary{flex-shrink:0;overflow:visible}
.age-card-body{padding:16px 18px 10px}
/* No hover opacity change: mutating a bar re-rasterizes the WHOLE atomic SVG (the tooltip already
   names the hovered year), so the SVG stays static and never repaints while the mouse moves. */
.age-bar{cursor:pointer}
.age-tip{display:none;position:fixed;left:0;top:0;will-change:transform;z-index:200;background:var(--surface);border:1px solid var(--border);border-radius:8px;padding:12px 14px;min-width:200px;max-width:260px;box-shadow:0 4px 16px rgba(0,0,0,.12);pointer-events:none;font-size:.82rem}
.age-tip-year{font-size:.72rem;font-weight:700;text-transform:uppercase;letter-spacing:.07em;color:var(--text-muted);margin-bottom:2px}
.age-tip-count{font-size:.92rem;font-weight:700;color:var(--text-heading);margin-bottom:6px}
.age-tip-sep{border:none;border-top:1px solid var(--border);margin:6px 0}
.age-tip-label{font-size:.68rem;font-weight:800;text-transform:uppercase;letter-spacing:.08em;color:var(--text-muted);margin-bottom:6px}
.age-tip-table{width:100%;border-collapse:collapse;margin-top:4px}
.age-tip-table td{padding:2px 0;vertical-align:middle;white-space:nowrap;font-size:.82rem}
.age-tip-table td:nth-child(2){padding:0 8px;color:var(--text-muted)}
.lc-chart{position:relative;padding:4px 0}
.lc-row-boxes{display:grid;grid-template-columns:repeat(4,1fr);gap:8px;position:relative;z-index:1}
.lc-box{border:1px solid var(--border);border-radius:8px;padding:10px 12px;background:var(--surface);font-size:.82rem;min-height:58px}
.lc-box-empty{display:flex;align-items:center;justify-content:center}
.lc-none{color:var(--text-muted);font-weight:600;font-size:.88rem}
.lc-count{font-weight:800;font-size:1rem;color:var(--text-heading);padding-bottom:6px;margin-bottom:6px;text-align:center;border-bottom:1px solid var(--border)}
.lc-fix{font-weight:500;color:var(--text-muted);font-size:.82rem}
.lc-cve-id{font-size:.76rem;font-family:'SFMono-Regular',Consolas,monospace;color:var(--link);text-decoration:none}.lc-cve-id:hover{text-decoration:underline}
.lc-sev{font-size:.65rem;font-weight:800;padding:1px 0;border-radius:3px;flex-shrink:0;width:18px;text-align:center;display:inline-block}
.lc-sev-c{background:var(--sev-c-bg);color:var(--sev-c-text);border:1px solid var(--sev-c-bdr)}
.lc-sev-h{background:var(--sev-h-bg);color:var(--sev-h-text);border:1px solid var(--sev-h-bdr)}
.lc-sev-m{background:var(--sev-m-bg);color:var(--sev-m-text);border:1px solid var(--sev-m-bdr)}
.lc-sev-l{background:var(--sev-l-bg);color:var(--sev-l-text);border:1px solid var(--sev-l-bdr)}
.lc-more{font-size:.72rem;color:var(--text-muted);margin-top:2px}
.lc-row-stems{display:grid;grid-template-columns:repeat(4,1fr);position:relative;z-index:1}
.lc-stem{display:flex;justify-content:center}.lc-stem::after{content:'';width:1px;height:14px;background:var(--border);display:block}
.lc-row-axis{height:3px;background:var(--text-heading);position:relative;margin:0;z-index:1}
.lc-row-axis::before{content:'';position:absolute;left:-5px;top:50%;transform:translateY(-50%);width:10px;height:10px;border-radius:50%;background:var(--text-heading)}
.lc-row-axis::after{content:'';position:absolute;right:-10px;top:50%;transform:translateY(-50%);width:0;height:0;border-top:6px solid transparent;border-bottom:6px solid transparent;border-left:10px solid var(--text-heading)}
.lc-dots{display:grid;grid-template-columns:repeat(4,1fr);position:absolute;top:50%;transform:translateY(-50%);left:0;right:0}
.lc-dot{display:flex;justify-content:center}.lc-dot::after{content:'';width:10px;height:10px;border-radius:50%;background:var(--text-heading);display:block}
.lc-row-labels{display:grid;grid-template-columns:repeat(4,1fr);margin-top:10px;position:relative;z-index:1}
.lc-label-col{display:flex;align-items:center;justify-content:center;gap:3px;font-size:.78rem;color:var(--text-muted);padding:0 6px}
.lc-cve-row{display:flex;align-items:center;gap:5px;margin-bottom:2px;cursor:default}
.lc-tip{display:none;position:fixed;left:0;top:0;will-change:transform;z-index:300;background:var(--surface);border:1px solid var(--border);border-radius:8px;min-width:230px;max-width:300px;box-shadow:0 6px 24px rgba(0,0,0,.18);pointer-events:none;overflow:hidden;font-size:.82rem}
.lc-tip-head{padding:8px 14px;font-size:.7rem;font-weight:800;text-transform:uppercase;letter-spacing:.07em;color:#fff;text-align:center}
.lc-tip-head-c{background:var(--sev-c-bar)}.lc-tip-head-h{background:var(--sev-h-bar)}.lc-tip-head-m{background:var(--sev-m-bar)}.lc-tip-head-l{background:var(--sev-l-bar)}
.lc-tip-body{padding:10px 14px}
.lc-tip-cve{font-weight:700;font-size:.88rem;color:var(--text-heading);margin-bottom:2px}
.lc-tip-label{color:var(--text-muted);font-size:.76rem;line-height:1.4;margin-bottom:6px}
.lc-tip-sep{border:none;border-top:1px solid var(--border);margin:7px 0}
.lc-tip-row{display:flex;justify-content:space-between;gap:8px;margin-bottom:3px;font-size:.76rem}
.lc-tip-key{color:var(--text-muted);white-space:nowrap}
.lc-tip-val{font-weight:600;color:var(--text);text-align:right}
.lc-tip-notes{font-size:.72rem;color:var(--text-muted);margin-top:4px;line-height:1.35;font-style:italic}
/* package-age chart controls (top-right of the card header): segmented Staleness/Security + Stage dropdown */
.age-controls{display:flex;align-items:center;gap:12px;margin-left:auto;flex-shrink:0}
/* sliding-thumb segmented control: a highlight pill (inset on all sides, so it's a slightly smaller
   rectangle than its half) slides between the two options on toggle */
.age-seg{position:relative;display:grid;grid-template-columns:1fr 1fr;border:1px solid var(--border);
  border-radius:8px;background:var(--surface);padding:3px}
.age-seg-thumb{position:absolute;top:3px;bottom:3px;left:3px;width:calc(50% - 6px);background:var(--primary);
  border-radius:6px;z-index:0;transition:transform .24s cubic-bezier(.4,0,.2,1)}
.age-seg[data-active="0"] .age-seg-thumb{transform:translateX(0)}
.age-seg[data-active="1"] .age-seg-thumb{transform:translateX(calc(100% + 6px))}
.age-seg-btn{position:relative;z-index:1;font-size:.78rem;font-weight:600;padding:5px 16px;border:none;
  background:transparent;color:var(--text-muted);cursor:pointer;font-family:inherit;line-height:1.5;
  text-align:center;white-space:nowrap;transition:color .18s}
.age-seg-btn:hover:not(:disabled):not(.active){color:var(--text)}
.age-seg-btn.active{color:#fff}
.age-seg-btn:disabled{opacity:.4;cursor:not-allowed}
.age-stage{display:inline-flex;align-items:center;gap:6px;font-size:.76rem;color:var(--text-muted)}
.age-stage select{font-family:inherit;font-size:.76rem;padding:4px 8px;border-radius:6px;border:1px solid var(--border);background:var(--surface);color:var(--text);cursor:pointer}
.age-stage.is-disabled{opacity:.4}
.age-stage select:disabled{cursor:not-allowed}
/* staleness legend (shown only in the Staleness view) */
.age-legend{display:flex;flex-wrap:wrap;justify-content:center;gap:16px;padding:6px 2px 0;font-size:.72rem;color:var(--text-muted)}
.age-leg{display:inline-flex;align-items:center;gap:5px}
.age-leg i{width:10px;height:10px;border-radius:2px;display:inline-block;flex-shrink:0}
.lic-bar{display:flex;height:8px;border-radius:4px;overflow:hidden;margin-bottom:10px;background:var(--border)}
.lic-seg-public-domain{background:var(--lic-public-domain);flex-shrink:0}
.lic-seg-permissive{background:var(--lic-permissive);flex-shrink:0}
.lic-seg-weak-copyleft{background:var(--lic-weak-copyleft);flex-shrink:0}
.lic-seg-copyleft{background:var(--lic-copyleft);flex-shrink:0}
.lic-seg-freeware{background:var(--lic-freeware);flex-shrink:0}
.lic-seg-freemium{background:var(--lic-freemium);flex-shrink:0}
.lic-seg-shareware{background:var(--lic-shareware);flex-shrink:0}
.lic-seg-non-commercial{background:var(--lic-non-commercial);flex-shrink:0}
.lic-seg-proprietary{background:var(--lic-proprietary);flex-shrink:0}
.lic-seg-unknown{background:var(--lic-unknown);flex-shrink:0}
.lic-stats{display:flex;align-items:center;gap:6px;font-size:.82rem;color:var(--text-muted);margin-bottom:14px;flex-wrap:wrap}
.lic-dot{width:8px;height:8px;border-radius:50%;display:inline-block;flex-shrink:0}
.lic-dot-public-domain{background:var(--lic-public-domain)}
.lic-dot-permissive{background:var(--lic-permissive)}
.lic-dot-weak-copyleft{background:var(--lic-weak-copyleft)}
.lic-dot-copyleft{background:var(--lic-copyleft)}
.lic-dot-freeware{background:var(--lic-freeware)}
.lic-dot-freemium{background:var(--lic-freemium)}
.lic-dot-shareware{background:var(--lic-shareware)}
.lic-dot-non-commercial{background:var(--lic-non-commercial)}
.lic-dot-proprietary{background:var(--lic-proprietary)}
.lic-dot-unknown{background:var(--lic-unknown)}
.lic-stat-sep{margin:0 6px;color:var(--border)}
.lic-group-row td{background:var(--surface-alt);padding:5px 12px;font-size:.7rem;font-weight:700;text-transform:uppercase;letter-spacing:.07em;color:var(--text-muted);border-bottom:1px solid var(--border)}
table.pkg-table.lic-table{margin-top:8px;margin-bottom:0}
table.pkg-table.lic-table th:last-child,table.pkg-table.lic-table td.lic-col{width:1%;white-space:nowrap;text-align:right}
table.pkg-table.lic-table td.cve-detail-cell{width:auto;white-space:normal}
table.pkg-table.lic-table tbody tr:last-child td,
table.pkg-table.lic-table tbody tr:nth-last-child(2):has(+tr[hidden]) td{border-bottom:none}
.lic-lic-tag{font-size:.72rem;color:var(--text-muted);background:var(--code-bg);padding:1px 6px;border-radius:3px;white-space:nowrap}
.inv-indicators{display:flex;flex-wrap:wrap;gap:5px;margin:2px 0 4px}
.inv-ind{font-size:.68rem;font-weight:600;padding:2px 8px;border-radius:9px;border:1px solid var(--callout-inv-bdr);background:transparent;color:var(--text);white-space:nowrap;letter-spacing:.01em}
.inv-files-list{margin-top:6px}
.inv-file-row{padding:5px 0;border-top:1px solid var(--border-faint)}
.inv-file-row:first-child{border-top:none;padding-top:1px}
.inv-file-path{display:block;font-family:'SFMono-Regular',Consolas,monospace;font-size:.83rem;color:var(--text)}
.inv-file-hash{display:block;font-family:'SFMono-Regular',Consolas,monospace;font-size:.73rem;color:var(--text-muted);margin-top:1px}
.inv-hash-copy{display:inline-flex;align-items:center;vertical-align:middle;margin-left:6px;padding:1px;border:none;background:none;color:var(--text-muted);cursor:pointer;opacity:.65;border-radius:4px}
.inv-hash-copy:hover{opacity:1;color:var(--text);background:var(--surface)}
.inv-hash-copy svg{width:12px;height:12px;display:block}
.excl-tag{display:inline-block;font-size:.7rem;font-weight:700;text-transform:uppercase;letter-spacing:.06em;padding:1px 7px;border-radius:3px;background:var(--code-bg);color:var(--text-heading);white-space:nowrap}
.excl-detail{display:block;font-size:.78rem;color:var(--text-muted);margin-top:4px;line-height:1.4}
"""

# ---------------------------------------------------------------------------
# Theme tokens (injected as :root / [data-theme="dark"] blocks)
# ---------------------------------------------------------------------------

_THEME_TOKENS = """\
:root{
  --bg:#eef0f4;--surface:#ffffff;--surface-alt:#f5f6f9;
  --border:#c4cdd6;--border-faint:#dde1e7;
  --text:#1a1a2e;--text-muted:#4f5b6b;--text-heading:#2c3e50;
  --link:#0969da;--primary:#0969da;--primary-hover:#075fc7;--primary-fg:#ffffff;--code-bg:#eef0f3;--code-text:#2c3e50;
  --th-bg:#f0f2f5;--th-text:#495057;
  --shadow:rgba(0,0,0,.07);--shadow-md:rgba(0,0,0,.12);
  --badge-pass-bg:#d4edda;--badge-pass-text:#15743b;
  --badge-warn-bg:#fff3cd;--badge-warn-text:#b45309;
  --badge-fail-bg:#f8d7da;--badge-fail-text:#b91c1c;
  --callout-bg:#f8f9fa;--callout-border:#adb5bd;
  --callout-gov-bg:#fff0f0;--callout-gov-bdr:#dc3545;
  --callout-mal-bg:#fff5f5;--callout-mal-bdr:#dc3545;
  --callout-inv-bg:#fff8f0;--callout-inv-bdr:#fd7e14;
  --callout-pol-bg:#f5f3ff;--callout-pol-bdr:#7c3aed;
  --policy-code-text:#5b21b6;
  --sev-c-text:#b91c1c;--sev-c-bg:#fef2f2;--sev-c-bdr:#fca5a5;--sev-c-bar:#ef4444;
  --sev-h-text:#c2410c;--sev-h-bg:#fff7ed;--sev-h-bdr:#fdba74;--sev-h-bar:#f97316;
  --sev-m-text:#b45309;--sev-m-bg:#fffbeb;--sev-m-bdr:#fde68a;--sev-m-bar:#f59e0b;
  --sev-l-text:#1e40af;--sev-l-bg:#eff6ff;--sev-l-bdr:#bfdbfe;--sev-l-bar:#3b82f6;
  --risk-exploitable-text:#b91c1c;--risk-exploitable-bg:#fef2f2;--risk-exploitable-bdr:#fca5a5;
  --risk-confirmed-text:#b45309;--risk-confirmed-bg:#fffbeb;--risk-confirmed-bdr:#fde68a;
  --risk-downgraded-text:#1e40af;--risk-downgraded-bg:#eff6ff;--risk-downgraded-bdr:#bfdbfe;
  --risk-notreach-text:#374151;--risk-notreach-bg:#f3f4f6;--risk-notreach-bdr:#d1d5db;
  --risk-accepted-text:#5b21b6;--risk-accepted-bg:#f5f3ff;--risk-accepted-bdr:#c4b5fd;
  --signal-bg:#fef9c3;--signal-text:#713f12;--signal-bdr:#fde047;
  --dash-risk-bg:linear-gradient(135deg,#fef2f2,#fff5f5);
  --dash-risk-bdr:#fca5a5;--dash-risk-text:#b91c1c;--dash-tile-shadow:rgba(0,0,0,.06);
  --lic-public-domain:#22c55e;--lic-permissive:#22c55e;--lic-weak-copyleft:#eab308;
  --lic-copyleft:#f59e0b;--lic-freeware:#f97316;--lic-freemium:#ef4444;
  --lic-shareware:#ef4444;--lic-non-commercial:#dc2626;--lic-proprietary:#b91c1c;
  --lic-unknown:#94a3b8;
  --card-reject-bar:#ef4444;--card-reject-tint:#fef2f2;--card-reject-tint-bdr:#fca5a5;
  --card-warn-bar:#f59e0b;--card-warn-tint:#fffbeb;--card-warn-tint-bdr:#fde68a;
  --card-pass-bar:#22c55e;--card-pass-tint:#f0fdf4;--card-pass-tint-bdr:#bbf7d0;
  --ack-ok:#1a7f37;--ack-ok-bg:#dafbe1;--ack-ok-bdr:#a6ddb0;--ack-bad:#cf222e;--ack-bad-bg:#ffebe9;--ack-bad-bdr:#ffc7c2;
}
[data-theme="dark"]{
  --bg:#0d1117;--surface:#161b22;--surface-alt:#1c2128;
  --border:#30363d;--border-faint:#21262d;
  --text:#c9d1d9;--text-muted:#8b949e;--text-heading:#e6edf3;
  --link:#58a6ff;--primary:#1f6feb;--primary-hover:#2f81f7;--primary-fg:#ffffff;--code-bg:#1f2428;--code-text:#e6edf3;
  --th-bg:#1c2128;--th-text:#8b949e;
  --shadow:rgba(0,0,0,.3);--shadow-md:rgba(0,0,0,.5);
  --badge-pass-bg:#1c4534;--badge-pass-text:#56d364;
  --badge-warn-bg:#4d3a0c;--badge-warn-text:#e3b341;
  --badge-fail-bg:#4d1515;--badge-fail-text:#f85149;
  --callout-bg:#1c2128;--callout-border:#30363d;
  --callout-gov-bg:#2a1010;--callout-gov-bdr:#f85149;
  --callout-mal-bg:#2a1010;--callout-mal-bdr:#f85149;
  --callout-inv-bg:#261c09;--callout-inv-bdr:#d29922;
  --callout-pol-bg:rgba(124,58,237,.12);--callout-pol-bdr:#a78bfa;
  --policy-code-text:#c4b5fd;
  --sev-c-text:#f87171;--sev-c-bg:rgba(248,113,113,.18);--sev-c-bdr:rgba(248,113,113,.4);--sev-c-bar:#ef4444;
  --sev-h-text:#fb923c;--sev-h-bg:rgba(251,146,60,.18);--sev-h-bdr:rgba(251,146,60,.4);--sev-h-bar:#f97316;
  --sev-m-text:#fbbf24;--sev-m-bg:rgba(251,191,36,.16);--sev-m-bdr:rgba(251,191,36,.38);--sev-m-bar:#f59e0b;
  --sev-l-text:#60a5fa;--sev-l-bg:rgba(96,165,250,.16);--sev-l-bdr:rgba(96,165,250,.38);--sev-l-bar:#3b82f6;
  --risk-exploitable-text:#f87171;--risk-exploitable-bg:rgba(248,113,113,.18);--risk-exploitable-bdr:rgba(248,113,113,.42);
  --risk-confirmed-text:#fbbf24;--risk-confirmed-bg:rgba(251,191,36,.16);--risk-confirmed-bdr:rgba(251,191,36,.4);
  --risk-downgraded-text:#60a5fa;--risk-downgraded-bg:rgba(96,165,250,.16);--risk-downgraded-bdr:rgba(96,165,250,.38);
  --risk-notreach-text:#94a3b8;--risk-notreach-bg:rgba(148,163,184,.15);--risk-notreach-bdr:rgba(148,163,184,.38);
  --risk-accepted-text:#a78bfa;--risk-accepted-bg:rgba(167,139,250,.15);--risk-accepted-bdr:rgba(167,139,250,.35);
  --signal-bg:rgba(251,191,36,.2);--signal-text:#fcd34d;--signal-bdr:rgba(251,191,36,.45);
  --dash-risk-bg:linear-gradient(135deg,rgba(248,113,113,.12),rgba(248,113,113,.06));
  --dash-risk-bdr:rgba(248,113,113,.35);--dash-risk-text:#f87171;--dash-tile-shadow:rgba(0,0,0,.3);
  --lic-public-domain:#4ade80;--lic-permissive:#4ade80;--lic-weak-copyleft:#fbbf24;
  --lic-copyleft:#f59e0b;--lic-freeware:#fb923c;--lic-freemium:#f87171;
  --lic-shareware:#f87171;--lic-non-commercial:#f87171;--lic-proprietary:#ef4444;
  --lic-unknown:#6e7681;
  --card-reject-bar:#f85149;--card-reject-tint:rgba(248,81,73,.08);--card-reject-tint-bdr:rgba(248,81,73,.25);
  --card-warn-bar:#e3b341;--card-warn-tint:rgba(227,179,65,.08);--card-warn-tint-bdr:rgba(227,179,65,.28);
  --card-pass-bar:#3fb950;--card-pass-tint:rgba(63,185,80,.08);--card-pass-tint-bdr:rgba(63,185,80,.25);
  --ack-ok:#3fb950;--ack-ok-bg:rgba(63,185,80,.12);--ack-ok-bdr:rgba(63,185,80,.4);--ack-bad:#f85149;--ack-bad-bg:rgba(248,81,73,.1);--ack-bad-bdr:rgba(248,81,73,.4);
}
"""

# ---------------------------------------------------------------------------
# JS
# ---------------------------------------------------------------------------

_JS = """\
const html=document.documentElement,btn=document.getElementById('themeBtn');
const stored=sessionStorage.getItem('theme'),osDark=window.matchMedia('(prefers-color-scheme:dark)').matches;
applyTheme(stored||(osDark?'dark':'light'));
function applyTheme(t){html.dataset.theme=t;html.style.colorScheme=t;btn.innerHTML=t==='dark'?window.RL_ICO.sun:window.RL_ICO.moon;btn.title=t==='dark'?'Switch to light':'Switch to dark';}
function toggleTheme(){const n=html.dataset.theme==='dark'?'light':'dark';sessionStorage.setItem('theme',n);applyTheme(n);}
function cellText(row,idx){const c=row.cells[idx];if(!c)return '';return c.dataset.sort??c.textContent.trim();}
// Shared compare used by every sortable surface (CVE/package tables + the version-switcher dropdown).
// Numeric only when BOTH sides are a clean whole number (parseFloat is too lenient -- it reads
// "0.15.20" as 0.15, collapsing version strings); otherwise a numeric-aware locale compare, which
// orders multi-segment versions like 0.15.18 < 0.15.20 correctly.
function sortCmp(av,bv){var re=/^-?\\d+(\\.\\d+)?$/;
  return (re.test(av)&&re.test(bv))?(parseFloat(av)-parseFloat(bv)):av.localeCompare(bv,undefined,{numeric:true,sensitivity:'base'});}
function makeSortable(table){
  const ths=Array.from(table.querySelectorAll('thead th'));
  ths.forEach((th,col)=>{
    if(!th.textContent.trim())return;
    th.classList.add('sortable');let dir=0;
    th.addEventListener('click',()=>{
      dir=dir===1?-1:1;
      ths.forEach(h=>h.classList.remove('sort-asc','sort-desc'));
      th.classList.add(dir===1?'sort-asc':'sort-desc');
      const tbody=table.querySelector('tbody'),rows=Array.from(tbody.rows);
      const units=[];
      for(let i=0;i<rows.length;i++){
        if(rows[i].classList.contains('cve-detail-row'))continue;
        const detail=rows[i+1]?.classList.contains('cve-detail-row')?rows[i+1]:null;
        units.push({row:rows[i],detail});
      }
      units.sort((a,b)=>dir*sortCmp(cellText(a.row,col),cellText(b.row,col)));
      units.forEach(({row,detail})=>{tbody.appendChild(row);if(detail)tbody.appendChild(detail);});
    });
  });
}
document.querySelectorAll('table.pkg-table:not(.lic-table),table.cve-table').forEach(makeSortable);
// Per-card CVE tables must become sortable each time the virtualizer mounts a card (in a small report
// the load-time pass above already covered them; RL_CARD_INITS is only replayed when virtualizing).
if(window.RL_CARD_INITS) window.RL_CARD_INITS.push(function(root){ root.querySelectorAll('table.cve-table').forEach(makeSortable); });
// CVE-row expand: ONE delegated handler on the document, not a per-row listener bound at load.
// A load-time querySelectorAll misses every virtualized card (its rows live in an inert <template>)
// and was never replayed via RL_CARD_INITS, so on 400+ package (virtualized) reports the detail
// panel could not open at all. Delegation covers mounted clones for free. The checkbox stops its own
// propagation and the kebab is handled in capture, so neither reaches here; `cve-row-via` links
// (a different class) never match `tr.cve-row`, so transitive reference rows stay non-expandable.
document.addEventListener('click',function(e){
  var row=e.target.closest && e.target.closest('tr.cve-row');
  if(!row)return;
  var d=row.nextElementSibling;
  if(!d||!d.classList.contains('cve-detail-row'))return;
  var opening=d.hidden;d.hidden=!opening;
  row.classList.toggle('cve-row-open',opening);
});
(function(){
  const tip=document.createElement('div');
  tip.className='override-tip';
  document.body.appendChild(tip);
  function anchor(el){
    const r=el.getBoundingClientRect();
    const left=Math.min(r.left,window.innerWidth-390);
    const below=r.bottom+6;const above=r.top-6;
    tip.style.left=Math.max(8,left)+'px';
    // flip above when the tip wouldn't fit below — measure the real height (innerHTML is already
    // set by show()), consistent with the purl/warn tooltips; avoids the old magic 160 mis-flip.
    tip.style.top=(below+tip.offsetHeight<window.innerHeight?below:above-tip.offsetHeight)+'px';
  }
  function show(el){
    let ov;try{ov=JSON.parse(el.dataset.override);}catch(e){return;}
    if(!ov)return;
    const se=s=>String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');
    tip.classList.toggle('override-tip-adj',ov.mode==='adjusted');
    if(ov.mode==='adjusted'){
      const rows=(ov.rows||[]).map(r=>`<div class="override-tip-row"><span class="override-tip-key">${se(r.label)}</span><span class="override-tip-val">${se(r.from)} &rarr; ${se(r.to)}${r.why?`<div class="override-tip-why">${se(r.why)}</div>`:''}</span></div>`);
      if(ov.unproven)rows.push('<div class="override-tip-row"><span class="override-tip-key">Evidence</span><span class="override-tip-val">unproven</span></div>');
      tip.innerHTML=`<div class="override-tip-change">Adjusted: ${se(ov.from)} ${window.RL_ICO.arrow} ${se(ov.to)}</div>`+rows.join('');
      tip.classList.add('visible');anchor(el);return;
    }
    if(ov.mode==='accepted'){
      const a=ov.audit||{};
      const ts=a.timestamp?new Date(a.timestamp).toLocaleString(undefined,{dateStyle:'medium',timeStyle:'short'}):null;
      const rows=[];
      if(ov.summary)rows.push(['Note',se(ov.summary)]);
      if(a.author)rows.push(['By',se(a.author)]);
      if(ts)rows.push(['When',se(ts)]);
      if(a.reason)rows.push(['Reason',se(a.reason)]);
      tip.innerHTML='<div class="override-tip-change">Accepted risk</div>'
        +(ov.statement?`<div class="override-tip-row" style="margin-bottom:6px"><span class="override-tip-val" style="font-style:italic">${se(ov.statement)}</span></div>`:'')
        +rows.map(([k,v])=>`<div class="override-tip-row"><span class="override-tip-key">${k}</span><span class="override-tip-val">${v}</span></div>`).join('');
      tip.classList.add('visible');anchor(el);return;
    }
    // Single-headline override tooltips (headline + optional summary row), keyed by mode. "diverged"
    // = same-tier delta (our view differs from the raw scan but the card is still active) — says so
    // plainly, never "Fixed".
    var SIMPLE_TIP={fixed:'Fixed',not_reachable:'Not reachable',diverged:'Differs from raw scan',dismissed:'Dismissed',resolved:'Resolved by triage'};
    if(SIMPLE_TIP[ov.mode]){
      tip.innerHTML='<div class="override-tip-change">'+SIMPLE_TIP[ov.mode]+'</div>'
        +(ov.summary?`<div class="override-tip-row"><span class="override-tip-val">${se(ov.summary)}</span></div>`:'');
      tip.classList.add('visible');anchor(el);return;
    }
    const a=ov.audit||{};
    const ts=a.timestamp?new Date(a.timestamp).toLocaleString(undefined,{dateStyle:'medium',timeStyle:'short'}):null;
    const from_s=ov.from_status?se(ov.from_status):null;
    const to_s=ov.to_status?se(ov.to_status):null;
    const change=from_s&&to_s?`Overridden: ${from_s} ${window.RL_ICO.arrow} ${to_s}`:to_s?`Overridden: ${window.RL_ICO.arrow} ${to_s}`:'Overridden';
    const rows=[['By',a.author?se(a.author):null],['Reason',a.reason?se(a.reason):null],['When',ts?se(ts):null]].filter(([,v])=>v);
    tip.innerHTML=(change?`<div class="override-tip-change">${change}</div>`:'')
      +rows.map(([k,v])=>`<div class="override-tip-row"><span class="override-tip-key">${k}</span><span class="override-tip-val">${v}</span></div>`).join('');
    tip.classList.add('visible');
    anchor(el);
  }
  function hide(){tip.classList.remove('visible');}
  document.addEventListener('click',hide);
  function _bindSafeOv(root){ root.querySelectorAll('.safe-ov[data-override]').forEach(el=>{
    el.addEventListener('mouseenter',()=>show(el));
    el.addEventListener('mouseleave',hide);
    el.addEventListener('click',e=>{e.stopPropagation();tip.classList.contains('visible')?hide():show(el);});
  }); }
  _bindSafeOv(document);
  if(window.RL_CARD_INITS) window.RL_CARD_INITS.push(_bindSafeOv);   // re-bind per mounted card when virtualized
})();
(function(){
  const tip=document.createElement('div');
  // interactive: the tooltip itself can be hovered so the user can move into it and copy
  tip.className='override-tip override-tip-interactive';
  document.body.appendChild(tip);
  const se=s=>String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');
  function anchor(el){
    const r=el.getBoundingClientRect(),th=tip.offsetHeight;
    tip.style.left=Math.max(8,Math.min(r.left,window.innerWidth-390))+'px';
    tip.style.top=(r.bottom+6+th<window.innerHeight?r.bottom+6:r.top-6-th)+'px';
  }
  // hover-intent: don't vanish the instant the pointer leaves the trigger -- give the user
  // time to move onto the tooltip (e.g. to hit Copy). Cancelled if they re-enter either side.
  let hideT=null;
  function scheduleHide(){cancelHide();hideT=setTimeout(()=>tip.classList.remove('visible'),200);}
  function cancelHide(){if(hideT){clearTimeout(hideT);hideT=null;}}
  function hide(){cancelHide();tip.classList.remove('visible');}
  function head(text,title){
    return `<div class="purl-tip-head"><div class="override-tip-change" style="font-family:monospace;font-size:.76rem;word-break:break-all">${se(text)}</div>`
      +`<span class="purl-copied" hidden>Copied!</span>`
      +`<button type="button" class="purl-copy" title="${title}">${window.RL_ICO.copy}</button></div>`;
  }
  function showVector(el){
    cancelHide();
    let rows;try{rows=JSON.parse(el.dataset.vrows||'[]');}catch(e){rows=[];}
    let html=head(el.dataset.vector,'Copy vector');
    if(rows.length)html+='<table class="override-tip-table"><tbody>'
      +rows.map(([c,k,v])=>`<tr><td class="override-tip-code">${se(c)}</td><td class="override-tip-label">${se(k)}</td><td>${se(v)}</td></tr>`).join('')
      +'</tbody></table>';
    tip.innerHTML=html;tip.dataset.copy=el.dataset.vector;tip.classList.add('visible');anchor(el);
  }
  function show(el){
    if(el.dataset.vector){showVector(el);return;}
    const purl=el.dataset.purl;if(!purl)return;
    cancelHide();
    const[base,qs]=purl.split('?',2);
    const params=qs?qs.split('&').map(kv=>{const[k,...v]=kv.split('=');return[k,decodeURIComponent(v.join('='))];}).filter(([,v])=>v):[];
    let html=head(window.RL_purlDisp(base),'Copy full purl');
    params.forEach(([k,v])=>{html+=`<div class="override-tip-row"><span class="override-tip-key">${se(k)}</span><span class="override-tip-val" style="font-family:monospace;font-size:.75rem">${se(v)}</span></div>`;});
    // Off-target: the purl has NO artifact= qualifier because nothing matched the scan target, so
    // this row sits exactly where the artifact row would have been and explains the gap.
    if(el.dataset.tmiss)html+=`<div class="override-tip-row"><span class="override-tip-key">artifact</span><span class="override-tip-val purl-tip-miss">${se(el.dataset.tmiss)} File-level findings (behaviors, hashes, malware) may not describe the file you install; CVEs are unaffected.</span></div>`;
    if(el.dataset.scope)html+=`<div class="override-tip-row"><span class="override-tip-key">scope</span><span class="override-tip-val" style="font-family:monospace;font-size:.75rem">${se(el.dataset.scope)}</span></div>`;
    tip.innerHTML=html;tip.dataset.copy=purl;tip.classList.add('visible');anchor(el);
  }
  tip.addEventListener('mouseenter',cancelHide);
  tip.addEventListener('mouseleave',scheduleHide);
  tip.addEventListener('click',function(e){
    const b=e.target.closest('.purl-copy');if(!b)return;e.stopPropagation();
    const full=tip.dataset.copy||'';
    const lbl=tip.querySelector('.purl-copied');
    const title=b.title;
    const ok=()=>{ b.classList.add('copied'); b.innerHTML=window.RL_ICO.check; b.title='Copied!';
      if(lbl) lbl.hidden=false;
      setTimeout(()=>{ b.classList.remove('copied'); b.innerHTML=window.RL_ICO.copy; b.title=title; if(lbl) lbl.hidden=true; },1300); };
    window.RL_clip(full, ok);
  });
  document.addEventListener('click',hide);
  // The purl hover box and the chain/warn/policy info tooltips bind per element, so they must re-bind for
  // each card the virtualizer mounts (in a small report the load-time pass over document covers them all).
  function _bindPurlTips(root){
    root.querySelectorAll('code.purl-tip,.cvd-vec').forEach(el=>{
      el.addEventListener('mouseenter',()=>show(el));
      el.addEventListener('mouseleave',scheduleHide);
    });
    root.querySelectorAll('code.chain-nolink,.warn-info,.pol-usermark').forEach(el=>{
      el.addEventListener('mouseenter',()=>{
        cancelHide();delete tip.dataset.copy;
        tip.innerHTML=`<div class="override-tip-val">${se(el.dataset.tip||'')}</div>`;
        tip.classList.add('visible');
        const r=el.getBoundingClientRect(),th=tip.offsetHeight;
        tip.style.left=Math.max(8,Math.min(r.left,window.innerWidth-390))+'px';
        tip.style.top=(r.bottom+6+th<window.innerHeight?r.bottom+6:r.top-6-th)+'px';
      });
      el.addEventListener('mouseleave',scheduleHide);
    });
  }
  _bindPurlTips(document);
  if(window.RL_CARD_INITS) window.RL_CARD_INITS.push(_bindPurlTips);
})();
const mf=document.getElementById('manifest-filter');
// Single-select scope: '__all__' (every package), '__issues__' (any flagged package — the default),
// or a specific issue category. Initialised from the server-rendered active pill so the all-clean
// case (no filter bar) falls back to showing everything.
const _initBtn=document.querySelector('.assess-seg-btn.active');
let _assessSel=_initBtn?_initBtn.dataset.assess:'__all__';
function _scopeOk(el){
  if(_assessSel==='__all__')return true;
  if(_assessSel==='__issues__')return el.dataset.issue==='1';  // any non-approved package (REJECT or WARN)
  return el.dataset.assessment===_assessSel;
}
// Same scope test against a Deck model record (cards are model-driven; the summary rows stay DOM-driven).
function _scopeOkRec(rec){
  if(_assessSel==='__all__')return true;
  if(_assessSel==='__issues__')return rec.issue==='1';
  return rec.cat===_assessSel;
}
// Slide the highlight pill under the active segment (JS-positioned: the option count is dynamic).
// animate=false sets it instantly (initial paint / resize) so it doesn't slide in from the left.
function _moveThumb(animate){
  const seg=document.querySelector('.assess-seg'); if(!seg)return;
  const thumb=seg.querySelector('.assess-seg-thumb'), act=seg.querySelector('.assess-seg-btn.active');
  if(!thumb||!act)return;
  if(animate===false)thumb.style.transition='none';
  thumb.style.left=act.offsetLeft+'px'; thumb.style.width=act.offsetWidth+'px';
  if(animate===false)requestAnimationFrame(()=>{thumb.style.transition='';});
}
function applyFilters(){
  const mid=mf?mf.value:'';
  let visible=0;
  // The scope hides BOTH the package cards and the summary rows (clean packages drop out under
  // "All issues"); the manifest dropdown narrows further. Cards go through the Deck model (which windows
  // them when virtualized, or toggles .hidden on the live card otherwise); the summary rows stay DOM-driven.
  // Diff-mode scope (window.__diffScope, present ONLY in baseline renders) composes into this
  // ONE pipeline: applyFilters overwrites hidden on every run, so the changed-only scope must
  // live here for live cards and Deck records alike -- never as a competing setVisible caller.
  const dOk=el=>!window.__diffScope||window.__diffScope.okEl(el);
  const dOkRec=rec=>!window.__diffScope||window.__diffScope.ok(rec);
  let cardsVisible=0;
  if(window.RL_DECK){
    cardsVisible=window.RL_DECK.setVisible(rec=>(mid===''||rec.manifest===mid)&&_scopeOkRec(rec)&&dOkRec(rec));
  } else {
    document.querySelectorAll('.pkg-card[data-manifest]').forEach(el=>{
      const midOk=mid===''||el.dataset.manifest===mid;
      el.hidden=!(midOk&&_scopeOk(el)&&dOk(el));
      if(!el.hidden)cardsVisible++;
    });
  }
  document.querySelectorAll('table.pkg-table tbody tr[data-manifest]').forEach(el=>{
    const midOk=mid===''||el.dataset.manifest===mid;
    const ok=midOk&&_scopeOk(el);
    el.hidden=!ok;
    if(ok)visible++;
  });
  const cnt=document.getElementById('pkg-count');
  if(cnt)cnt.textContent=visible+' '+(visible===1?'package':'packages');
  _syncDeckEmpty(cardsVisible,mid);
}
// FINDINGS empty state (approved variant A, proposals/report-findings-empty-state.html):
// when the pipeline above hides EVERY package card, the deck names the ACTIVE reducers and
// offers each one's release instead of leaving the Findings heading over a void. Reducer
// precedence: diff changed-only scope, then the assessment pill, then the manifest
// dropdown. The diff's zero-change case speaks AFFIRMATIVELY - no changes IS that
// comparison's answer. Removed-package ghosts are content the pipeline never hides: their
// presence keeps the block hidden (read via the __diffScope consultation the pipeline
// already makes; the object itself exists only in diff renders). Every action re-enters
// this one pipeline through the real control's own handler - never a second caller.
function _syncDeckEmpty(cardsVisible,mid){
  const box=document.getElementById('rl-deck-empty'); if(!box)return;
  const ds=window.__diffScope;
  const total=window.RL_DECK?window.RL_DECK.records().length:document.querySelectorAll('.pkg-card[data-manifest]').length;
  if(cardsVisible>0||(ds&&ds.ghosts)||!total){ box.hidden=true; return; }
  const t=box.querySelector('.rl-de-t'),d=box.querySelector('.rl-de-d');
  d.textContent='';
  const act=(label,fn)=>{const b=document.createElement('button');b.type='button';b.className='rl-de-act';b.textContent=label;b.addEventListener('click',fn);return b;};
  const showAll=()=>{const s=document.getElementById('rl-diff-showall');if(s)s.click();};
  const diffOn=!!(ds&&ds.on);
  if(diffOn&&!ds.changedTotal){
    t.textContent='No changes between these scans';
    d.append('All '+total+' packages are unchanged, so the scan diff\\u2019s changed-packages scope has nothing to annotate \\u2014 the comparison\\u2019s answer is that nothing moved between these scans. ',
      act('Show all '+total+' packages',showAll),
      ' to browse the full report anyway.');
  } else {
    t.textContent='No packages match this view';
    const names=[],acts=[];
    if(diffOn){ names.push('the scan diff\\u2019s changed-packages scope'); acts.push(act('Show all packages',showAll)); }
    if(_assessSel!=='__all__'){
      const active=document.querySelector('.assess-seg-btn.active');
      names.push('the '+(active?active.textContent:'issue')+' scope');
      const target=_assessSel==='__issues__'?'__all__':'__issues__';
      acts.push(act(target==='__all__'?'Show all packages':'Show all issues',
        ()=>{const b=document.querySelector('.assess-seg-btn[data-assess="'+target+'"]');if(b)b.click();}));
    }
    if(mid){
      const opt=mf&&mf.options[mf.selectedIndex];
      names.push('the '+(opt?opt.textContent.trim():'selected')+' manifest filter');
      acts.push(act('All manifests',()=>{if(mf){mf.value='';mf.dispatchEvent(new Event('change'));}}));
    }
    const clause=names.length>1
      ?names.slice(0,-1).join(', ')+' and '+names[names.length-1]+' together hide'
      :(names[0]||'the current view')+' hides';
    d.append(clause.charAt(0).toUpperCase()+clause.slice(1)+' every package in this scan.');
    acts.forEach(b=>{d.append(' ');d.append(b);});
  }
  box.hidden=false;
}
function syncPills(){
  document.querySelectorAll('.assess-seg-btn').forEach(b=>{
    b.classList.toggle('active', b.dataset.assess===_assessSel);
  });
}
applyFilters(); _moveThumb(false);
window.__rlApplyFilters=applyFilters;   // the diff bar's Show-all re-applies through the one pipeline
if(mf){mf.addEventListener('change',applyFilters);}
document.querySelectorAll('.assess-seg-btn').forEach(btn=>{
  btn.addEventListener('click',()=>{ _assessSel=btn.dataset.assess; syncPills(); _moveThumb(true); applyFilters(); });
});
window.addEventListener('resize',()=>_moveThumb(false));
// Policy-checks status filter: a per-callout dropdown of checkboxes shows only rows whose
// data-status is checked. PASS is opt-in (unchecked) unless it is the only status present.
function polApply(callout){
  if(!callout) return;
  const boxes=callout.querySelectorAll('.pol-filter input');
  const rows=callout.querySelectorAll('tr.pol-row');
  if(!boxes.length){ rows.forEach(r=>{ r.style.display=''; }); return; }  // no filter -> show all
  const on=new Set(Array.from(boxes).filter(i=>i.checked).map(i=>i.dataset.st));
  rows.forEach(r=>{ r.style.display=on.has(r.dataset.status)?'':'none'; });
}
document.addEventListener('change',e=>{ if(e.target&&e.target.matches&&e.target.matches('.pol-filter input')){ polApply(e.target.closest('.callout-policy')); }});
function _initPol(root){ root.querySelectorAll('.callout-policy').forEach(polApply); }
_initPol(document);
if(window.RL_CARD_INITS) window.RL_CARD_INITS.push(_initPol);   // apply the initial policy-row filter per mounted card
// The menu is position:fixed (to escape the card's overflow:hidden), so place it under the button on
// open and keep it there on scroll/resize; close it on an outside click.
function polPlace(det){
  var menu=det.querySelector('.pol-fl-menu'), btn=det.querySelector('.pol-fl-btn');
  if(!menu||!btn) return;
  var r=btn.getBoundingClientRect();
  menu.style.top=(r.bottom+4)+'px';
  menu.style.right=(window.innerWidth-r.right)+'px';
  menu.style.left='auto';
}
// polOpen tracks how many .pol-filter dropdowns are open, so the capture-phase scroll handler (which
// fires for EVERY scroll in every inner scroller) can bail before touching the DOM in the common case
// where none are open -- instead of running a document-wide querySelectorAll on each scroll event.
var polOpen=0;
document.addEventListener('toggle',function(e){
  var t=e.target;
  if(t&&t.classList&&t.classList.contains('pol-filter')){
    if(t.open){ polOpen++; polPlace(t); } else { polOpen=Math.max(0,polOpen-1); } }
},true);
document.addEventListener('click',function(e){
  if(!polOpen) return;
  document.querySelectorAll('.pol-filter[open]').forEach(function(d){ if(!d.contains(e.target)) d.removeAttribute('open'); });
});
window.addEventListener('scroll',function(){ if(!polOpen) return; document.querySelectorAll('.pol-filter[open]').forEach(polPlace); },true);
window.addEventListener('resize',function(){ if(!polOpen) return; document.querySelectorAll('.pol-filter[open]').forEach(polPlace); });
"""

# ---------------------------------------------------------------------------
# Dependency-tree renderer core (window.RL_DT). ONE canonical implementation shared by
# three hosts: the full report's dep-tree modal (below), the package-card inline panel,
# and the standalone `dependency-tree` view. Hosts supply {data, mid, purl} plus display
# options; the report modal adds anchors/centering, embed hosts render statically.
# Requires window.RL_ICO (each page shell defines it).
# ---------------------------------------------------------------------------

_DT_CORE_JS = """\
window.RL_DT=(function(){
  function e(s){return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');}
  function shortPurl(p){const s=p.replace(/^pkg:[^/]+\\//,'').split('?')[0];try{return decodeURIComponent(s);}catch(err){return s;}}
  function purlAnchor(p){return p.split('?')[0].replace(/[^a-zA-Z0-9]/g,'-');}
  function relDate(iso){
    if(!iso)return null;
    const d=new Date(iso);if(isNaN(d))return null;
    // Compare CALENDAR days in local time, not elapsed 24h periods: once the
    // date rolls over it is no longer "today". Round the midnight-to-midnight
    // delta so a DST shift (a 23h or 25h day) still counts as one calendar day.
    const now=new Date();
    const d0=new Date(d.getFullYear(),d.getMonth(),d.getDate());
    const n0=new Date(now.getFullYear(),now.getMonth(),now.getDate());
    const days=Math.round((n0-d0)/86400000);
    if(days<=0)return'today';if(days===1)return'yesterday';
    if(days<7)return`${days} days ago`;if(days<14)return'1 week ago';
    if(days<30)return`${Math.floor(days/7)} weeks ago`;if(days<60)return'1 month ago';
    if(days<365)return`${Math.floor(days/30)} months ago`;
    const y=Math.floor(days/365);return`${y} year${y>1?'s':''} ago`;
  }

  function norm(p){return p.split('?')[0];}
  function buildIndexes(data,mid){
    const manifest=(data||{})[mid]||{};
    const pkgs=manifest.packages||[];
    const idx={},ridx={};
    pkgs.forEach(p=>{
      const key=norm(p.purl);
      idx[key]=p;
      (p.deps||[]).forEach(d=>{const dk=norm(d);if(!ridx[dk])ridx[dk]=[];ridx[dk].push(key);});
    });
    return{idx,ridx,file:manifest.file||mid};
  }

  function nodeRow(purl,idx,isTarget,cycle,uns,anchors){
    const name=e(shortPurl(purl));
    const rowCls='dt2-row'+(isTarget?' dt2-target':'');
    if(cycle) return`<div class="${rowCls}"><span class="dt2-icon">${window.RL_ICO.refresh}</span><span class="dt2-name">${name}</span></div>`;
    if(uns||!idx[purl]) return`<div class="${rowCls}"><span class="dt2-icon">${window.RL_ICO.warn}</span><span class="dt2-name">${name}</span></div>`;
    const p=idx[purl];
    const nameCls=p.rec==='REJECT'?' dt2-r':p.rec==='WARN'?' dt2-w':'';
    const icon=p.mal?window.RL_ICO.malware:window.RL_ICO.package;
    let pills='';
    if(p.direct) pills+=`<span class="dt2-pill dt2-pm">manifest</span>`;
    if(p.rec==='REJECT') pills+=`<span class="dt2-pill dt2-pr">${window.RL_ICO.blocked} REJECTED</span>`;

    const anchor=anchors&&p.card?` data-anchor="${purlAnchor(purl)}"`:'' ;
    return`<div class="${rowCls}"${anchor}><span class="dt2-icon">${icon}</span><span class="dt2-name${nameCls}">${name}</span>${pills}</div>`;
  }

  // Node budget: a diamond dependency graph expands each shared node once PER path, so a deep tree
  // is exponential. Cap total emitted nodes so opening the modal on such a node can't hang the tab.
  var DT_MAX=6000, dtN=0;
  function buildNode(purl,idx,visited,target,onlyReject,anchors){
    if(++dtN>DT_MAX)return '';
    const cycle=visited.has(purl),uns=!idx[purl];
    if(cycle||uns)return`<div class="dt2-node">${nodeRow(purl,idx,purl===target,cycle,uns,anchors)}</div>`;
    const p=idx[purl];
    const v2=new Set(visited);v2.add(purl);
    const deps=(idx[purl]?.deps||[]).map(norm);
    const childNodes=deps.map(d=>buildNode(d,idx,new Set(v2),target,onlyReject,anchors)).filter(Boolean);
    const childHtml=childNodes.length?`<div class="dt2-children">${childNodes.join('')}</div>`:'';
    if(onlyReject&&p.rec!=='REJECT'&&!childHtml)return '';
    return`<div class="dt2-node">${nodeRow(purl,idx,purl===target,false,false,anchors)}${childHtml}</div>`;
  }

  function buildNodeRev(purl,idx,ridx,visited,target,anchors){
    if(++dtN>DT_MAX)return '';
    const cycle=visited.has(purl),uns=!idx[purl];
    let html=nodeRow(purl,idx,purl===target,cycle,uns,anchors);
    if(cycle||uns)return`<div class="dt2-node">${html}</div>`;
    const v2=new Set(visited);v2.add(purl);
    const parents=ridx[purl]||[];
    if(parents.length) html+=`<div class="dt2-children">${parents.map(p=>buildNodeRev(p,idx,ridx,new Set(v2),target,anchors)).join('')}</div>`;
    return`<div class="dt2-node">${html}</div>`;
  }

  function fixTreeLines(root){
    root.querySelectorAll('.dt2-children').forEach(function(el){
      var nodes=Array.from(el.children).filter(function(c){return c.classList.contains('dt2-node');});
      if(!nodes.length)return;
      var lastNode=nodes[nodes.length-1];
      var lastRow=lastNode.querySelector(':scope>.dt2-row');
      if(!lastRow)return;
      el.style.setProperty('--dt-line-h',(lastNode.offsetTop+lastRow.offsetTop+lastRow.offsetHeight/2)+'px');
    });
  }

  function render(container,opts){
    dtN=0;   // reset the node budget for each (re)render of the tree
    const{idx,ridx,file}=buildIndexes(opts.data,opts.mid);
    const target=norm(opts.purl);
    let html=`<div class="dt2-manifest">${window.RL_ICO.doc} ${e(file)}</div>`;
    if(opts.rev){
      html+=`<div class="dt2-children">${buildNodeRev(target,idx,ridx,new Set(),target,!!opts.anchors)}</div>`;
    }else{
      html+=`<div class="dt2-children">${buildNode(target,idx,new Set(),target,!!opts.onlyReject,!!opts.anchors)}</div>`;
    }
    container.innerHTML=html;
    requestAnimationFrame(()=>{
      fixTreeLines(container);
      if(opts.centerTarget){
        const t=container.querySelector('.dt2-target');
        if(t)t.scrollIntoView({block:'center',behavior:'smooth'});
      }
    });
  }

  return{render:render,relDate:relDate,shortPurl:shortPurl,esc:e};
})();
"""

# The full report's dep-tree modal: state + chrome only; every tree render goes through
# the shared window.RL_DT core above.
_DT_MODAL_JS = """\
(function(){
  const modal=document.getElementById('dt-modal');
  if(!modal)return;
  const container=document.getElementById('dt-pre');
  const purlEl=document.getElementById('dt-purl');
  const dirBtn=document.getElementById('dt-dir');
  const closeBtn=document.getElementById('dt-close');
  const filterBtn=document.getElementById('dt-filter');
  let curPurl=null,curManifest=null,rev=false,onlyReject=false;
  const data=window.__dt||{};

  const metaEl=document.getElementById('dt-pkg-meta');
  const e=window.RL_DT.esc;
  const relDate=window.RL_DT.relDate;

  function render(){
    window.RL_DT.render(container,{data:data,mid:curManifest,purl:curPurl,rev:rev,onlyReject:onlyReject,anchors:true,centerTarget:true});
  }

  // Modal lifecycle event for embed hosts: the card-only shell grows its iframe while the
  // modal is open. The full report has no listener; the event is inert there.
  function announce(isOpen){document.dispatchEvent(new CustomEvent('rl-dt-modal',{detail:{open:isOpen}}));}

  function open(purl,mid,mal){
    curPurl=purl;curManifest=mid;rev=false;onlyReject=false;
    filterBtn.classList.remove('active');
    dirBtn.innerHTML=window.RL_ICO.swap+' Who uses this';dirBtn.classList.remove('active');
    purlEl.innerHTML=(mal?window.RL_ICO.malware:window.RL_ICO.package)+' '+e(window.RL_purlDisp(purl));
    const manifest=data[mid]||{};
    const pkg=(manifest.packages||[]).find(p=>p.purl===purl);
    const parts=[];
    if(pkg){
      const rel=relDate(pkg.pub);
      if(rel) parts.push(window.RL_ICO.calendar+' Released '+e(rel));
      if(pkg.lic) parts.push(window.RL_ICO.license+' '+e(pkg.lic));
      if(pkg.removed) parts.push(window.RL_ICO.trash_red+' Removed from registry');
      if(pkg.quarantined) parts.push(window.RL_ICO.no_touch+' Quarantined in Community');
    }
    metaEl.innerHTML=parts.map(p=>`<span>${p}</span>`).join('');
    render();
    modal.classList.add('open');
    document.body.style.overflow='hidden';
    announce(true);
  }
  function close(){modal.classList.remove('open');document.body.style.overflow='';announce(false);}

  container.addEventListener('click',ev=>{
    const row=ev.target.closest('[data-anchor]');
    if(!row)return;
    close();
    const anc=row.dataset.anchor;
    const el=document.getElementById(anc);
    if(el){ if(window.rlRevealAndScroll) window.rlRevealAndScroll(el); else el.scrollIntoView({behavior:'smooth',block:'start'}); }
    else if(window.RL_DECK){ const rec=window.RL_DECK.findByAnchor(anc); if(rec) window.rlRevealRec(rec); }
  });
  filterBtn.addEventListener('click',()=>{onlyReject=!onlyReject;filterBtn.classList.toggle('active',onlyReject);render();});
  dirBtn.addEventListener('click',()=>{rev=!rev;dirBtn.innerHTML=window.RL_ICO.swap+(rev?' What it needs':' Who uses this');dirBtn.classList.toggle('active',rev);render();});
  closeBtn.addEventListener('click',close);
  modal.addEventListener('click',ev=>{if(ev.target===modal)close();});
  document.addEventListener('keydown',ev=>{if(ev.key==='Escape'&&modal.classList.contains('open'))close();});
  function _bindTree(root){ root.querySelectorAll('.deptree-btn,.pkg-tree-btn').forEach(b=>b.addEventListener('click',ev=>{ev.stopPropagation();open(b.dataset.purl,b.dataset.manifest,b.dataset.mal==='1');})); }
  _bindTree(document);
  if(window.RL_CARD_INITS) window.RL_CARD_INITS.push(_bindTree);   // re-bind the per-card dep-tree button per mount
})();
"""

# ---------------------------------------------------------------------------
# Display helpers
# ---------------------------------------------------------------------------

def _parse_iso(s):
    if not s:
        return None
    try:
        return datetime.fromisoformat(s.replace("+0000", "+00:00").replace("Z", "+00:00"))
    except (ValueError, TypeError):
        return None


def relative_date(iso_str, reference=None):
    if not iso_str:
        return None
    published = _parse_iso(iso_str)
    if not published:
        return None
    try:
        now = reference or datetime.now(timezone.utc)
        # Compare CALENDAR dates, not elapsed 24h periods: a timestamp is "today"
        # only while it falls on the current calendar day — once the day rolls
        # over it is "yesterday", regardless of how many hours have elapsed.
        # Normalize both into the published timestamp's own timezone so the day
        # boundary is consistent (aware vs naive is handled defensively).
        if published.tzinfo is not None:
            if now.tzinfo is None:
                now = now.replace(tzinfo=timezone.utc)
            now = now.astimezone(published.tzinfo)
        elif now.tzinfo is not None:
            now = now.replace(tzinfo=None)
        days = (now.date() - published.date()).days
        if days <= 0:  return "today"
        if days == 1:  return "yesterday"
        if days < 7:   return f"{days} days ago"
        if days < 14:  return "1 week ago"
        if days < 30:  return f"{days // 7} weeks ago"
        if days < 60:  return "1 month ago"
        if days < 365: return f"{days // 30} months ago"
        years = days // 365
        return f"{years} year{'s' if years != 1 else ''} ago"
    except (ValueError, TypeError):
        return None


def cvss_severity(score):
    """Severity token for a CVSS score: crit/high/med/low (None when no score).
    Rendered as a coloured disc via _sev_dot(); also the dashboard counting key."""
    if score is None:   return None
    if score >= 9.0:    return "crit"
    if score >= 7.0:    return "high"
    if score >= 4.0:    return "med"
    return "low"


def cvss_cls(score):
    if score is None:   return "l"
    if score >= 9.0:    return "c"
    if score >= 7.0:    return "h"
    if score >= 4.0:    return "m"
    return "l"


@lru_cache(maxsize=65536)
def short_purl(purl):
    return unquote(purl.split("?")[0])


def purl_to_anchor(purl):
    return re.sub(r"[^a-zA-Z0-9]", "-", unquote(purl.split("?")[0]))


def _pkg_anchor(purl, manifest_id=""):
    base = purl_to_anchor(purl)
    return f"{base}--{manifest_id[:8]}" if manifest_id else base


def build_reverse_deps(packages):
    reverse_deps = {}
    for p in packages:
        parent = short_purl(p.get("purl", ""))
        for dep in (p.get("dependencies") or []):
            reverse_deps.setdefault(short_purl(dep), []).append(parent)
    return reverse_deps


def _cve_source_finding_map(packages):
    """Map CVE id → the direct (non-transitive) finding for that CVE, used by via-rows to show the
    authoritative risk tag from the source package. Prefers direct findings (transitive_sources is
    None) over orphan transitive findings (transitive_sources == []) and ignores host findings
    (non-empty list); among competing DIRECT findings the WORST (most-severe) wins. Shared by the full
    report and the card-only renderer so both compute via-row risk identically."""
    out: dict = {}
    for _pkg in packages:
        for _f in _pkg.get("findings", []):
            if _f.get("type") != "vulnerability":
                continue
            _cve_id = _f.get("id")
            if not _cve_id:
                continue
            _sources = _f.get("transitive_sources")
            if _sources is None:
                _prev = out.get(_cve_id)
                if _prev is None or _risk_rank(_f) > _risk_rank(_prev):
                    out[_cve_id] = _f      # direct — worst wins
            elif len(_sources) == 0 and _cve_id not in out:
                out[_cve_id] = _f          # orphan — fallback only
    return out


def _dep_paths(target, reverse_deps, max_paths=50, max_work=20000):
    """BFS from target upward. Return (shortest_path, extra_count).

    shortest_path is [root, …, target] or None when target is a root.
    extra_count is the number of *additional* distinct root-to-target paths, **capped** at
    max_paths — enumerating every path is exponential on a diamond dependency graph (the normal
    shape of an npm/pnpm tree), which could hang report generation for minutes/hours. The shortest
    path is found with a visited-set BFS (O(V+E), never the per-path walk); only the display-only
    extra count uses a bounded enumeration.
    """
    from collections import deque
    # Pass 1 — shortest path: BFS with a visited set so each node is enqueued at most once.
    # back[p] records the neighbour p was discovered from (one step back toward the target).
    back = {}
    visited = {target}
    q = deque([target])
    root = None
    while q:
        node = q.popleft()
        parents = reverse_deps.get(node, [])
        if not parents:
            root = node          # first parentless node reached == nearest root (BFS => shortest)
            break
        for p in parents:
            if p not in visited:
                visited.add(p)
                back[p] = node
                q.append(p)
    if root is None:
        return None, 0           # target is itself a root, or no root reachable (pure cycle)
    shortest = [root]
    n = root
    while n != target:
        n = back[n]
        shortest.append(n)
    if shortest == [target]:
        return None, 0
    # Pass 2 — extra count: bounded DFS enumeration, hard-capped on both distinct paths and total
    # work so a dense graph can't blow up. Counts ALL complete paths incl. the shortest one.
    total = 0
    work = 0
    stack = [[target]]
    while stack and total <= max_paths and work < max_work:
        work += 1
        path = stack.pop()
        parents = reverse_deps.get(path[-1], [])
        if not parents:
            total += 1
        else:
            for p in parents:
                if p not in path:
                    stack.append(path + [p])
    extra = max(0, total - 1)
    return shortest, extra


def _finding_anchor(purl, cve_id, manifest_id=""):
    cve_slug = re.sub(r"[^a-zA-Z0-9]", "-", cve_id).lower()
    return f"{_pkg_anchor(purl, manifest_id)}--{cve_slug}"


def _fmt_ts(ts):
    if not ts:
        return "—"
    dt = _parse_iso(ts)
    if dt is None:
        return ts
    # The label says UTC, so an offset-aware stamp is converted before formatting; a naive stamp keeps its read.
    if dt.tzinfo is not None:
        dt = dt.astimezone(timezone.utc)
    return dt.strftime("%Y-%m-%d %H:%M UTC")


SIGNAL_LABELS = {
    "EXISTS":   ("bolt",      "exploit"),
    "MALWARE":  ("malware",     "malware"),
    "MANDATE":  ("clipboard", "mandate"),
}

INDICATOR_LABEL = {
    "supply_chain_staging":  "Install-time execution",
    "network_communication": "Network communication",
    "credential_access":     "Credential access",
    "data_exfiltration":     "Data exfiltration",
    "file_system_access":    "File system access",
    "process_execution":     "Process execution",
    "persistence":           "Persistence",
    "obfuscation":           "Obfuscation",
    "code_injection":        "Code injection",
    "malware_download":      "Malware download",
}

# ---------------------------------------------------------------------------
# HTML helpers
# ---------------------------------------------------------------------------

def _esc(text):
    if text is None:
        return ""
    return (str(text)
            .replace("&", "&amp;")
            .replace("<", "&lt;")
            .replace(">", "&gt;")
            .replace('"', "&quot;"))


def _code(text):
    return f"<code>{_esc(text)}</code>"


def _purl_artifact(purl):
    qs = purl.split("?", 1)[1] if "?" in purl else ""
    for kv in qs.split("&"):
        if kv.startswith("artifact="):
            return kv[len("artifact="):]
    return None


def _artifact_os(name):
    """OS family a distribution filename targets, or "" when it says nothing (an sdist, or a
    pure-python `py3-none-any` wheel). DISPLAY-only and deliberately coarse — the canonical wheel-tag
    parser lives in find-manifests.py, which needs arch and libc for detection; here we only care
    whether the assessed file is for a different OS than the user asked for."""
    low = (name or "").lower()
    if not low.endswith(".whl"):
        return ""                      # sdist / unknown: platform-agnostic, nothing to contradict
    if "manylinux" in low or "musllinux" in low or "linux_" in low:
        return "linux"
    if "macosx" in low:
        return "macos"
    if "win_" in low or "win32" in low or "win-" in low:
        return "windows"
    return ""


def _target_miss_note(pkg, target):
    """What the purl tooltip says for an off-target package.

    States ONLY what was observed: the artifact rl-protect assessed, and the target that was asked
    for. It deliberately makes no claim about what the registry offers — the scan report lists the
    chosen distribution and never the candidates, so "no matching distribution" would be an assertion
    we cannot support (and is demonstrably wrong when the package ships an sdist that would build for
    the target). When the assessed file is for a DIFFERENT OS the mismatch is worth naming, because
    that usually means the package has no build for the target platform at all — but it is phrased as
    a possibility, since we cannot see the candidate list to prove it."""
    artifact = (pkg.get("artifact") or "").strip()
    want = f"{target.get('os', '?')}/{target.get('arch', '?')} · Python {target.get('python', '?')}"
    if not artifact:
        return f"does not match the scan target ({want})."
    note = f"assessed {artifact} — does not match the scan target ({want})."
    got_os = _artifact_os(artifact)
    if got_os and got_os != target.get("os"):
        note += (f" That is a {got_os} build, so this package may have no "
                 f"{target.get('os', 'target')} distribution.")
    return note


def _purl_code(purl, target_miss=False, scope=""):
    # Always render the hover tooltip + Copy affordance, even when the label already is the full purl
    # (nothing hidden) -- so every package card offers Copy, not just those with a ?artifact= / %xx.
    #
    # An off-target package is flagged HERE rather than as a badge in the card meta line, because the
    # miss IS a property of the purl: the tooltip lists the purl's qualifiers, and a miss is exactly
    # the absence of the `artifact=` one. So the purl gets an amber underline (a hover cue in place,
    # not a competing pill) and the tooltip explains it where the artifact row would otherwise be.
    label = short_purl(purl)
    miss = f' data-tmiss="{_esc(target_miss)}"' if target_miss else ""
    scope_attr = f' data-scope="{_esc(scope)}"' if scope else ""
    return f'<code class="purl-tip" data-purl="{_esc(purl)}"{miss}{scope_attr}>{_esc(label)}</code>'


def _a(href, text):
    return f'<a href="{_esc(href)}">{text}</a>'


def _anchor(id_val):
    return f'<a id="{_esc(id_val)}"></a>'


def _badge(text, kind="info"):
    return f'<span class="badge badge-{kind}">{text}</span>'


_STATUS_LABEL = {"REJECT": "REJECTED", "WARN": "WARNING", "APPROVE": "APPROVED", "FIXED": "FIXED"}


def _status_label(token):
    return _STATUS_LABEL.get(str(token), str(token))


def _status_badge(status_str):
    # status_str is a glyph-free token (REJECT / WARN / APPROVE / FIXED); the icon and the
    # display word are added here so the stored value stays comparable as a plain key.
    if "REJECT" in status_str:  icon, kind = _ICONS["blocked"], "fail"
    elif "WARN" in status_str:  icon, kind = _ICONS["warn"], "warn"
    else:                       icon, kind = _ICONS["resolved"], "pass"
    return _badge(f"{icon} {_status_label(status_str)}", kind)


def _callout(title, items, kind=""):
    cls  = f"callout callout-{kind}" if kind else "callout"
    rows = "".join(f"<p>{item}</p>" for item in items)
    return f'<div class="{cls}"><p class="callout-title">{title}</p>{rows}</div>'


def _dt_table(headers, rows, id_attr="", cls="pkg-table"):
    id_part = f' id="{_esc(id_attr)}"' if id_attr else ""
    ths = "".join(f"<th>{h}</th>" for h in headers)
    trs = "".join(
        "<tr>" + "".join(f"<td>{c}</td>" for c in row) + "</tr>"
        for row in rows
    )
    return (f'<table class="{_esc(cls)}"{id_part}>'
            f'<thead><tr>{ths}</tr></thead>'
            f'<tbody>{trs}</tbody></table>')


_DT_MODAL = """\
<div id="dt-modal" class="dt-modal">
  <div class="dt-dialog">
    <div class="dt-header">
      <span class="dt-title" id="dt-title">Dependency tree</span>
      <div class="dt-controls">
        <button id="dt-filter" class="dt-ctrl-btn">&#x274C; Rejected only</button>
        <button id="dt-dir" class="dt-ctrl-btn">&#x21C4; Who uses this</button>
        <button id="dt-close" class="dt-ctrl-btn">&#x2715;</button>
      </div>
    </div>
    <code class="dt-purl" id="dt-purl"></code>
    <div class="dt-pkg-meta" id="dt-pkg-meta"></div>
    <div class="dt-body">
      <div class="dt2-tree" id="dt-pre"></div>
    </div>
  </div>
</div>"""


# ---------------------------------------------------------------------------
# Claude Code bridge — a "⋮" actions menu on every finding surface.
#
# SAFE cards, the policy/CVE/package tables, and the governance/malware callouts
# each carry a kebab (⋮) menu with: Accept risk, Triage issue, Fix with AI, and
# Ask an AI (which opens a modal of 4 pre-canned questions + a free-form box).
# On load the page probes the local bridge (scripts/bridge.py) at /ping:
#   online   a menu click POSTs the intent to the bridge queue; Claude picks it up
#   offline  the same click copies a paste-ready prompt to the clipboard
# Each menu carries the entity identity (kind/target/purl/manifest/label) in
# data-attributes. The port must match bridge.py's DEFAULT_PORT.
# ---------------------------------------------------------------------------

_BRIDGE_PORT = 7357


# ---------------------------------------------------------------------------
# Inline Material Symbols (Apache-2.0) for the UI "chrome" — monochrome (themed
# via currentColor) except the AI sparkle, which uses a purple->blue gradient.
# Single source of truth: rendered straight into Python HTML, and injected as
# window.RL_ICO for the JS-built chat/profile UI. Colorful status emoji are left
# as-is on purpose.
# ---------------------------------------------------------------------------

# SVG sprite: every icon path is defined ONCE in a hidden <defs> and referenced by <use>. A large
# report renders 60k+ icons; inlining each full <path> bloats the file by megabytes. <use> keeps the
# path data single-instance (big byte cut → faster parse) while each call site stays a tiny <svg>.
# _svg() registers the path (dedup by exact string) and returns a <use>; _sprite_defs() emits the
# collected <symbol>s once. <use> resolves by id regardless of document order, so the sprite can be
# appended after all render calls.
_SPRITE_SYMBOLS: dict[str, str] = {}


def _sym_id(path: str) -> str:
    sid = _SPRITE_SYMBOLS.get(path)
    if sid is None:
        sid = f"si{len(_SPRITE_SYMBOLS)}"
        _SPRITE_SYMBOLS[path] = sid
    return sid


def _sprite_defs() -> str:
    """The single hidden sprite holding every icon path registered via _svg()."""
    syms = "".join(
        f'<symbol id="{sid}" viewBox="0 0 24 24"><path d="{path}"/></symbol>'
        for path, sid in _SPRITE_SYMBOLS.items()
    )
    return (f'<svg width="0" height="0" aria-hidden="true" style="position:absolute" '
            f'class="rl-sprite"><defs>{syms}</defs></svg>')


def _svg(path, size, cls="rl-ico"):
    return (f'<svg class="{cls}" width="{size}" height="{size}" viewBox="0 0 24 24" '
            f'aria-hidden="true"><use href="#{_sym_id(path)}"/></svg>')


_ICONS = {
    "gear":   _svg("M19.14 12.94c.04-.3.06-.61.06-.94 0-.32-.02-.64-.07-.94l2.03-1.58c.18-.14.23-.41.12-.61l-1.92-3.32c-.12-.22-.37-.29-.59-.22l-2.39.96c-.5-.38-1.03-.7-1.62-.94l-.36-2.54c-.04-.24-.24-.41-.48-.41h-3.84c-.24 0-.43.17-.47.41l-.36 2.54c-.59.24-1.13.57-1.62.94l-2.39-.96c-.22-.08-.47 0-.59.22L2.74 8.87c-.12.21-.08.47.12.61l2.03 1.58c-.05.3-.09.63-.09.94s.02.64.07.94l-2.03 1.58c-.18.14-.23.41-.12.61l1.92 3.32c.12.22.37.29.59.22l2.39-.96c.5.38 1.03.7 1.62.94l.36 2.54c.05.24.24.41.48.41h3.84c.24 0 .44-.17.47-.41l.36-2.54c.59-.24 1.13-.56 1.62-.94l2.39.96c.22.08.47 0 .59-.22l1.92-3.32c.12-.22.07-.47-.12-.61l-2.01-1.58zM12 15.6c-1.98 0-3.6-1.62-3.6-3.6s1.62-3.6 3.6-3.6 3.6 1.62 3.6 3.6-1.62 3.6-3.6 3.6z", 18),
    "close":  _svg("M19 6.41 17.59 5 12 10.59 6.41 5 5 6.41 10.59 12 5 17.59 6.41 19 12 13.41 17.59 19 19 17.59 13.41 12z", 17),
    "send":   _svg("M2.01 21 23 12 2.01 3 2 10l15 2-15 2z", 18),
    "kebab":  _svg("M12 8c1.1 0 2-.9 2-2s-.9-2-2-2-2 .9-2 2 .9 2 2 2zm0 2c-1.1 0-2 .9-2 2s.9 2 2 2 2-.9 2-2-.9-2-2-2zm0 6c-1.1 0-2 .9-2 2s.9 2 2 2 2-.9 2-2-.9-2-2-2z", 18),
    "chev":   _svg("M10 6 8.59 7.41 13.17 12l-4.58 4.59L10 18l6-6z", 16),
    "chevR":  _svg("M10 6 8.59 7.41 13.17 12l-4.58 4.59L10 18l6-6z", 22),
    "chevL":  _svg("M14 6 15.41 7.41 10.83 12l4.58 4.59L14 18l-6-6z", 22),
    "min":    _svg("M19 13H5v-2h14z", 18),
    "max":    _svg("M7 14H5v5h5v-2H7zm-2-4h2V7h3V5H5zm12 7h-3v2h5v-5h-2zM14 5v2h3v3h2V5z", 16),
    "maxoff": _svg("M5 16h3v3h2v-5H5zm3-8H5v2h5V5H8zm6 11h2v-3h3v-2h-5zm2-11V5h-2v5h5V8z", 16),
    "aistar": _svg("M19 9l1.25-2.75L23 5l-2.75-1.25L19 1l-1.25 2.75L15 5l2.75 1.25L19 9zm-7.5.5L9 4 6.5 9.5 1 12l5.5 2.5L9 20l2.5-5.5L17 12l-5.5-2.5zM19 15l-1.25 2.75L15 19l2.75 1.25L19 23l1.25-2.75L23 19l-2.75-1.25L19 15z", 16, "rl-aistar"),
    # kebab menu actions (monochrome, inherit the menu text/hover colour)
    "accept": _svg("M9 16.17 4.83 12l-1.42 1.41L9 19 21 7l-1.41-1.41z", 18),
    "triage": _svg("M15.5 14h-.79l-.28-.27a6.5 6.5 0 1 0-.7.7l.27.28v.79l5 4.99L20.49 19zm-6 0A4.5 4.5 0 1 1 14 9.5 4.5 4.5 0 0 1 9.5 14z", 18),
    "fix":    _svg("M22.7 19l-9.1-9.1c.9-2.3.4-5-1.5-6.9-2-2-5-2.4-7.4-1.3L9 6 6 9 1.6 4.7C.4 7.1.9 10.1 2.9 12.1c1.9 1.9 4.6 2.4 6.9 1.5l9.1 9.1c.4.4 1 .4 1.4 0l2.3-2.3c.5-.4.5-1.1.1-1.4z", 18),
    # remediation legend (colour-coded status)
    "resolved": _svg("M12 2C6.48 2 2 6.48 2 12s4.48 10 10 10 10-4.48 10-10S17.52 2 12 2zm-2 15-5-5 1.41-1.41L10 14.17l7.59-7.59L19 8z", 16, "rl-ico rl-ico-ok"),
    "accepted": _svg("M12 1 3 5v6c0 5.55 3.84 10.74 9 12 5.16-1.26 9-6.45 9-12V5zm-2 16-4-4 1.41-1.41L10 14.17l6.59-6.59L18 9z", 16, "rl-ico rl-ico-acc"),
    "blocked":  _svg("M12 2C6.47 2 2 6.47 2 12s4.47 10 10 10 10-4.47 10-10S17.53 2 12 2zm5 13.59L15.59 17 12 13.41 8.41 17 7 15.59 10.59 12 7 8.41 8.41 7 12 10.59 15.59 7 17 8.41 13.41 12z", 16, "rl-ico rl-ico-bad"),
    "pending":  _svg("M11.99 2C6.47 2 2 6.48 2 12s4.47 10 9.99 10C17.52 22 22 17.52 22 12S17.52 2 11.99 2zM12 20c-4.42 0-8-3.58-8-8s3.58-8 8-8 8 3.58 8 8-3.58 8-8 8zm.5-13H11v6l5.25 3.15.75-1.23-4.5-2.67z", 16, "rl-ico rl-ico-warn"),
    "block":    _svg("M12 2C6.48 2 2 6.48 2 12s4.48 10 10 10 10-4.48 10-10S17.52 2 12 2zM4 12c0-4.42 3.58-8 8-8 1.85 0 3.55.63 4.9 1.69L5.69 16.9C4.63 15.55 4 13.85 4 12zm8 8c-1.85 0-3.55-.63-4.9-1.69L18.31 7.1C19.37 8.45 20 10.15 20 12c0 4.42-3.58 8-8 8z", 16, "rl-ico rl-ico-bad"),
    # package-card link prefixes (monochrome, inherit the link colour)
    "report":   _svg("M14 2H6c-1.1 0-1.99.9-1.99 2L4 20c0 1.1.89 2 1.99 2H18c1.1 0 2-.9 2-2V8l-6-6zm2 16H8v-2h8v2zm0-4H8v-2h8v2zm-3-5V3.5L18.5 9H13z", 15),
    "flip":     _svg("M15 21h2v-2h-2v2zm4-12h2V7h-2v2zM3 5v14c0 1.1.9 2 2 2h4v-2H5V5h4V3H5c-1.1 0-2 .9-2 2zm16-2v2h2c0-1.1-.9-2-2-2zM11 23h2V1h-2v22zm8-6h2v-2h-2v2zM15 5h2V3h-2v2zm4 8h2v-2h-2v2zm0 8c1.1 0 2-.9 2-2h-2v2z", 15),
    "tree":     _svg("M22 11V3h-7v3H9V3H2v8h7V8h2v10h4v3h7v-8h-7v3h-2V8h2v3z", 15),
    # status / semantic (colour via class)
    "warn":     _svg("M1 21h22L12 2 1 21zm12-3h-2v-2h2v2zm0-4h-2v-4h2v4z", 16, "rl-ico rl-ico-warn"),
    "malware":    _svg("M12 2L4 5v6.09c0 5.05 3.41 9.76 8 10.91 4.59-1.15 8-5.86 8-10.91V5l-8-3zm3.59 5L17 8.41 13.41 12 17 15.59 15.59 17 12 13.41 8.41 17 7 15.59 10.59 12 7 8.41 8.41 7 12 10.59z", 16, "rl-ico rl-ico-bad"),
    # external / new-window link glyph for the upgrade dialog's version tiles (Material open_in_new)
    "open_new":   _svg("M19 19H5V5h7V3H5c-1.11 0-2 .9-2 2v14c0 1.1.89 2 2 2h14c1.1 0 2-.9 2-2v-7h-2v7zM14 3v2h3.59l-9.83 9.83 1.41 1.41L19 6.41V10h2V3h-7z", 12),
    "lock":     _svg("M18 8h-1V6c0-2.76-2.24-5-5-5S7 3.24 7 6v2H6c-1.1 0-2 .9-2 2v10c0 1.1.9 2 2 2h12c1.1 0 2-.9 2-2V10c0-1.1-.9-2-2-2zM9 6c0-1.66 1.34-3 3-3s3 1.34 3 3v2H9V6zm9 14H6V10h12v10zm-6-3c1.1 0 2-.9 2-2s-.9-2-2-2-2 .9-2 2 .9 2 2 2z", 15),
    "stop":     _svg("M12 2C6.48 2 2 6.48 2 12s4.48 10 10 10 10-4.48 10-10S17.52 2 12 2zm5 11H7v-2h10v2z", 16, "rl-ico rl-ico-bad"),
    # object / chrome (monochrome)
    # package / link kept as emoji by preference — they read better than the mono icons
    # here. Wrapped in .rl-emoji so they get the same optical baseline nudge as the inline
    # Material icons (bare emoji ride high). Every call site (Python + window.RL_ICO in JS)
    # uses these, so the wrapper applies everywhere they render.
    "package":  '<span class="rl-emoji">📦</span>',
    "link":     '<span class="rl-emoji">🔗</span>',
    "calendar": _svg("M17 12h-5v5h5v-5zM16 1v2H8V1H6v2H5c-1.11 0-1.99.9-1.99 2L3 19c0 1.1.89 2 2 2h14c1.1 0 2-.9 2-2V5c0-1.1-.9-2-2-2h-1V1h-2zm3 18H5V8h14v11z", 14),
    "license":  _svg("M12 3c-1.27 0-2.4.8-2.82 2H3v2h2.95L2 14c0 1.66 1.79 3 4 3s4-1.34 4-3L7.05 7h2.13c.34.6.91 1.06 1.59 1.26V19H4v2h16v-2h-7V8.26c.68-.2 1.25-.66 1.59-1.26h2.13L14 14c0 1.66 1.79 3 4 3s4-1.34 4-3l-3.95-7H21V5h-6.18C14.4 3.8 13.27 3 12 3zM6 8.66L7.79 13H4.21L6 8.66zm12 0L19.79 13h-3.58L18 8.66z", 14),
    "doc":      _svg("M14 2H6c-1.1 0-2 .9-2 2v16c0 1.1.89 2 1.99 2H18c1.1 0 2-.9 2-2V8l-6-6zm4 18H6V4h7v5h5v11z", 14),
    "download": _svg("M19 9h-4V3H9v6H5l7 7 7-7zM5 18v2h14v-2H5z", 14),
    "pin":      _svg("M12 2C8.13 2 5 5.13 5 9c0 5.25 7 13 7 13s7-7.75 7-13c0-3.87-3.13-7-7-7zm0 9.5c-1.38 0-2.5-1.12-2.5-2.5s1.12-2.5 2.5-2.5 2.5 1.12 2.5 2.5-1.12 2.5-2.5 2.5z", 14),
    "clipboard": _svg("M19 3h-4.18C14.4 1.84 13.3 1 12 1c-1.3 0-2.4.84-2.82 2H5c-1.1 0-2 .9-2 2v14c0 1.1.9 2 2 2h14c1.1 0 2-.9 2-2V5c0-1.1-.9-2-2-2zm-7 0c.55 0 1 .45 1 1s-.45 1-1 1-1-.45-1-1 .45-1 1-1zm2 14H7v-2h7v2zm3-4H7v-2h10v2zm0-4H7V7h10v2z", 14),
    "bolt":     _svg("M11 21h-1l1-7H6.5c-.58 0-.57-.32-.38-.66.19-.34.05-.08.07-.12 1.29-2.28 3.23-5.68 5.81-10.22h1l-1 7h3.5c.49 0 .56.33.47.51l-.07.15C12.96 17.55 11 21 11 21z", 14),
    "info":     _svg("M11 7h2v2h-2zm0 4h2v6h-2zm1-9C6.48 2 2 6.48 2 12s4.48 10 10 10 10-4.48 10-10S17.52 2 12 2zm0 18c-4.41 0-8-3.59-8-8s3.59-8 8-8 8 3.59 8 8-3.59 8-8 8z", 14),
    "user":     _svg("M12 12c2.21 0 4-1.79 4-4s-1.79-4-4-4-4 1.79-4 4 1.79 4 4 4zm0 2c-2.67 0-8 1.34-8 4v2h16v-2c0-2.66-5.33-4-8-4z", 14),
    "copy":     _svg("M16 1H4c-1.1 0-2 .9-2 2v14h2V3h12V1zm3 4H8c-1.1 0-2 .9-2 2v14c0 1.1.9 2 2 2h11c1.1 0 2-.9 2-2V7c0-1.1-.9-2-2-2zm0 16H8V7h11v14z", 14),
    "refresh":  _svg("M17.65 6.35C16.2 4.9 14.21 4 12 4c-4.42 0-7.99 3.58-7.99 8s3.57 8 7.99 8c3.73 0 6.84-2.55 7.73-6h-2.08c-.82 2.33-3.04 4-5.65 4-3.31 0-6-2.69-6-6s2.69-6 6-6c1.66 0 3.14.69 4.22 1.78L13 11h7V4l-2.35 2.35z", 14),
    "swap":     _svg("M6.99 11L3 15l3.99 4v-3H14v-2H6.99v-2zM21 9l-3.99-4v3H10v2h7.01v2L21 9z", 14),
    "find":     _svg("M7 9H2V7h5v2zm0 3H2v2h5v-2zm13.59 7-3.83-3.83c-.8.52-1.74.83-2.76.83-2.76 0-5-2.24-5-5s2.24-5 5-5 5 2.24 5 5c0 1.02-.31 1.96-.83 2.76L22 17.59 20.59 19zM17 11c0-1.65-1.35-3-3-3s-3 1.35-3 3 1.35 3 3 3 3-1.35 3-3zM2 19h10v-2H2v2z", 14),
    "check":    _svg("M9 16.17 4.83 12l-1.42 1.41L9 19 21 7l-1.41-1.41z", 14),
    "wrench":   _svg("M22.7 19l-9.1-9.1c.9-2.3.4-5-1.5-6.9-2-2-5-2.4-7.4-1.3L9 6 6 9 1.6 4.7C.4 7.1.9 10.1 2.9 12.1c1.9 1.9 4.6 2.4 6.9 1.5l9.1 9.1c.4.4 1 .4 1.4 0l2.3-2.3c.5-.4.5-1.1.1-1.4z", 14),
    # toast status icons (Material check_circle / error) -- inherit currentColor (white in toasts)
    "ok_circle":  _svg("M12 2C6.48 2 2 6.48 2 12s4.48 10 10 10 10-4.48 10-10S17.52 2 12 2zm-2 15-5-5 1.41-1.41L10 14.17l7.59-7.59L19 8z", 20),
    "err_circle": _svg("M12 2C6.48 2 2 6.48 2 12s4.48 10 10 10 10-4.48 10-10S17.52 2 12 2zm1 15h-2v-2h2v2zm0-4h-2V7h2v6z", 20),
    "moon":     _svg("M12 3c-4.97 0-9 4.03-9 9s4.03 9 9 9 9-4.03 9-9c0-.46-.04-.92-.1-1.36-.98 1.37-2.58 2.26-4.4 2.26-2.98 0-5.4-2.42-5.4-5.4 0-1.81.89-3.42 2.26-4.4C12.92 3.04 12.46 3 12 3z", 17),
    "sun":      _svg("M12 7c-2.76 0-5 2.24-5 5s2.24 5 5 5 5-2.24 5-5-2.24-5-5-5zM2 13h2c.55 0 1-.45 1-1s-.45-1-1-1H2c-.55 0-1 .45-1 1s.45 1 1 1zm18 0h2c.55 0 1-.45 1-1s-.45-1-1-1h-2c-.55 0-1 .45-1 1s.45 1 1 1zM11 2v2c0 .55.45 1 1 1s1-.45 1-1V2c0-.55-.45-1-1-1s-1 .45-1 1zm0 18v2c0 .55.45 1 1 1s1-.45 1-1v-2c0-.55-.45-1-1-1s-1 .45-1 1zM5.99 4.58c-.39-.39-1.03-.39-1.41 0-.39.39-.39 1.03 0 1.41l1.06 1.06c.39.39 1.03.39 1.41 0 .39-.39.39-1.03 0-1.41L5.99 4.58zm12.37 12.37c-.39-.39-1.03-.39-1.41 0-.39.39-.39 1.03 0 1.41l1.06 1.06c.39.39 1.03.39 1.41 0 .39-.39.39-1.03 0-1.41l-1.06-1.06zm1.06-10.96c.39-.39.39-1.03 0-1.41-.39-.39-1.03-.39-1.41 0l-1.06 1.06c-.39.39-.39 1.03 0 1.41s1.03.39 1.41 0l1.06-1.06zM7.05 18.36c.39-.39.39-1.03 0-1.41-.39-.39-1.03-.39-1.41 0l-1.06 1.06c-.39.39-.39 1.03 0 1.41s1.03.39 1.41 0l1.06-1.06z", 17),
    "arrow":    _svg("M12 4l-1.41 1.41L16.17 11H4v2h12.17l-5.58 5.59L12 20l8-8z", 13),
    "plus":     _svg("M19 13h-6v6h-2v-6H5v-2h6V5h2v6h6z", 16),
    "history":  _svg("M13 3c-4.97 0-9 4.03-9 9H1l3.89 3.89.07.14L9 12H6c0-3.87 3.13-7 7-7s7 3.13 7 7-3.13 7-7 7c-1.93 0-3.68-.79-4.94-2.06l-1.42 1.42C8.27 19.99 10.51 21 13 21c4.97 0 9-4.03 9-9s-4.03-9-9-9zm-1 5v5l4.28 2.54.72-1.21-3.5-2.08V8z", 16),
    "trash":    _svg("M6 19c0 1.1.9 2 2 2h8c1.1 0 2-.9 2-2V7H6v12zM8.46 11.88l1.41-1.41L12 12.59l2.12-2.12 1.41 1.41L13.41 14l2.12 2.12-1.41 1.41L12 15.41l-2.12 2.12-1.41-1.41L10.59 14l-2.13-2.12zM15.5 4l-1-1h-5l-1 1H5v2h14V4z", 15),
    # red registry-status icons: removed -> trash-can-with-X (delete_forever), quarantined -> "do not touch" (forbidden circle-slash)
    "trash_red":_svg("M6 19c0 1.1.9 2 2 2h8c1.1 0 2-.9 2-2V7H6v12zM8.46 11.88l1.41-1.41L12 12.59l2.12-2.12 1.41 1.41L13.41 14l2.12 2.12-1.41 1.41L12 15.41l-2.12 2.12-1.41-1.41L10.59 14l-2.13-2.12zM15.5 4l-1-1h-5l-1 1H5v2h14V4z", 14, "rl-ico rl-ico-bad"),
    "no_touch": _svg("M12 2C6.48 2 2 6.48 2 12s4.48 10 10 10 10-4.48 10-10S17.52 2 12 2zM4 12c0-4.42 3.58-8 8-8 1.85 0 3.55.63 4.9 1.69L5.69 16.9C4.63 15.55 4 13.85 4 12zm8 8c-1.85 0-3.55-.63-4.9-1.69L18.31 7.1C19.37 8.45 20 10.15 20 12c0 4.42-3.58 8-8 8z", 14, "rl-ico rl-ico-bad"),
    # plan-bar transport controls — hollow circled variants (inherit the button text colour)
    "run":      _svg("M10 16.5l6-4.5-6-4.5v9zM12 2C6.48 2 2 6.48 2 12s4.48 10 10 10 10-4.48 10-10S17.52 2 12 2zm0 18c-4.41 0-8-3.59-8-8s3.59-8 8-8 8 3.59 8 8-3.59 8-8 8z", 16),
    "stopsq":   _svg("M12 2C6.48 2 2 6.48 2 12s4.48 10 10 10 10-4.48 10-10S17.52 2 12 2zm0 18c-4.41 0-8-3.59-8-8s3.59-8 8-8 8 3.59 8 8-3.59 8-8 8zM9 9h6v6H9z", 16),
    "ffwd":     _svg("M4 18l8.5-6L4 6v12zm9-12v12l8.5-6L13 6z", 16),
    # suppress = lower the policy gate (trending_down)
    "suppress": _svg("M16 18l2.29-2.29-4.88-4.88-4 4L2 7.41 3.41 6l6 6 4-4 6.3 6.29L22 12v6z", 18),
    # revert = undo a change we made (undo arrow)
    "revert":   _svg("M12 5V1L7 6l5 5V7c3.31 0 6 2.69 6 6s-2.69 6-6 6-6-2.69-6-6H4c0 4.42 3.58 8 8 8s8-3.58 8-8-3.58-8-8-8z", 18),
    "camera": _svg("M12 15.2a3.2 3.2 0 1 0 0-6.4 3.2 3.2 0 0 0 0 6.4zM9 2 7.17 4H4c-1.1 0-2 .9-2 2v12c0 1.1.9 2 2 2h16c1.1 0 2-.9 2-2V6c0-1.1-.9-2-2-2h-3.17L15 2H9zm3 15c-2.76 0-5-2.24-5-5s2.24-5 5-5 5 2.24 5 5-2.24 5-5 5z", 18),
}

# Filled disc for CVSS severity dots — coloured by class (rl-ico-crit/-high/-med/-low).
_CIRCLE_PATH = "M12 2C6.48 2 2 6.48 2 12s4.48 10 10 10 10-4.48 10-10S17.52 2 12 2z"


def _sev_dot(sev):
    """A coloured severity disc for `sev` in {crit,high,med,low}. Carries .rl-dot so it
    opts out of the generic inline-icon -3px nudge (too much for a 12px bullet)."""
    return _svg(_CIRCLE_PATH, 12, f"rl-ico rl-dot rl-ico-{sev}")


def _act_key(manifest_id, purl):
    return (manifest_id or "", short_purl(purl))


def _act_level(manifest_id, purl):
    """The package's provenance level (direct/transitive/lock/unknown) for the kebab gate, from the
    per-build `_ACT_LEVELS` map. Empty when unknown/unpopulated — the JS gate then fails open."""
    return _ACT_LEVELS.get(_act_key(manifest_id, purl), "")


def _kebab(kind, purl="", manifest_id="", target="", label="", gate="", reverted="", refetch=False):
    """Render a kebab actions menu trigger for one finding surface.

    `gate` is the finding's current policy-gate tier (pass/warning/fail); the JS menu
    uses it to offer only the valid "Suppress to <lower tier>" options for policy/safe.
    `reverted` is set (to the change type: accept/suppress/governance) when this finding
    carries a change we made — the menu then offers a generic "Revert changes".
    `refetch` is set on a package whose scan came back "unavailable, check later" — the menu
    then offers "Fetch again" (re-scan just this purl and merge it back).
    `data-rl-act` carries the package's provenance level (looked up here, not threaded through every
    caller); menuSpec() drops Fix/Upgrade for a `transitive` package on every finding kind.

    In non-interactive builds (the card-only `render_package_card` mode) no action menu is emitted at
    all — the card shows its data with no report-level controls.
    """
    if not _INTERACTIVE:
        return ""
    return (
        f'<button type="button" class="rl-kebab" aria-label="Finding actions" '
        f'data-rl-kind="{_esc(kind)}" data-rl-purl="{_esc(purl)}" '
        f'data-rl-manifest="{_esc(manifest_id)}" data-rl-target="{_esc(target)}" '
        f'data-rl-label="{_esc(label)}" data-rl-gate="{_esc(gate)}" '
        f'data-rl-act="{_esc(_act_level(manifest_id, purl))}" '
        f'data-rl-reverted="{_esc(reverted)}" data-rl-refetch="{"1" if refetch else ""}">'
        f'{_ICONS["kebab"]}</button>'
    )


_BRIDGE_CSS = """
.rl-bridge-chip{display:flex;align-items:center;gap:6px;padding:5px 10px;border-radius:20px;
  font-size:11px;font-weight:600;border:1px solid var(--border);background:var(--surface);
  color:var(--text-muted);box-shadow:0 2px 6px var(--shadow);cursor:default;
  user-select:none;opacity:.8;transition:opacity .15s;}
.rl-bridge-chip:hover{opacity:1;}
.rl-bridge-dot{width:7px;height:7px;border-radius:50%;background:#9aa3ad;}
.rl-bridge-chip.rl-bridge-on .rl-bridge-dot{background:#22a565;}
.rl-bridge-plus{margin:-2px 1px -2px -4px;border:none;background:none;color:var(--text-muted);
  line-height:0;cursor:pointer;padding:3px;border-radius:5px;display:inline-flex;align-items:center;}
.rl-bridge-plus .rl-ico{width:16px;height:16px;}
.rl-bridge-plus:hover{background:var(--bg);color:var(--link);}
.rl-bridge-hist{margin:-2px -4px -2px 2px;border:none;background:none;color:var(--text-muted);
  line-height:0;cursor:pointer;padding:3px;border-radius:5px;display:inline-flex;align-items:center;}
.rl-bridge-hist .rl-ico{width:16px;height:16px;}
.rl-bridge-hist:hover{background:var(--bg);color:var(--link);}
/* chat-history popover (list of past conversations, opened from the history button) */
.rl-hist-pop{position:fixed;z-index:90;width:340px;max-height:60vh;overflow:auto;background:var(--surface);
  border:1px solid var(--border);border-radius:10px;padding:6px;box-shadow:0 10px 30px rgba(0,0,0,.22);}
.rl-hist-empty{padding:14px 12px;color:var(--text-muted);font-size:.82rem;text-align:center;}
.rl-hist-item{display:flex;align-items:center;gap:2px;border-radius:7px;color:var(--text);}
.rl-hist-main{flex:1;min-width:0;cursor:pointer;padding:8px 9px;border-radius:7px;}
.rl-hist-main:hover{background:var(--bg);}
.rl-hist-del{flex:0 0 auto;border:none;background:none;color:var(--text-muted);cursor:pointer;
  padding:6px;border-radius:6px;line-height:0;opacity:.55;transition:opacity .12s,color .12s,background .12s;}
.rl-hist-del .rl-ico{width:15px;height:15px;}
.rl-hist-del:hover{opacity:1;color:var(--badge-fail-text);background:var(--bg);}
.rl-hist-top{display:flex;align-items:center;gap:7px;}
.rl-hist-kind{flex:0 0 auto;font-size:9.5px;font-weight:700;text-transform:uppercase;letter-spacing:.04em;
  color:var(--text-muted);background:var(--bg);border:1px solid var(--border);border-radius:5px;padding:1px 5px;}
.rl-hist-subj{flex:1;min-width:0;font-weight:600;font-size:.82rem;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;}
.rl-hist-when{flex:0 0 auto;font-size:.7rem;color:var(--text-muted);}
.rl-hist-snip{margin-top:2px;font-size:.76rem;color:var(--text-muted);white-space:nowrap;overflow:hidden;text-overflow:ellipsis;}
.rl-hist-foot{padding:7px 10px 4px;font-size:.72rem;color:var(--text-muted);text-align:center;border-top:1px solid var(--border);margin-top:4px;}
.rl-kebab{font:inherit;line-height:0;cursor:pointer;border:none;
  background:none;color:var(--text-muted);padding:3px 5px;border-radius:5px;
  display:inline-flex;align-items:center;justify-content:center;
  transition:background .12s,color .12s;}
.rl-kebab:hover{background:var(--bg);color:var(--text);}
td.rl-cell{text-align:center;width:1%;white-space:nowrap;vertical-align:middle;}
th.rl-check,td.rl-check{width:1%;text-align:center;vertical-align:middle;padding:0 4px;}
.rl-cve-check,.rl-cve-all{cursor:pointer;width:15px;height:15px;margin:0;vertical-align:middle;}
.rl-bulk-row td{padding:0;border:none;background:none;}
.rl-bulk{display:flex;align-items:center;gap:10px;flex-wrap:wrap;padding:7px 11px;
  background:var(--surface-alt);border-bottom:1px solid var(--border);}
.rl-bulk-count{font-size:12px;font-weight:700;color:var(--text);}
.rl-bulk-actions{display:flex;gap:6px;flex-wrap:wrap;}
.rl-bulk-btn{font:inherit;font-size:12px;font-weight:600;cursor:pointer;padding:5px 11px;
  border-radius:6px;border:1px solid var(--border);background:var(--surface);color:var(--text);
  transition:background .12s,color .12s,border-color .12s;}
.rl-bulk-btn:hover{background:var(--bg);color:var(--link);border-color:var(--link);}
.rl-bulk-clear{margin-left:auto;background:none;border:none;color:var(--text-muted);
  font:inherit;font-size:12px;cursor:pointer;text-decoration:underline;}
.rl-bulk-clear:hover{color:var(--text);}
.safe-card-actions{margin-left:auto;display:flex;align-items:center;padding-right:6px;}
.callout-gov p:not(.callout-title),.callout-malware p:not(.callout-title){
  display:flex;align-items:center;justify-content:space-between;gap:10px;}
.callout-txt{min-width:0;}
.callout-act{flex:0 0 auto;display:flex;align-items:center;}
.rl-menu{position:fixed;z-index:80;min-width:182px;background:var(--surface);
  border:1px solid var(--border);border-radius:9px;padding:5px;
  box-shadow:0 8px 26px rgba(0,0,0,.2);}
.rl-menu-item{display:flex;align-items:center;gap:9px;width:100%;text-align:left;
  font:inherit;font-size:13px;font-weight:500;color:var(--text);background:none;
  border:none;border-radius:6px;padding:8px 10px;cursor:pointer;}
.rl-menu-item:hover{background:var(--bg);color:var(--link);}
.rl-menu-ic{width:17px;text-align:center;font-size:13px;}
/* The dock scrolls (overflow-y:auto, which also clips horizontally), so it would shear the chat
   windows' drop shadow. Anchor it to the viewport edges and pad inwards instead -- 16px to the
   screen edge (keeps the windows 16px off the corner) and ~42px on the page-facing top/left so the
   shadow has room to fade out rather than hard-clipping into a band at the top. */
.rl-dock{position:fixed;right:0;bottom:var(--rl-bar-h,0px);z-index:88;display:flex;
  flex-direction:column;align-items:flex-end;gap:10px;transition:bottom .15s;
  max-height:calc(100vh - 32px);overflow-y:auto;padding:42px 16px 16px 42px;}
.rl-chat{width:360px;max-width:calc(100vw - 32px);max-height:68vh;display:flex;
  flex-direction:column;background:var(--surface);border:1px solid var(--border);
  border-radius:12px;box-shadow:0 14px 44px rgba(0,0,0,.34);overflow:hidden;flex:0 0 auto;}
.rl-chat.min{max-height:none;}
.rl-chat.min .rl-chat-log,
.rl-chat.min .rl-chat-quick,.rl-chat.min .rl-chat-input{display:none;}
.rl-chat.min .rl-chat-head{border-bottom:none;cursor:pointer;}
.rl-chat.min .rl-chat-sub{padding-bottom:7px;cursor:pointer;}
.rl-chat-head{display:flex;align-items:center;justify-content:space-between;gap:8px;
  padding:10px 12px;border-bottom:1px solid var(--border);}
.rl-chat-title{font-size:14px;font-weight:700;color:var(--text);flex:1;min-width:0;
  overflow:hidden;text-overflow:ellipsis;white-space:nowrap;}
.rl-chat-badge{display:none;min-width:17px;height:17px;padding:0 4px;border-radius:9px;
  background:#e0483d;color:#fff;font-size:11px;font-weight:700;
  align-items:center;justify-content:center;flex:0 0 auto;}
.rl-chat-ctrls{display:flex;gap:1px;flex:0 0 auto;}
.rl-chat-max,.rl-chat-min,.rl-chat-x{background:none;border:none;line-height:0;
  cursor:pointer;color:var(--text-muted);padding:4px 6px;border-radius:5px;
  display:inline-flex;align-items:center;justify-content:center;}
.rl-chat-max:hover,.rl-chat-min:hover,.rl-chat-x:hover{background:var(--bg);color:var(--text);}
.rl-chat-backdrop{position:fixed;inset:0;z-index:200;background:rgba(0,0,0,.45);}
.rl-chat.rl-chat-center{position:fixed;top:50%;left:50%;transform:translate(-50%,-50%);
  width:min(760px,92vw);height:88vh;max-height:88vh;z-index:201;}
/* As a flex child the subline defaults to flex-shrink:1, so the chat's height cap squeezes it
   below its natural height and overflow:hidden (needed for the ellipsis) shears the descenders
   (y/p/g/j tails). flex:0 0 auto pins it to its content height; only the log flexes. */
.rl-chat-sub{flex:0 0 auto;padding:5px 14px 6px;font-size:10px;line-height:1.5;
  color:var(--text-muted);font-family:ui-monospace,Menlo,Consolas,monospace;
  box-sizing:border-box;max-width:100%;
  overflow:hidden;text-overflow:ellipsis;white-space:nowrap;}
.rl-chat-sub a.rl-jump{color:var(--link);text-decoration:none;cursor:pointer;}
.rl-chat-sub a.rl-jump:hover{text-decoration:underline;}
.rl-chat-log{flex:1;overflow-y:auto;overscroll-behavior:contain;padding:12px 14px;display:flex;scrollbar-width:thin;scrollbar-color:var(--border) transparent;
  flex-direction:column;gap:10px;min-height:64px;}
.rl-msg{display:flex;}
.rl-msg-user{justify-content:flex-end;}
.rl-msg-ai,.rl-msg-sys{justify-content:flex-start;}
.rl-bubble{max-width:86%;padding:8px 11px;border-radius:10px;font-size:13px;
  line-height:1.5;word-wrap:break-word;overflow-wrap:anywhere;}
.rl-msg-user .rl-bubble{background:var(--link);color:#fff;border-bottom-right-radius:3px;}
.rl-msg-ai .rl-bubble{background:var(--bg);color:var(--text);
  border:1px solid var(--border);border-bottom-left-radius:3px;}
.rl-msg-sys .rl-bubble{background:none;border:1px dashed var(--border);
  color:var(--text-muted);font-size:12px;}
.rl-bubble pre{background:var(--code-bg);border-radius:6px;padding:8px;
  overflow-x:auto;margin:6px 0;}
.rl-bubble code{font-family:ui-monospace,Menlo,Consolas,monospace;font-size:12px;}
.rl-bubble :not(pre)>code{background:var(--code-bg);color:var(--code-text);
  padding:1px 4px;border-radius:4px;}
.rl-bubble ul{margin:6px 0;padding-left:18px;}
/* markdown headings in chat answers — compact (the bubble is narrow) but clearly distinct from
   body: heading colour, bold, generous top space to separate sections, and a size hierarchy. */
.rl-bubble .rl-md-h{font-weight:700;color:var(--text-heading);line-height:1.3;margin:14px 0 5px;}
.rl-bubble .rl-md-h:first-child{margin-top:0;}
.rl-bubble .rl-md-h1{font-size:1.1rem;}
.rl-bubble .rl-md-h2{font-size:1rem;padding-bottom:4px;border-bottom:1px solid var(--border);}
.rl-bubble .rl-md-h3{font-size:.92rem;}
.rl-bubble .rl-md-h4,.rl-bubble .rl-md-h5,.rl-bubble .rl-md-h6{font-size:.86rem;text-transform:uppercase;letter-spacing:.03em;color:var(--text-muted);}
.rl-bubble table.rl-md-table{border-collapse:collapse;width:100%;margin:7px 0;font-size:12px;}
.rl-bubble table.rl-md-table th,.rl-bubble table.rl-md-table td{
  border:1px solid var(--border);padding:3px 7px;text-align:left;
  vertical-align:top;word-break:break-word;}
.rl-bubble table.rl-md-table th{background:var(--bg);font-weight:600;}
.rl-bubble a{color:var(--link);}
.rl-bubble a.rl-jump{text-decoration:underline;text-underline-offset:2px;cursor:pointer;}
.rl-bubble strong{font-weight:700;}
.pkg-card.rl-flash{animation:rl-flash 1.8s ease-out;}
@keyframes rl-flash{0%,35%{outline:2px solid var(--link);outline-offset:3px;}
  100%{outline:2px solid transparent;outline-offset:3px;}}
.rl-chat-quick{display:flex;flex-direction:column;gap:6px;padding:0 14px 10px;}
.rl-chip{text-align:left;font:inherit;font-size:12px;color:var(--text);
  background:var(--bg);border:1px solid var(--border);border-radius:7px;
  padding:7px 10px;cursor:pointer;transition:border-color .12s,color .12s;}
.rl-chip:hover{border-color:var(--link);color:var(--link);}
.rl-chat-input{display:flex;gap:8px;align-items:center;padding:10px 12px;
  border-top:1px solid var(--border);}
.rl-chat-ta{flex:1;resize:none;font:inherit;font-size:13px;color:var(--text);
  background:var(--bg);border:1px solid var(--border);border-radius:8px;
  padding:8px 10px;max-height:120px;overflow-y:auto;box-sizing:border-box;}
.rl-chat-send{flex:0 0 auto;width:34px;height:34px;border-radius:50%;border:none;
  cursor:pointer;background:var(--primary);color:var(--primary-fg);
  display:inline-flex;align-items:center;justify-content:center;}
.rl-chat-send svg{transform:translate(1px,1px)}  /* optically seat the paper-plane */
.rl-chat-send:hover{filter:brightness(1.08);}
.rl-chat-shot{flex:0 0 auto;width:34px;height:34px;border-radius:8px;border:1px solid var(--border);cursor:pointer;background:var(--bg);color:var(--text-muted);display:inline-flex;align-items:center;justify-content:center;transition:border-color .12s,color .12s;}
.rl-chat-shot:hover{border-color:var(--link);color:var(--link);}
.rl-chat-shot[disabled]{opacity:.55;cursor:default;}
.rl-chat-shot[disabled]:hover{border-color:var(--border);color:var(--text-muted);}
body:not(.rl-online) .rl-chat-shot,body:not(.rl-vision) .rl-chat-shot{display:none}
.rl-bubble img.rl-shot{display:block;width:100%;height:auto;border-radius:6px;border:1px solid rgba(255,255,255,.35);margin-bottom:7px;}
.rl-chat-attach{display:flex;align-items:center;gap:6px;padding:10px 12px;}
.rl-chat-attach[hidden]{display:none;}
.rl-chat-attach img{height:44px;width:auto;max-width:160px;border-radius:6px;border:1px solid var(--border);}
.rl-chat.min .rl-chat-attach{display:none;}
.rl-status{display:block;font-size:12px;color:var(--text-muted);font-style:italic;margin-bottom:2px;}
.rl-typing{display:inline-flex;gap:3px;align-items:center;padding:2px 0;}
.rl-typing span{width:6px;height:6px;border-radius:50%;background:var(--text-muted);
  animation:rl-blink 1.2s infinite;}
.rl-typing span:nth-child(2){animation-delay:.2s;}
.rl-typing span:nth-child(3){animation-delay:.4s;}
@keyframes rl-blink{0%,60%,100%{opacity:.3;}30%{opacity:1;}}
/* Report-updated nudge: a pulsating "Refresh" pill next to the Claude pill, hidden until the
   served report's version changes (a regenerate). Click to reload. */
.rl-refresh{display:none;align-items:center;gap:6px;height:32px;padding:0 14px;
  border-radius:20px;border:1px solid var(--primary);background:var(--primary);color:var(--primary-fg);
  cursor:pointer;font:inherit;font-size:12.5px;font-weight:700;letter-spacing:.01em;
  box-shadow:0 2px 8px var(--shadow);animation:rl-pulse 1.6s ease-in-out infinite;}
.rl-refresh.show{display:inline-flex;}
.rl-refresh .rl-ico{width:16px;height:16px;fill:#fff;}
.rl-refresh:hover{filter:brightness(1.08);}
@keyframes rl-pulse{0%,100%{box-shadow:0 0 0 0 rgba(31,111,235,.55);}50%{box-shadow:0 0 0 8px rgba(31,111,235,0);}}
.rl-toast{position:fixed;left:50%;bottom:calc(54px + var(--rl-bar-h,0px));transform:translateX(-50%) translateY(8px);
  z-index:999;display:flex;align-items:flex-start;gap:10px;padding:12px 15px;border-radius:10px;
  width:max-content;max-width:300px;font-size:13px;font-weight:600;line-height:1.35;
  color:#fff;background:#2d3640;opacity:0;pointer-events:none;
  transition:opacity .18s,transform .18s;box-shadow:0 6px 20px rgba(0,0,0,.30);}
.rl-toast.rl-toast-show{opacity:1;transform:translateX(-50%) translateY(0);}
.rl-toast-ico{flex:0 0 auto;line-height:0;margin-top:-1px;}
.rl-toast-ico .rl-ico{width:20px;height:20px;}
.rl-toast-msg{min-width:0;white-space:normal;overflow-wrap:anywhere;}
.rl-toast.rl-toast-ok{background:#16794a;}
.rl-toast.rl-toast-err{background:#b04a2f;}
/* ---- staged-task plan bar ---- */
.rl-bar{position:fixed;left:0;right:0;bottom:0;z-index:90;display:none;flex-direction:column;
  background:var(--surface);border-top:1px solid var(--border);box-shadow:0 -4px 18px var(--shadow);}
.rl-bar.rl-bar-show{display:flex;}
.rl-bar-main{display:flex;align-items:center;gap:14px;padding:9px 16px;cursor:pointer;}
/* big hit target: full bar-row height + padding reaching the left edge (no hover tint) */
.rl-bar-toggle{display:inline-flex;align-items:center;gap:7px;font:inherit;font-size:13px;font-weight:700;
  color:var(--text);background:none;border:none;cursor:pointer;white-space:nowrap;
  align-self:stretch;padding:10px 16px;margin:-9px 8px -9px -16px;border-radius:0 8px 8px 0;}
.rl-bar-toggle .rl-ico{transition:transform .15s;transform:rotate(-90deg);}
.rl-bar.rl-bar-open .rl-bar-toggle .rl-ico{transform:rotate(90deg);}
.rl-bar-sub{font-weight:400;font-size:12px;color:var(--text-muted);}
.rl-zones{display:flex;gap:10px;margin:0 auto;}
.rl-zone{position:relative;display:inline-flex;align-items:center;justify-content:center;gap:8px;width:158px;box-sizing:border-box;
  font-size:13px;font-weight:600;color:var(--text-muted);
  border:1.5px dashed var(--border);border-radius:9px;padding:13px 16px;transition:.12s;user-select:none;}
.rl-zone .rl-ico{width:16px;height:16px;}
/* single-key shortcut badge, top-right of each zone — only while planning mode is active */
.rl-zone-key{display:none;position:absolute;top:5px;right:6px;min-width:16px;height:16px;padding:0 3px;
  box-sizing:border-box;font-size:10px;font-weight:700;line-height:1;
  color:var(--text-muted);background:var(--bg);border:1px solid var(--border);border-radius:4px;}
body.rl-planning .rl-zone-key{display:inline-flex;align-items:center;justify-content:center;}
.rl-bar-droptarget .rl-zone{border-color:var(--link);color:var(--text);}
.rl-zone.rl-zone-over{border-style:solid;background:var(--bg);transform:translateY(-1px);}
.rl-zone-accept.rl-zone-over{border-color:var(--risk-accepted-text);color:var(--risk-accepted-text);}
.rl-zone-triage.rl-zone-over{border-color:var(--link);color:var(--link);}
.rl-zone-upgrade.rl-zone-over{border-color:var(--sev-h-text);color:var(--sev-h-text);}
.rl-zone-fix.rl-zone-over{border-color:var(--badge-pass-text);color:var(--badge-pass-text);}
.rl-bar-rescan{display:inline-flex;align-items:center;gap:6px;font-size:12px;font-weight:600;
  color:var(--text-muted);white-space:nowrap;cursor:help;}
.rl-bar-rescan[hidden]{display:none;}
.rl-bar-rescan .rl-spin{border-top-color:var(--link);}
.rl-bar-rescan .rl-rescan-lbl{text-decoration:underline dotted;text-underline-offset:2px;}
.rl-bar-exec{display:inline-flex;align-items:center;gap:7px;font:inherit;font-size:13px;font-weight:700;
  cursor:pointer;padding:8px 18px;border-radius:7px;
  background:var(--primary);color:var(--primary-fg);border:1px solid var(--primary);white-space:nowrap;}
.rl-bar-exec .rl-ico{width:16px;height:16px;}
.rl-bar-exec:hover{filter:brightness(.92);}
.rl-bar-exec:disabled{background:var(--border);border-color:var(--border);color:var(--text-muted);cursor:not-allowed;filter:none;}
/* Every button action uses the shared --primary token (mirrors the Electron app's design guide: --primary for buttons, --link for links). */
.rl-bar-list{max-height:226px;overflow:auto;border-bottom:1px solid var(--border);padding:0 16px 6px;display:none;}
.rl-bar.rl-bar-open .rl-bar-list{display:block;}
/* table-like columns shared by header + rows. The action column fits the LONGEST verb
   ("FIND VERSIONS", ~118px at 11.5px bold uppercase + the 15px icon) — at 108px that one
   label wrapped to two lines while every other verb fit. */
.rl-col-act{width:126px;flex:0 0 auto;}
.rl-col-type{width:104px;flex:0 0 auto;}
/* Finding hugs its content (fixed basis, no grow) so the Status column starts right after it,
   identically in the docked and maximized views. Status is the only growing column. */
.rl-col-id{flex:0 1 300px;min-width:0;}
/* in STAGE mode there's no Status column to grow, so let Finding grow instead — keeps the
   Clear-all / maximize controls and the per-row remove (x) aligned to the far right. */
.rl-bar:not(.rl-bar-tracking) .rl-col-id{flex:1 1 0;}
.rl-col-rm{width:34px;flex:0 0 auto;text-align:right;}
.rl-bar-listhd{position:sticky;top:0;z-index:3;background:var(--surface);display:flex;align-items:center;gap:12px;
  padding:9px 0 7px;font-size:10.5px;font-weight:700;text-transform:uppercase;letter-spacing:.05em;
  color:var(--text-muted);border-bottom:1px solid var(--border);}
.rl-bar-clear{background:none;border:none;color:var(--text-muted);font:inherit;font-size:10.5px;font-weight:700;
  text-transform:uppercase;letter-spacing:.05em;cursor:pointer;}
.rl-bar-clear:hover{color:var(--badge-fail-text);}
/* top-aligned so the other columns stay put when the status column grows on expand */
.rl-task{display:flex;align-items:flex-start;gap:12px;padding:7px 0;border-bottom:1px solid var(--border-faint);font-size:13px;}
.rl-task:last-child{border-bottom:none;}
/* per-task execution summary: a chevron on a settled row reveals the full agent write-up */
.rl-task-exp{flex:0 0 auto;background:none;border:none;cursor:pointer;color:var(--text-muted);padding:1px;
  display:inline-flex;align-items:center;border-radius:4px;}
.rl-task-exp:hover{color:var(--text);background:var(--bg);}
.rl-task-exp .rl-ico{width:16px;height:16px;transition:transform .15s;}
.rl-task-expanded .rl-task-exp .rl-ico{transform:rotate(90deg);}
/* the summary panel expands WITHIN the status column (block element -> column width), not the row.
   A soft card with a left accent. */
.rl-task-detail{margin:7px 0 3px;padding:11px 13px;background:var(--surface);
  border:1px solid var(--border);border-left:3px solid var(--link);border-radius:8px;
  font-size:12.5px;line-height:1.55;color:var(--text);white-space:normal;box-shadow:0 1px 4px var(--shadow);}
.rl-task-detail[hidden]{display:none;}
.rl-task-detail a{color:var(--link);}
.rl-task-detail strong{color:var(--text);font-weight:700;}
.rl-task-detail code{background:var(--bg);border:1px solid var(--border-faint);border-radius:3px;
  padding:0 4px;font-size:11px;font-family:'SFMono-Regular',Consolas,monospace;color:var(--text);}
/* the per-action Q&A table: question (accent label) | answer, one row per question */
.rl-qa-table{border-collapse:collapse;width:100%;}
.rl-qa-table th{text-align:left;vertical-align:top;color:var(--link);font-weight:700;
  white-space:nowrap;width:1%;padding:5px 14px 5px 0;}
.rl-qa-table td{vertical-align:top;color:var(--text);padding:5px 0;}
.rl-qa-table tr+tr th,.rl-qa-table tr+tr td{border-top:1px solid var(--border-faint);}
.rl-qa-empty{color:var(--text-muted);}
/* MAXIMIZE THE WHOLE PANEL: the plan bar becomes a large centered overlay for auditing all rows */
html.rl-dmodal-open{overflow:hidden;}
/* the panel window-controls sit in the list header, far right (beside Clear all / Status) */
.rl-bar-maxbtn,.rl-bar-minbtn{background:none;border:none;cursor:pointer;color:var(--text-muted);line-height:0;
  padding:3px;border-radius:6px;flex:0 0 auto;margin-left:2px;}
.rl-bar-maxbtn:hover,.rl-bar-minbtn:hover{color:var(--link);background:var(--bg);}
.rl-bar-maxbtn .rl-ico,.rl-bar-minbtn .rl-ico{width:16px;height:16px;}
.rl-bar-minbtn{display:none;}   /* minimize shows when the panel is open (docked) OR maximized */
.rl-bar.rl-bar-open .rl-bar-minbtn,.rl-bar.rl-bar-max .rl-bar-minbtn{display:inline-flex;align-items:center;}
.rl-bar-expall{display:none;}                              /* expand/collapse-all shows only when maximized */
.rl-bar.rl-bar-max .rl-bar-expall{display:inline-flex;align-items:center;background:none;border:1px solid var(--border);
  border-radius:6px;cursor:pointer;color:var(--text-muted);font:inherit;font-size:11px;font-weight:600;
  text-transform:uppercase;letter-spacing:.03em;padding:3px 9px;margin-left:8px;flex:0 0 auto;white-space:nowrap;}
.rl-bar.rl-bar-max .rl-bar-expall:hover{color:var(--link);border-color:var(--link);}
.rl-bar-listhd{flex-wrap:nowrap;}   /* the header row must never wrap */
.rl-bar-maxbk{position:fixed;inset:0;z-index:119;background:rgba(0,0,0,.5);}
/* while a plan is executing (e.g. entered from the planning end-card), the backdrop is opaque so
   the report/planning deck behind the zoomed execution view is fully hidden -- a clean focus. */
.rl-bar-maxbk-solid{background:var(--bg);}
.rl-bar.rl-bar-max{top:4vh;bottom:4vh;left:50%;right:auto;transform:translateX(-50%);
  width:min(1440px,94vw);border:1px solid var(--border);border-radius:12px;z-index:120;
  box-shadow:0 16px 56px rgba(0,0,0,.45);overflow:hidden;}
/* padding-top:0 so the sticky header pins flush to the top (no gap for scrolled content to bleed through) */
.rl-bar.rl-bar-max .rl-bar-list{display:block;max-height:none;flex:1 1 auto;overflow:auto;padding:0 22px 8px;}
.rl-bar.rl-bar-max .rl-bar-main{border-top:1px solid var(--border);cursor:default;}  /* controls stay at the bottom */
/* the collapse toggle is meaningless when maximized -> render it inert: static cursor, no hover,
   and drop the chevron so it doesn't look like a live affordance (the count label stays as info) */
.rl-bar.rl-bar-max .rl-bar-toggle{cursor:default;}
.rl-bar.rl-bar-max .rl-bar-toggle:hover{background:none;}
.rl-bar.rl-bar-max .rl-bar-toggle .rl-ico{display:none;}
/* zoomed = auditing: give the status column most of the width so the Q&A answers don't wrap */
.rl-bar.rl-bar-max .rl-task-detail{font-size:13.5px;line-height:1.65;}
.rl-bar.rl-bar-max .rl-qa-table th{padding:8px 22px 8px 0;}
.rl-bar.rl-bar-max .rl-qa-table td{padding:8px 0;}
.rl-bar.rl-bar-max .rl-task-id{white-space:normal;overflow:visible;}
/* maximized: close the list with a line under the last row too (docked mode reads better without it) */
.rl-bar.rl-bar-max .rl-task:last-child{border-bottom:1px solid var(--border-faint);}
.rl-task-act{display:inline-flex;align-items:center;gap:6px;font-weight:700;font-size:11.5px;text-transform:uppercase;
  letter-spacing:.03em;white-space:nowrap;}
.rl-task-act .rl-ico{width:15px;height:15px;}
.rl-task-accept{color:var(--risk-accepted-text);}
.rl-task-triage{color:var(--link);}
.rl-task-find-versions{color:var(--link);}
.rl-task-fix{color:var(--badge-pass-text);}
.rl-task-suppress{color:var(--badge-warn-text);}
.rl-task-to{font-weight:700;color:var(--text-muted);white-space:nowrap;}
.rl-task-type{display:inline-block;font-size:10px;font-weight:700;text-transform:uppercase;letter-spacing:.04em;
  padding:2px 8px;border-radius:5px;border:1px solid var(--border);background:var(--bg);color:var(--text-muted);}
/* type-badge colours mirror how each finding type is coloured in the report:
   CVE ids render as blue links, policy codes are purple, malware/governance callouts
   are red, the SAFE assessment domain is green. */
.rl-tt-cve{color:var(--link);border-color:var(--link);background:var(--bg);}
.rl-tt-policy{color:var(--policy-code-text);border-color:var(--callout-pol-bdr);background:var(--callout-pol-bg);}
.rl-tt-malware{color:var(--badge-fail-text);border-color:var(--callout-mal-bdr);background:var(--callout-mal-bg);}
.rl-tt-governance{color:var(--badge-fail-text);border-color:var(--callout-gov-bdr);background:var(--callout-gov-bg);}
.rl-tt-safe{color:var(--badge-pass-text);border-color:var(--badge-pass-text);background:var(--badge-pass-bg);}
.rl-task-id{overflow:hidden;text-overflow:ellipsis;white-space:nowrap;color:var(--text);}
.rl-task-idtxt{font-weight:600;}
.rl-task-on{color:var(--text-muted);font-weight:400;margin:0 5px;}
.rl-task-purl{font-family:'SFMono-Regular',Consolas,monospace;color:var(--link);text-decoration:none;}
.rl-task-purl:hover{text-decoration:underline;}
/* a word that carries a hover tooltip: dashed underline + help cursor */
.rl-tip{text-decoration:underline dashed;text-underline-offset:3px;text-decoration-thickness:1px;cursor:help;}
.rl-task-rm{background:none;border:none;color:var(--text-muted);cursor:pointer;font-size:16px;line-height:1;
  padding:2px 6px;}
.rl-task-rm:hover{color:var(--badge-fail-text);}
/* live execution tracking: status column (chip + progress text), spinner, busy button */
/* wider status column; a vertical stack so the summary panel grows below the one-line status */
.rl-col-status{flex:1 1 0;min-width:200px;display:flex;flex-direction:column;align-items:stretch;}
.rl-st-line{display:flex;align-items:center;gap:8px;min-height:20px;}
.rl-bar-listhd .rl-col-status{font-size:10.5px;font-weight:700;text-transform:uppercase;letter-spacing:.05em;color:var(--text-muted);}
.rl-st{display:inline-flex;align-items:center;justify-content:center;flex:0 0 auto;width:16px;height:16px;}
.rl-st .rl-ico{width:16px;height:16px;}
.rl-st-txt{flex:1;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;font-size:12px;color:var(--text-muted);}
.rl-spin{width:13px;height:13px;border:2px solid var(--border);border-top-color:var(--link);border-radius:50%;animation:rl-spin .7s linear infinite;}
@keyframes rl-spin{to{transform:rotate(360deg);}}
.rl-bar-exec-busy{background:var(--border)!important;border-color:var(--border)!important;color:var(--text-muted)!important;cursor:default!important;filter:none!important;}
.rl-bar-exec-stop{background:transparent!important;border-color:var(--badge-fail-text)!important;color:var(--badge-fail-text)!important;}
.rl-bar-exec-stop:hover{background:var(--badge-fail-bg)!important;filter:none!important;}
.rl-task-st-done .rl-task-act,.rl-task-st-done .rl-task-id{opacity:.6;}
.rl-st-cancelled .rl-ico{fill:var(--text-muted)!important;}
.rl-task-st-cancelled{opacity:.5;}
/* not_applicable = deterministically ineligible (e.g. a transitive package's Fix, or a stale
   action). Advisory amber, NOT the red failure tint — the action didn't error, it just didn't apply. */
.rl-st-na .rl-ico{fill:var(--badge-warn-text)!important;}
.rl-task-st-na{opacity:.75;}
.rl-st-retry{margin-left:auto;flex:0 0 auto;background:none;border:1px solid var(--border);color:var(--link);
  font:inherit;font-size:11px;font-weight:600;cursor:pointer;padding:2px 9px;border-radius:5px;}
.rl-st-retry:hover{border-color:var(--link);background:var(--bg);}
.pkg-header-main{display:flex;align-items:flex-start;gap:14px;}
/* The whole header is the drag affordance (the dashed "box" on hover). The draggable element
   is a surface BEHIND the text; the content layer passes empty-area pointer events through to
   it (to start a drag) while its text/links re-enable pointer events (to select/click) -- so
   you can drag the card AND copy its text. */
.pkg-drag-zone{flex:1;min-width:0;position:relative;cursor:grab;}
.pkg-drag-zone:active{cursor:grabbing;}
.pkg-drag-surface{position:absolute;inset:-5px;z-index:0;border-radius:8px;cursor:grab;
  border:1.5px dashed transparent;transition:border-color .12s,background .12s;}
.pkg-drag-zone:hover .pkg-drag-surface{border-color:var(--border);background:rgba(127,127,127,.05);}
.pkg-drag-surface:active{cursor:grabbing;}
/* padding-bottom reserves room for the absolute hint so it never overlaps the last (meta) row */
.pkg-drag-content{position:relative;z-index:1;display:flex;flex-direction:column;gap:6px;
  padding-bottom:15px;pointer-events:none;user-select:text;}
.pkg-drag-content h3{margin:0;}
.pkg-drag-content code,.pkg-drag-content a,.pkg-drag-content .badge,.pkg-drag-content .pkg-meta,
.pkg-drag-content .safe-ov,.pkg-drag-content .warn-info,.pkg-drag-content .paths-more,
.pkg-drag-content .stag,.pkg-drag-content .pkg-chip{pointer-events:auto;}
.pkg-drag-hint{position:absolute;left:2px;bottom:0;font-size:10.5px;font-weight:600;color:var(--text-muted);
  letter-spacing:.02em;white-space:nowrap;opacity:0;pointer-events:none;transition:opacity .12s;z-index:1;}
.pkg-drag-zone:hover .pkg-drag-hint{opacity:1;}
.pkg-card.rl-dragging{opacity:1;}
/* explicit drag image (off-screen, snapshotted by setDragImage) -- a mini header on a vivid accent
   so it survives the browser's ~50% drag-image alpha and reads as solid */
.rl-drag-ghost{position:absolute;top:-1000px;left:-1000px;display:inline-flex;align-items:center;gap:9px;
  max-width:560px;background:var(--link);color:#fff;border-radius:9px;padding:9px 14px;
  box-shadow:0 10px 28px rgba(0,0,0,.45);white-space:nowrap;font-size:14px;font-weight:600;}
.rl-drag-ghost .rl-ico{width:16px;height:16px;fill:#fff;flex:0 0 auto;}
.rl-drag-ghost .rl-dg-name{font-weight:700;font-variant-numeric:tabular-nums;}
.rl-drag-ghost .rl-dg-badge{border:1px solid rgba(255,255,255,.55);border-radius:5px;padding:1px 7px;
  font-size:11px;font-weight:700;letter-spacing:.04em;}
"""

_BRIDGE_JS = """
(function(){
  // Served by the bridge over http(s)? Use this page's own origin so bridge calls
  // are same-origin (no Private Network Access prompt). Opened from file:// instead,
  // fall back to the loopback bridge address.
  var PORT=window.RL_BRIDGE_PORT||7357,
      BASE=(location.protocol==='http:'||location.protocol==='https:')?location.origin:'http://127.0.0.1:'+PORT,
      online=false;
  var KIND_LABEL={cve:'CVE',policy:'policy check',package:'package',governance:'governance block',malware:'malware finding',safe:'assessment category',general:'this report',codefix:'code fix'};
  var QUESTIONS={
    codefix:['Use a different library or approach.','This breaks something \\u2014 explain the trade-offs.','Make it more defensive \\u2014 add input validation.','Show the full change including imports.'],
    cve:['Is this CVE reachable in my code?','What is the fix version, and is it safe to upgrade?','Why is this rated at this severity?','Are there known exploits in the wild?'],
    policy:['What does this policy check mean?','How do I remediate this violation?','What is the risk if I leave it unresolved?','Where in the package is this triggered?'],
    package:['Summarize the security risk of this package.','What are my safe upgrade options?','Is there a safer alternative package?','What does this package actually do?'],
    governance:['Why is this package blocked by governance?','Can I safely override this block?','Which policy rule triggered it?','What are compliant alternatives?'],
    malware:['What does this malware do?','Am I affected \\u2014 where is it used in my project?','How do I remove it safely?','Show me the behavioral indicators.'],
    safe:['What issues are in this category?','How do I improve this assessment?','Which finding here is most urgent?','What is the inherent risk of these checks?'],
    general:['Summarize the overall risk of this project.','Which findings should I fix first?','Which packages are blocked, and why?','What are the license / compliance concerns?']
  };
  function esc(s){return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');}
  // Light syntax colouring for one line of code: comments / strings / numbers / keywords. Operates on
  // RAW text and escapes every piece as it goes, so no span ever wraps unescaped HTML.
  function hlCodeLine(s){
    var re=/(#[^\\n]*|\\/\\/[^\\n]*)|("[^"]*"|'[^']*')|\\b(0x[0-9a-fA-F]+|\\d+(?:\\.\\d+)?)\\b|\\b(if|elif|else|for|while|def|class|return|import|from|as|in|not|and|or|is|None|True|False|try|except|finally|with|lambda|yield|raise|continue|break|pass|global|nonlocal|assert|del|await|async|const|let|var|function|new|typeof|this|null|true|false|undefined|of|end|module|require|nil|then|do|switch|case|default|throw|catch)\\b/g;
    var out='', last=0, m;
    while((m=re.exec(s))){
      out+=esc(s.slice(last,m.index));
      if(m[1]) out+='<span class="tk-c">'+esc(m[1])+'</span>';
      else if(m[2]) out+='<span class="tk-s">'+esc(m[2])+'</span>';
      else if(m[3]) out+='<span class="tk-n">'+esc(m[3])+'</span>';
      else if(m[4]) out+='<span class="tk-k">'+esc(m[4])+'</span>';
      last=re.lastIndex;
    }
    out+=esc(s.slice(last));
    return out||'&nbsp;';
  }
  // A fenced block -> a themed code card: header with a Copy button, then line-numbered, coloured code.
  function codeBlock(c){
    c=c.replace(/^\\n/,'').replace(/\\n$/,'');
    var nl=c.indexOf('\\n'), first=(nl<0?c:c.slice(0,nl)).trim();   // drop a lone language tag line
    if(/^(python|py|js|javascript|ts|typescript|ruby|rb|bash|sh|shell|console|json|html|xml|css|sql|go|golang|rust|rs|java|cpp|cxx|cc|c|yaml|yml|toml|ini|diff|text|plain|txt)$/i.test(first)) c=(nl<0?'':c.slice(nl+1));
    var raw=c, rows=c.split('\\n').map(function(l){return '<div class="rl-cl">'+hlCodeLine(l)+'</div>';}).join('');
    return '<div class="rl-code"><div class="rl-code-hd"><button type="button" class="rl-code-copy" data-code="'+esc(raw)+'" title="Copy code">'+((window.RL_ICO&&window.RL_ICO.copy)||'')+'<span>Copy</span></button></div>'
      +'<pre class="rl-code-bd"><code>'+rows+'</code></pre></div>';
  }
  function mdToHtml(t){
    var blocks=[];
    t=String(t).replace(/```([\\s\\S]*?)```/g,function(_,c){
      blocks.push(codeBlock(c));
      return '\\u0000'+(blocks.length-1)+'\\u0000';});
    t=esc(t);
    t=t.replace(/`([^`]+)`/g,'<code>$1</code>');
    t=t.replace(/\\*\\*(.+?)\\*\\*/g,'<strong>$1</strong>');
    t=t.replace(/\\*([^\\s*][^*]*?)\\*/g,'<em>$1</em>');
    t=t.replace(/\\[([^\\]]+)\\]\\(([^)\\s]+)\\)/g,function(_,label,url){
      if(/^rl-pkg:/.test(url)) return '<a href="#" class="rl-jump" data-purl="'+url.slice(7)+'">'+label+'</a>';
      if(/^https?:/.test(url)) return '<a href="'+url+'" target="_blank" rel="noopener">'+label+'</a>';
      if(/^#/.test(url)) return '<a href="'+url+'">'+label+'</a>';
      return label;
    });
    t=t.replace(/(<a\\b[^>]*>[\\s\\S]*?<\\/a>)|\\bpkg:[a-z0-9.+-]+\\/[^\\s"'`&|<>()\\[\\]{},;!?]+/g,function(m,a){
      if(a)return m;
      var p=m.replace(/[.:]+$/,''), rest=m.slice(p.length);
      return '<a href="#" class="rl-jump" data-purl="'+p+'">'+p+'</a>'+rest;
    });
    function splitRow(s){ return s.trim().replace(/^\\||\\|$/g,'').split('|').map(function(c){return c.trim();}); }
    var lines=t.split('\\n'), out=[], i=0, inList=false;
    while(i<lines.length){
      var ln=lines[i];
      if(/^\\s*\\|.*\\|\\s*$/.test(ln) && i+1<lines.length && /^\\s*\\|[\\s:|-]+\\|\\s*$/.test(lines[i+1])){
        if(inList){out.push('</ul>');inList=false;}
        var head=splitRow(ln); i+=2; var body=[];
        while(i<lines.length && /^\\s*\\|.*\\|\\s*$/.test(lines[i])){ body.push(splitRow(lines[i])); i++; }
        var thead='<tr>'+head.map(function(c){return '<th>'+c+'</th>';}).join('')+'</tr>';
        var tbody=body.map(function(r){return '<tr>'+r.map(function(c){return '<td>'+c+'</td>';}).join('')+'</tr>';}).join('');
        out.push('<table class="rl-md-table"><thead>'+thead+'</thead><tbody>'+tbody+'</tbody></table>');
        continue;
      }
      var hm=/^(#{1,6})\\s+(.*)$/.exec(ln);
      if(hm){ if(inList){out.push('</ul>');inList=false;} out.push('<div class="rl-md-h rl-md-h'+hm[1].length+'">'+hm[2]+'</div>'); i++; continue; }
      if(/^\\s*[-*]\\s+/.test(ln)){ if(!inList){out.push('<ul>');inList=true;} out.push('<li>'+ln.replace(/^\\s*[-*]\\s+/,'')+'</li>'); i++; continue; }
      if(inList){out.push('</ul>');inList=false;}
      out.push(ln); i++;
    }
    if(inList)out.push('</ul>');
    t=out.join('\\n').replace(/\\n/g,'<br>');
    t=t.replace(/<br>\\s*(<ul>|<\\/ul>|<pre>|<table|<div class="rl-md-h)/g,'$1').replace(/(<\\/ul>|<\\/pre>|<\\/table>|<\\/div>)\\s*<br>/g,'$1');
    return t.replace(/\\u0000(\\d+)\\u0000/g,function(_,i){return blocks[+i];});
  }
  window.rlMdToHtml=mdToHtml;  // shared with the profile editor's Ask-an-AI chat
  // Copy button on rendered code blocks (chat bubbles, Q&A, reachability responses).
  document.addEventListener('click',function(e){
    var cc=e.target.closest('.rl-code-copy'); if(!cc)return;
    e.preventDefault();
    window.RL_clip(cc.getAttribute('data-code')||'');
    var lb=cc.querySelector('span'); if(lb){ var o=lb.textContent; lb.textContent='Copied'; setTimeout(function(){lb.textContent=o;},1200); }
    toast('Code copied','ok');
  });
  function targetDesc(d){
    var t=d.target||'', p=d.purl||'';
    if(d.kind==='general')    return 'this project / report';
    if(d.kind==='cve')        return t+' on '+(p||'the package');
    if(d.kind==='policy')     return 'policy '+t+' on '+(p||'the package');
    if(d.kind==='safe')       return 'the '+(t||'')+' assessment category of '+(p||'the package');
    if(d.kind==='governance') return 'the governance block on '+(p||'the package');
    if(d.kind==='malware')    return (t?('malware '+t+' in '):'the malware in ')+(p||'the package');
    return (p||'the package');
  }
  function intent(action,d){
    var td=targetDesc(d);
    if(action==='accept') return 'Accept the residual risk for '+td+' in the remediation plan with an audit trail, then regenerate the report.';
    if(action==='triage') return 'Triage '+td+': cross-reference advisories and reachability, record a verdict in the remediation plan, then regenerate the report.';
    if(action==='fix')    return 'Fix '+td+': find a safe remediation, apply it behind a re-scan gate, update the plan, then regenerate the report.';
    if(action==='upgrade')return 'Upgrade '+(d.purl?shortP(d.purl).split("@")[0]:'the package')+' to version '+(d.target||'?')+' behind the re-scan gate + behavior diff, update the plan, then regenerate the report.';
    if(action==='find-versions') return 'Find upgrade versions for '+(d.purl||'the package')+': run explore-versions.py --package '+(d.purl||'')+', then regenerate the report.';
    if(action==='ask')    return (d.note||('Tell me about '+td))+'\\n\\n(About '+td+')';
    return td;
  }
  function intentList(action,list,note){
    if(list.length===1) return intent(action,{kind:list[0].kind,target:list[0].target,purl:list[0].purl,note:note});
    var bullets='\\n- '+list.map(targetDesc).join('\\n- ');
    if(action==='accept') return 'Accept the residual risk for these findings in the remediation plan with an audit trail, then regenerate the report:'+bullets;
    if(action==='triage') return 'Triage these findings (cross-reference advisories and reachability), record verdicts in the remediation plan, then regenerate the report:'+bullets;
    if(action==='fix')    return 'Fix these findings (safe remediation behind a re-scan gate), update the plan, then regenerate the report:'+bullets;
    if(action==='ask')    return (note||'Tell me about these findings')+'\\n\\nApply to:'+bullets;
    return bullets;
  }
  var chip=document.getElementById('rl-bridge-chip');
  var plusBtn=document.getElementById('rl-bridge-plus');
  if(plusBtn) plusBtn.addEventListener('click',function(e){ e.stopPropagation(); nextGenChat(); });
  var histBtn=document.getElementById('rl-bridge-hist');
  if(histBtn) histBtn.addEventListener('click',function(e){ e.stopPropagation(); openHistory(histBtn); });
  var riskAsk=document.getElementById('rl-risk-ask');
  // "Ask an AI" on the risk hero -> a reusable project-level chat (general kind, stable thread)
  if(riskAsk) riskAsk.addEventListener('click',function(e){ e.stopPropagation();
    openChat([{kind:'general',target:'Overall project risk',purl:'',manifest:'',label:''}]); });
  var toastEl=document.createElement('div'); toastEl.className='rl-toast';
  document.body.appendChild(toastEl); var toastTimer=null;
  function toast(msg,kind,ms){
    var ok=kind!=='err';
    var icon=(ok?window.RL_ICO.ok_circle:window.RL_ICO.err_circle)||'';
    toastEl.innerHTML='<span class="rl-toast-ico">'+icon+'</span><span class="rl-toast-msg">'+esc(msg)+'</span>';
    toastEl.className='rl-toast rl-toast-show '+(ok?'rl-toast-ok':'rl-toast-err');
    if(toastTimer)clearTimeout(toastTimer);
    // Scale the on-screen time to reading length (~60ms/char) so a long explanation isn't gone before
    // it can be read; errors get a higher floor since they usually explain why an action was refused.
    var dur=ms||Math.min(Math.max(ok?2600:4200,(msg||'').length*60),11000);
    toastTimer=setTimeout(function(){toastEl.className='rl-toast';},dur);
  }
  function setOnline(v){
    var changed=online!==v; online=v;
    if(chip){ chip.classList.toggle('rl-bridge-on',v); chip.classList.toggle('rl-bridge-off',!v);
      chip.title='Claude bridge: '+(v?'connected':'offline'); }
    document.body.classList.toggle('rl-online',v);   // gates online-only UI (e.g. Add another version)
    if(changed&&typeof renderBar==='function') renderBar();  // enable/disable Execute
  }
  function setVision(v){ document.body.classList.toggle('rl-vision',!!v); }
  function probe(){
    if(window.RL_REPORT_SNAPSHOT){ setOnline(false); return; }
    var c=new AbortController(), t=setTimeout(function(){c.abort();},800);
    fetch(BASE+'/ping',{signal:c.signal,cache:'no-store'})
      .then(function(r){return r.ok?r.json():Promise.reject();})
      .then(function(j){clearTimeout(t);setOnline(true);setVision(j&&j.runtime_vision&&location.protocol!=='file:');reportVersionSeen(j&&j.report_version);})
      .catch(function(){clearTimeout(t);setOnline(false);});
  }
  // The report is static HTML; when a state-changing action regenerates it on disk the open
  // tab can't know. /ping carries the served file's mtime — watch it and reveal a pulsating
  // refresh circle (next to the Claude pill) inviting a reload.
  var rvBase=null;
  function reportVersionSeen(v){
    if(!v) return;                          // 0/undefined -> bridge has no --report; nothing to watch
    if(rvBase===null){ rvBase=v; return; }  // first sighting becomes the baseline
    if(v!==rvBase){ var b=document.getElementById('rl-refresh'); if(b) b.classList.add('show'); }
  }
  var refreshBtn=document.getElementById('rl-refresh');
  if(refreshBtn) refreshBtn.addEventListener('click',function(){
    // Drop any stale #anchor first: otherwise, after the reload, the browser can defer a jump to
    // that old anchor and fire it on the next click (which reads as "the report jumped somewhere").
    if(location.hash){ try{ history.replaceState(null,'',location.pathname+location.search); }catch(e){} }
    location.reload();
  });
  probe(); setInterval(probe,5000);
  function copy(text,okMsg){ window.RL_clip(text, function(){toast(okMsg,'ok');}); }
  var VERB={accept:'Accept risk',triage:'Triage',fix:'Fix',suppress:'Downgrade',revert:'Revert',ask:'Question',upgrade:'Upgrade','find-versions':'Find versions'};
  function applyAction(list,action,note){
    if(!list||!list.length)return;
    if(online){
      Promise.all(list.map(function(d){
        return fetch(BASE+'/action',{method:'POST',headers:window.RL_HDR(true),
          body:JSON.stringify({action:action,kind:d.kind||'cve',target:d.target||'',purl:d.purl||'',
                               manifest:d.manifest||'',label:d.label||'',note:note||''})})
          .then(function(r){if(!r.ok)throw 0;});
      })).then(function(){
        toast(VERB[action]+' \\u2192 '+(list.length>1?(list.length+' sent'):'sent')+' to Claude','ok');
      }).catch(function(){ copy(intentList(action,list,note),'Bridge error \\u2014 prompt copied'); });
    } else {
      copy(intentList(action,list,note),
           list.length>1?('Copied '+list.length+' \\u2014 paste into Claude'):'Copied \\u2014 paste into Claude Code');
    }
  }
  function dataOf(btn){
    return {kind:btn.getAttribute('data-rl-kind')||'cve',purl:btn.getAttribute('data-rl-purl')||'',
            manifest:btn.getAttribute('data-rl-manifest')||'',target:btn.getAttribute('data-rl-target')||'',
            label:btn.getAttribute('data-rl-label')||'',gate:btn.getAttribute('data-rl-gate')||'',
            act:btn.getAttribute('data-rl-act')||'',
            reverted:btn.getAttribute('data-rl-reverted')||'',
            unexplored:btn.getAttribute('data-rl-unexplored')==='1',
            refetch:btn.getAttribute('data-rl-refetch')==='1'};
  }
  // The action set is kind-specific: triage/fix only make sense where they map to a real
  // operation. policy/safe replace triage with Suppress (a gate downgrade), and only offer
  // the tiers *below* the finding's current gate. Each item: [action,label,icon,toTier?].
  function menuSpec(d){
    var I=window.RL_ICO, k=d.kind||'cve';
    var ACC=['accept','Accept risk',I.accept], TRI=['triage','Triage issue',I.triage],
        FIX=['fix','Fix with AI',I.fix], ASK=['ask','Ask an AI',I.aistar];
    var spec;
    if(k==='package')         spec=[ACC,FIX,ASK];
    else if(k==='version')    spec=d.unexplored
      ? [['find-versions','Find upgrade versions',I.swap],ASK]   // explorer not run for this package yet
      : [['upgrade','Upgrade to selected version',I.fix],ASK];
    else if(k==='governance') spec=d.gate==='warning'?[ASK]:[ACC,ASK];
    else if(k==='malware')    spec=[TRI,FIX,ASK];
    else if(k==='policy'||k==='safe'){
      // Downgrade = stop this code/category failing the gate (scanner override {enabled:false},
      // effectively -> pass). The profile override model is binary, so there's no 'warning' tier.
      spec=[ACC,FIX]; var g=(d.gate||'').toLowerCase();
      if(g==='fail'||g==='warning'){ spec.push(['suppress','Downgrade',I.suppress,'pass']); }
      spec.push(ASK);
    }
    else spec=[ACC,TRI,FIX,ASK];  // cve (and fallback)
    // a package whose scan came back "unavailable, check later" -> offer a re-fetch at the top
    // (re-scan just this purl and merge it back). Set only on the repository SAFE card.
    if(d.refetch){ spec=[['refetch','Fetch again',I.refresh]].concat(spec); }
    // a change we made (accept / downgrade / governance) carries an info icon -> offer to undo it
    if(d.reverted){ spec=spec.concat([['revert','Revert changes',I.revert]]); }
    // an already-accepted finding is closed: re-Accepting and Downgrading its gate are both
    // pointless on it (acceptance is our overlay; the gate no longer matters) -> drop them.
    if(d.reverted==='accept'||d.reverted==='governance'){
      spec=spec.filter(function(it){return it[0]!=='accept'&&it[0]!=='suppress';});
    }
    // NOTE: Fix/Upgrade are intentionally NOT hidden for transitive packages — a button that appears
    // on some cards and not others is a confusing UX. They stay visible everywhere; acting on a
    // transitive dependency instead surfaces ACT_TRANSITIVE_MSG (in stageTasks / the drop handler).
    return spec;
  }
  var menu=null;
  function closeMenu(){ if(menu){menu.remove();menu=null;} }
  function openMenu(btn){
    closeMenu();
    var d=dataOf(btn);
    menu=document.createElement('div'); menu.className='rl-menu'; menu._owner=btn;
    menuSpec(d).forEach(function(it){
      var b=document.createElement('button'); b.type='button'; b.className='rl-menu-item rl-menu-'+it[0];
      b.innerHTML='<span class="rl-menu-ic">'+it[2]+'</span>'+it[1];
      var to=it[3]||'';
      b.addEventListener('click',function(ev){ev.stopPropagation(); closeMenu();
        if(it[0]==='ask'){openModal([d]);}
        else if(it[0]==='refetch'){doRefetch(d);}
        else if(it[0]==='upgrade'&&!d.target){
          toast('Pick a version to upgrade to first','err');}
        else {stageTasks([to?Object.assign({},d,{to:to}):d],it[0]);}});
      menu.appendChild(b);
    });
    document.body.appendChild(menu);
    var r=btn.getBoundingClientRect(), mh=menu.offsetHeight||180, mw=menu.offsetWidth||182;
    var top=r.bottom+4; if(top+mh>window.innerHeight) top=Math.max(8,r.top-mh-4);
    var left=Math.min(r.left, window.innerWidth-mw-8);
    menu.style.top=top+'px'; menu.style.left=Math.max(8,left)+'px';
  }
  // --- docked, multi-window conversations ---
  var LS_OPEN=RL_SK('rl_bridge_open');
  function lsGet(k,def){ try{ return JSON.parse(localStorage.getItem(k))||def; }catch(e){ return def; } }
  function lsSet(k,v){ try{ localStorage.setItem(k,JSON.stringify(v)); }catch(e){} }
  // Generated AI code-fixes, keyed by CVE + call site, so a fix survives the evidence modal being
  // closed/reopened AND a page reload (the modal is rebuilt from a static <template> each open, so
  // the answer must live outside that throwaway DOM). Value is the raw Markdown answer.
  var CODEFIX=lsGet(RL_SK('rl_codefix'),{});
  function codefixKey(cve,site){ return String(cve||'')+'\\u0000'+String(site||''); }
  function saveCodefix(cve,site,md){ CODEFIX[codefixKey(cve,site)]=md; lsSet(RL_SK('rl_codefix'),CODEFIX); }
  function getCodefix(cve,site){ return CODEFIX[codefixKey(cve,site)]; }
  function dropCodefix(cve,site){ delete CODEFIX[codefixKey(cve,site)]; lsSet(RL_SK('rl_codefix'),CODEFIX); }
  var APPLIED=lsGet(RL_SK('rl_codefix_applied'),{});
  function setApplied(cve,site,value){ if(value) APPLIED[codefixKey(cve,site)]=value; else delete APPLIED[codefixKey(cve,site)]; lsSet(RL_SK('rl_codefix_applied'),APPLIED); }
  function getApplied(cve,site){ return String(APPLIED[codefixKey(cve,site)]||''); }
  function fixFingerprint(code){ var s=String(code||'').replace(/\\r/g,''), h=5381; for(var i=0;i<s.length;i++){ h=((h*33)^s.charCodeAt(i))>>>0; } return 'f'+h.toString(36); }
  var dock=null, chats={}, chatPoll=null, hbPoll=null;
  var SHOT_QUESTION='Explain what I am looking at.', shotWaits={}, shotBusy=false;
  function shotToken(){ var i,b,s='';
    if(window.crypto&&window.crypto.getRandomValues){ b=new Uint8Array(8); window.crypto.getRandomValues(b); for(i=0;i<b.length;i++) s+=(b[i]<16?'0':'')+b[i].toString(16); return s; }
    for(i=0;i<16;i++) s+=Math.floor(Math.random()*16).toString(16); return s; }
  window.addEventListener('message',function(e){ var d=e&&e.data;
    if(window.parent===window||!d||e.source!==window.parent||d.type!=='spectra-screenshot')return;
    var fin=shotWaits[d.token]; if(!fin)return;
    if(!d.ok){ fin(null); return; }
    if(typeof d.dataUrl!=='string'||d.dataUrl.indexOf('data:image/')!==0||!/^[0-9a-f]{12}$/.test(String(d.capture||'')))return;
    fin({id:String(d.capture),dataUrl:d.dataUrl}); });
  function entityKey(list){
    return list.map(function(e){ var b=(e.kind||'cve')+'|'+(e.target||'')+'|'+(e.purl||'');
      // codefix threads are per call site (e.note = file:line), so two sites of one CVE stay distinct.
      if((e.kind)==='codefix') b+='|'+(e.note||''); return b; }).sort().join(';;');
  }
  // The thread id a codefix call site maps to -- shared by the one-shot POST (so its answer seeds the
  // thread) and the iterate chat window (so it reattaches to that same conversation).
  function codefixThread(cve,site,purl){ return threadFor(entityKey([{kind:'codefix',target:cve,purl:purl,note:site}])); }
  // Deterministic thread id from the finding identity, so the same finding always
  // maps to the same conversation — recoverable after a close or page reload.
  function threadFor(key){ var h=5381; for(var i=0;i<key.length;i++){ h=((h*33)^key.charCodeAt(i))>>>0; } return 't'+h.toString(36); }
  function ensureDock(){ if(!dock){ dock=document.createElement('div'); dock.className='rl-dock'; document.body.appendChild(dock); } return dock; }
  function bubble(role,html){
    var d=document.createElement('div'); d.className='rl-msg rl-msg-'+role;
    d.innerHTML='<div class="rl-bubble">'+html+'</div>'; return d;
  }
  function shotBubble(m){
    var d=bubble('user','Screenshot \\u00b7 '+esc(m.note));
    fetch(BASE+'/screenshot?id='+encodeURIComponent(m.screenshot),{cache:'no-store',headers:window.RL_HDR(false)})
      .then(function(r){return r.ok?r.blob():Promise.reject();})
      .then(function(b){ var bub=d.querySelector('.rl-bubble'), img=document.createElement('img');
        img.className='rl-shot'; img.alt='Screenshot of the report';
        img.onload=img.onerror=function(){ URL.revokeObjectURL(img.src); }; img.src=URL.createObjectURL(b);
        bub.textContent=m.note; bub.insertBefore(img,bub.firstChild); })
      .catch(function(){});
    return d;
  }
  // Generic "still working" lines, cycled on a waiting bubble that has no recent real progress —
  // so a quiet model never looks frozen.
  var WAIT_MSGS=['Still working\\u2026','Working on it\\u2026','Hang tight\\u2026','Still on it\\u2026',
    'Crunching the details\\u2026','One moment\\u2026','Digging into it\\u2026'];
  function randomWaitMsg(not){ var m; do{ m=WAIT_MSGS[Math.floor(Math.random()*WAIT_MSGS.length)]; }while(m===not&&WAIT_MSGS.length>1); return m; }
  function waitingHTML(s){
    return '<span class="rl-status">'+esc(s||randomWaitMsg())+'</span>'
      +'<span class="rl-typing"><span></span><span></span><span></span></span>';
  }
  window.rlWaitingHTML=waitingHTML;  // shared with the profile editor's Ask-an-AI chat
  function persistOpen(){
    lsSet(LS_OPEN, Object.keys(chats).map(function(tid){ var c=chats[tid];
      return {key:c.key,tid:tid,kind:c.d0.kind,subject:c.subject,subline:c.subline,list:c.list,min:c.minimized}; }));
  }
  function setUnread(c,n){ c.unread=n; var b=c.el.querySelector('.rl-chat-badge');
    if(b){ b.textContent=n>9?'9+':String(n); b.style.display=n>0?'inline-flex':'none'; } }
  function minimize(c,on){ c.minimized=on; c.el.classList.toggle('min',on);
    if(on&&c.centered){ applyCenter(c,false); reconcileBackdrop(); updateMaxIcons(); }
    if(!on){ setUnread(c,0); var l=c.el.querySelector('.rl-chat-log'); l.scrollTop=l.scrollHeight; }
    persistOpen();
  }
  function closeChatWin(c){ if(c.el)c.el.remove(); delete chats[c.tid];
    if(!Object.keys(chats).length){ if(chatPoll){clearInterval(chatPoll);chatPoll=null;} if(hbPoll){clearTimeout(hbPoll);hbPoll=null;} }
    reconcileBackdrop(); persistOpen(); }
  var backdrop=null, _savedPR='';
  // Lock the page scroll while a chat is maximized so the wheel/keys can't scroll the report
  // behind the backdrop. Two layers: (1) overflow:hidden on <html> (the viewport scroller, not
  // <body>) blocks keyboard/normal-content scrolling; (2) a non-passive wheel/touch guard, because
  // Chromium still scrolls the root when the wheel lands on a position:fixed element (the backdrop
  // or the centered chat chrome) even with overflow:hidden. The guard allows scrolling only inside
  // the chat log (whose overscroll-behavior:contain keeps it from chaining out at its edges).
  function scrollGuard(e){ if(e.target.closest&&e.target.closest('.rl-chat-log'))return; e.preventDefault(); }
  function lockScroll(on){
    var de=document.documentElement;
    if(on){ var before=de.clientWidth;
      _savedPR=de.style.paddingRight;
      var basePR=parseFloat(getComputedStyle(de).paddingRight)||0;
      var hasStableGutter=window.CSS&&CSS.supports&&CSS.supports('scrollbar-gutter: stable');
      de.style.overflow='hidden';
      // A stable gutter already preserves the report's layout width even though clientWidth
      // grows when the scrollbar disappears. Padding in that case double-counts the gutter and
      // shifts centered content left by half a scrollbar. Compensate only on older browsers
      // that do not implement scrollbar-gutter.
      if(!hasStableGutter){ var gained=de.clientWidth-before;
        if(gained>0) de.style.paddingRight=(basePR+gained)+'px'; }
      window.addEventListener('wheel',scrollGuard,{passive:false,capture:true});
      window.addEventListener('touchmove',scrollGuard,{passive:false,capture:true}); }
    else { de.style.overflow=''; de.style.paddingRight=_savedPR;
      window.removeEventListener('wheel',scrollGuard,{capture:true});
      window.removeEventListener('touchmove',scrollGuard,{capture:true}); }
  }
  function setBackdrop(on){
    if(on){ if(!backdrop){ backdrop=document.createElement('div'); backdrop.className='rl-chat-backdrop';
      backdrop.addEventListener('click',uncenterAll); document.body.appendChild(backdrop); lockScroll(true); } }
    else if(backdrop){ backdrop.remove(); backdrop=null; lockScroll(false); }
  }
  function reconcileBackdrop(){ setBackdrop(Object.keys(chats).some(function(t){return chats[t].centered;})); }
  function updateMaxIcons(){ Object.keys(chats).forEach(function(t){ var c=chats[t], b=c.el.querySelector('.rl-chat-max');
    if(b){ b.innerHTML=c.centered?window.RL_ICO.maxoff:window.RL_ICO.max; b.setAttribute('aria-label',c.centered?'Return to dock':'Expand to center'); } }); }
  function applyCenter(c,on){
    c.centered=on; c.el.classList.toggle('rl-chat-center',on);
    // Reparent to <body> while centered so it escapes the dock's stacking context
    // and sits above the backdrop; back into the dock when restored.
    if(on) document.body.appendChild(c.el); else ensureDock().appendChild(c.el);
  }
  function uncenterAll(){ Object.keys(chats).forEach(function(t){ if(chats[t].centered) applyCenter(chats[t],false); });
    reconcileBackdrop(); updateMaxIcons(); }
  function centerChat(c){
    if(c.centered){ applyCenter(c,false); }
    else { Object.keys(chats).forEach(function(t){ var o=chats[t]; if(o!==c&&o.centered) applyCenter(o,false); });
      if(c.minimized) minimize(c,false); applyCenter(c,true);
      var ta=c.el.querySelector('.rl-chat-ta'); if(ta)setTimeout(function(){ta.focus();},20); }
    reconcileBackdrop(); updateMaxIcons();
    // maximizing or returning to the docked size changes the log height -> keep the latest message in view
    var log=c.el.querySelector('.rl-chat-log');
    if(log) requestAnimationFrame(function(){ log.scrollTop=log.scrollHeight; });
  }
  function ensurePoll(){ if(!chatPoll){ chatPoll=setInterval(pollAll,1000); } if(!hbPoll){ scheduleHeartbeat(); } }
  // Re-arm on a randomized 9–14s delay — an irregular cadence reads as real work, not a mechanical ticker.
  function scheduleHeartbeat(){ hbPoll=setTimeout(function(){ heartbeat(); scheduleHeartbeat(); }, 9000+Math.random()*5000); }
  // Rotate a generic line on each waiting bubble UNLESS a real progress line is fresh (<15s) — real
  // agent updates linger a good while before a generic line takes over.
  function heartbeat(){
    Object.keys(chats).forEach(function(tid){
      var c=chats[tid]; if(!c||!c.el) return;
      Array.prototype.forEach.call(c.el.querySelectorAll('.rl-msg-wait'),function(b){
        var pts=+(b.getAttribute('data-progts')||0);
        if(pts && (Date.now()-pts)<15000) return;           // a real progress line is recent -> keep it
        var st=b.querySelector('.rl-status'); if(st) st.textContent=randomWaitMsg(st.textContent);
      });
    });
  }
  function pollAll(){ Object.keys(chats).forEach(function(tid){ pollChat(chats[tid]); }); }
  function pollChat(c){
    if(!online)return;
    fetch(BASE+'/thread?id='+encodeURIComponent(c.tid),{cache:'no-store',headers:window.RL_HDR(false)})
      .then(function(r){return r.ok?r.json():Promise.reject();})
      .then(function(d){ renderThread(c, d.messages||[]); })
      .catch(function(){});
  }
  // A chat answer may be a structured ACTION payload instead of prose:
  //   {"summary":"<markdown>","stage":[{"action":"accept|triage|fix|upgrade","kind":"package|version",
  //                                     "purl":"…","manifest":"…","target":"<version for upgrade>","to":"<tier>"}]}
  // When present, stage those into the plan bar (reusing stageTasks) and open it, then show the summary.
  // Anything else renders as markdown, exactly as before.
  function parseEnvelope(answer){   // parse a JSON answer envelope (bare or ```json fenced)
    var o=null;
    try{ o=JSON.parse(answer); }
    catch(e){ var m=String(answer).match(/```(?:json)?\\s*([\\s\\S]*?)```/); if(m){ try{ o=JSON.parse(m[1]); }catch(e2){} } }
    return (o && typeof o==='object') ? o : null;
  }
  // Recover a package's provenance level from its rendered card (live .pkg-card in a small report, or
  // the inert <template> in a virtualized one), matching exact purl then base purl. Lets chat-staged
  // actions carry `act` so the transitive show+notify gate fires on them too (a chat "upgrade <transitive>"
  // must be refused exactly like a kebab/drag/keyboard one, not silently staged).
  function actForPurl(purl){
    if(!purl) return '';
    var base=(purl||'').split('?')[0];
    function scan(sel,attr){ var all=document.querySelectorAll(sel);
      for(var i=0;i<all.length;i++){ var p=all[i].getAttribute('data-purl')||'';
        if(p===purl||p.split('?')[0]===base) return all[i].getAttribute(attr)||''; }
      return null; }
    var r=scan('.pkg-card[data-purl]','data-rl-act'); if(r!==null) return r;
    r=scan('template.rl-card-tpl[data-purl]','data-act'); if(r!==null) return r;
    return '';
  }
  function stageFromEnvelope(o){   // drop an actionable answer's stage[] into the plan bar
    if(Array.isArray(o.stage) && o.stage.length && typeof stageTasks==='function'){
      var byAction={};
      o.stage.forEach(function(s){ if(!s||!s.action||!s.purl) return;
        (byAction[s.action]=byAction[s.action]||[]).push({kind:s.kind||'package',target:s.target||'',
          purl:s.purl,manifest:s.manifest||'',label:s.label||'',to:s.to||'',act:actForPurl(s.purl)}); });
      Object.keys(byAction).forEach(function(a){ stageTasks(byAction[a], a); });
      try{ barOpen=true; renderBar(); }catch(e3){}   // reveal the bar so the staged task is visible
    }
  }
  // fmt is the server's answer_format tag: 'prose' | 'actions' | 'profile'. When present we trust
  // it (the bridge validated the payload) instead of guessing from the string's shape; legacy rows
  // have no tag -> fall back to the old shape-sniffing path.
  function chatApplyAnswer(answer, fmt){
    if(fmt==='prose') return mdToHtml(answer);                       // never parsed for actions
    if(fmt==='actions' || fmt==='profile'){
      var o=parseEnvelope(answer);
      if(o){ if(fmt==='actions') stageFromEnvelope(o);
        return mdToHtml(o.summary || (fmt==='actions'?'Staged to the plan \\u2014 review and Execute.':'')); }
      return mdToHtml(answer);                                       // unparseable envelope -> show raw
    }
    var leg=parseEnvelope(answer);                                   // legacy/untagged: heuristic
    if(leg && (Array.isArray(leg.stage) || typeof leg.summary==='string')){
      stageFromEnvelope(leg);
      return mdToHtml(leg.summary || 'Staged to the plan \\u2014 review and Execute.');
    }
    return mdToHtml(answer);
  }
  window.rlChatApply=chatApplyAnswer;   // shared with the profile editor's chat + used by tests
  function renderThread(c, messages){
    var log=c.el.querySelector('.rl-chat-log');
    if(messages.length){ c.used=true; var q=c.el.querySelector('.rl-chat-quick'); if(q) q.style.display='none'; }
    messages.forEach(function(m){
      var aEl=log.querySelector('[data-aid="'+m.id+'"]');
      if(!aEl){
        var ui=-1; for(var i=0;i<c.unbound.length;i++){ if(c.unbound[i].note===m.note){ui=i;break;} }
        if(ui>=0){ aEl=c.unbound[ui].aiEl; aEl.setAttribute('data-aid',m.id); c.unbound.splice(ui,1); }
        else {
          if(m.note||m.screenshot) log.appendChild(m.screenshot?shotBubble(m):bubble('user',esc(m.note)));
          aEl=bubble('ai',waitingHTML(m.progress));
          aEl.classList.add('rl-msg-wait'); aEl.setAttribute('data-aid',m.id); log.appendChild(aEl);
        }
      }
      if(m.answer&&!c.answered[m.id]){
        c.answered[m.id]=1;
        aEl.classList.remove('rl-msg-wait'); aEl.querySelector('.rl-bubble').innerHTML=chatApplyAnswer(m.answer,m.answer_format);
        // a codefix thread's reply is a regenerated fix -> persist + repaint the live evidence card
        if(c.d0&&c.d0.kind==='codefix') codefixSync(c.d0.target||'', c.d0.note||'', m.answer);
        if(c.minimized){ setUnread(c,c.unread+1); toast('New reply: '+c.subject,'ok'); }
        log.scrollTop=log.scrollHeight;
      }
      else if(!m.answer&&aEl&&m.progress&&aEl.getAttribute('data-prog')!==m.progress){
        aEl.setAttribute('data-prog',m.progress); aEl.setAttribute('data-progts',Date.now());  // defer the heartbeat
        aEl.querySelector('.rl-bubble').innerHTML=waitingHTML(m.progress);
        log.scrollTop=log.scrollHeight;
      }
    });
  }
  function buildChat(o){
    var d0=o.list[0]||{kind:o.kind||'cve'}, multi=o.list.length>1;
    var qs=QUESTIONS[d0.kind]||QUESTIONS.package;
    var labelSummary=multi?('findings: '+o.list.map(function(e){return e.target;}).filter(Boolean).join(', ')):(d0.label||'');
    var el=document.createElement('div'); el.className='rl-chat'+(o.min?' min':'');
    el.innerHTML='<div class="rl-chat-head">'
      +'<div class="rl-chat-title">'+(d0.kind==='general'?esc(o.subject):(d0.kind==='codefix'?'Fix \\u00b7 '+esc(o.subject):'Ask about '+esc(o.subject)))+'</div>'
      +'<span class="rl-chat-badge"></span>'
      +'<div class="rl-chat-ctrls"><button type="button" class="rl-chat-max" aria-label="Expand to center">'+window.RL_ICO.max+'</button>'
      +'<button type="button" class="rl-chat-min" aria-label="Minimize">'+window.RL_ICO.min+'</button>'
      +'<button type="button" class="rl-chat-x" aria-label="Close">'+window.RL_ICO.close+'</button></div></div>'
      +(o.subline?'<div class="rl-chat-sub" title="'+esc(window.RL_purlDisp(o.subline))+'">'
          +(d0.kind==='codefix'&&d0.evid   // the call site -> reopen this CVE's reachability evidence
            ?'<a href="#" class="rl-reach-jump" data-evid="'+esc(d0.evid)+'" data-site="'+esc(o.subline)+'" title="Open reachability evidence">'+esc(window.RL_purlDisp(o.subline))+'</a>'
            :(/^pkg:/.test(o.subline)   // a purl -> link it to the package card (scroll + flash); DISPLAY decoded, data-purl stays raw
              ?'<a href="#" class="rl-jump" data-purl="'+esc(o.subline)+'">'+esc(window.RL_purlDisp(o.subline))+'</a>'
              :esc(window.RL_purlDisp(o.subline))))
          +'</div>':'')
      +'<div class="rl-chat-log"></div>'
      +'<div class="rl-chat-quick">'+qs.map(function(q){return '<button type="button" class="rl-chip">'+esc(q)+'</button>';}).join('')+'</div>'
      +'<div class="rl-chat-attach" hidden></div>'
      +'<div class="rl-chat-input"><button type="button" class="rl-chat-shot" aria-label="Send a screenshot" title="Send a screenshot">'+window.RL_ICO.camera+'</button>'
      +'<textarea class="rl-chat-ta" rows="1" placeholder="Ask a question\\u2026"></textarea>'
      +'<button type="button" class="rl-chat-send" aria-label="Send">'+window.RL_ICO.send+'</button></div>';
    ensureDock().appendChild(el);
    var c={tid:o.tid,key:o.key,el:el,list:o.list,d0:d0,multi:multi,subject:o.subject,
           subline:o.subline,answered:{},unbound:[],minimized:!!o.min,unread:0,used:false,shot:null};
    chats[o.tid]=c;
    var log=el.querySelector('.rl-chat-log'), ta=el.querySelector('.rl-chat-ta'), quick=el.querySelector('.rl-chat-quick');
    function send(text,shot){
      text=(text||'').trim(); if(!text)return;
      // First real use of this chat -> mark used and (for a numbered '#N' general chat) commit the
      // counter, so the next '+' advances. An unused chat never bumps the number.
      if(!c.used){ c.used=true;
        var gm=/^#(\\d+)$/.exec(d0.target||'');
        if(d0.kind==='general'&&gm){ var num=parseInt(gm[1],10), cur=parseInt(lsGet(RL_SK('rl_bridge_gen'),0),10)||0;
          if(num>cur) lsSet(RL_SK('rl_bridge_gen'),num); } }
      quick.style.display='none';
      log.appendChild(bubble('user',(shot?'<img class="rl-shot" alt="Screenshot of the report" src="'+esc(shot.dataUrl)+'">':'')+esc(text)));
      if(!online){
        log.appendChild(bubble('sys','Bridge offline \\u2014 start Claude Code (or the rl-protect-run-report skill) to get answers. Question copied to paste.'+(shot?' The screenshot was not sent.':'')));
        log.scrollTop=log.scrollHeight; copy(intentList('ask',c.list,text),'Copied \\u2014 paste into Claude'); return;
      }
      var ai=bubble('ai',waitingHTML()); ai.classList.add('rl-msg-wait');
      log.appendChild(ai); log.scrollTop=log.scrollHeight;
      c.unbound.push({note:text,aiEl:ai});
      fetch(BASE+'/action',{method:'POST',headers:window.RL_HDR(true),
        body:JSON.stringify({action:'ask',kind:d0.kind||'cve',target:multi?'(multiple)':(d0.target||''),
          purl:multi?'':(d0.purl||''),manifest:d0.manifest||'',label:labelSummary,note:text,thread:c.tid,screenshot:shot?shot.id:''})})
        .then(function(r){return r.ok?r.json():Promise.reject();})
        .then(function(res){ ai.setAttribute('data-aid',res.id); ensurePoll(); setTimeout(function(){pollChat(c);},800); })
        .catch(function(){ ai.classList.remove('rl-msg-wait'); ai.querySelector('.rl-bubble').innerHTML='<em>Failed to reach the bridge.</em>';
          for(var i=0;i<c.unbound.length;i++){ if(c.unbound[i].aiEl===ai){c.unbound.splice(i,1);break;} } });
    }
    el.querySelector('.rl-chat-head').addEventListener('click',function(e){
      if(e.target.closest('.rl-chat-ctrls'))return; if(c.minimized) minimize(c,false);
    });
    el.querySelector('.rl-chat-max').addEventListener('click',function(e){e.stopPropagation(); centerChat(c);});
    el.querySelector('.rl-chat-min').addEventListener('click',function(e){e.stopPropagation(); minimize(c,!c.minimized);});
    el.querySelector('.rl-chat-x').addEventListener('click',function(e){e.stopPropagation(); closeChatWin(c);});
    var attach=el.querySelector('.rl-chat-attach');
    function clearShot(){ c.shot=null; attach.innerHTML=''; attach.hidden=true; if(!c.used) quick.style.display=''; }
    function attachShot(shot){
      c.shot=shot; quick.style.display='none';
      attach.innerHTML='<img alt="Screenshot of the report" src="'+esc(shot.dataUrl)+'">'
        +'<button type="button" class="rl-chat-x" aria-label="Remove screenshot">'+window.RL_ICO.close+'</button>';
      attach.hidden=false;
      attach.querySelector('.rl-chat-x').addEventListener('click',function(){ if(ta.value===SHOT_QUESTION) ta.value=''; clearShot(); ta.focus(); });
      var prefilled=!ta.value.trim(); if(prefilled) ta.value=SHOT_QUESTION;
      var sel=window.getSelection(); if(sel&&!sel.isCollapsed) return;
      ta.focus();
      if(prefilled) ta.setSelectionRange(0,ta.value.length); else ta.setSelectionRange(ta.value.length,ta.value.length);
    }
    function sendComposer(text){
      var v=(text||'').trim(), shot=c.shot; if(!v&&shot) v=SHOT_QUESTION; if(!v)return;
      ta.value=''; ta.style.height='auto'; c.shot=null; attach.innerHTML=''; attach.hidden=true; send(v,shot);
    }
    el.querySelector('.rl-chat-send').addEventListener('click',function(){ sendComposer(ta.value); });
    var shotBtn=el.querySelector('.rl-chat-shot');
    function requestScreenshot(){
      if(shotBtn.disabled||shotBusy)return; shotBtn.disabled=true; shotBusy=true;
      var token=shotToken(), done=false;
      var hidden=[dock,backdrop].concat([].slice.call(document.querySelectorAll('.rl-chat.rl-chat-center'))).filter(Boolean);
      hidden.forEach(function(n){ n.style.visibility='hidden'; });
      var timer=setTimeout(function(){finish(null);},8000);
      function finish(shot){ if(done)return; done=true; clearTimeout(timer); delete shotWaits[token]; shotBusy=false;
        hidden.forEach(function(n){ n.style.visibility=''; }); shotBtn.disabled=false;
        if(shot) attachShot(shot); else { log.appendChild(bubble('sys','Could not capture the report.')); log.scrollTop=log.scrollHeight; } }
      shotWaits[token]=finish;
      requestAnimationFrame(function(){requestAnimationFrame(function(){
        try{ window.parent.postMessage({type:'rl-report-screenshot',thread:c.tid,token:token},'*'); }catch(e){ finish(null); } });});
    }
    shotBtn.addEventListener('mousedown',function(e){ e.preventDefault(); });
    shotBtn.addEventListener('click',requestScreenshot);
    quick.querySelectorAll('.rl-chip').forEach(function(b){b.addEventListener('click',function(){sendComposer(b.textContent);});});
    ta.addEventListener('keydown',function(e){ if(e.key==='Enter'&&!e.shiftKey){e.preventDefault(); sendComposer(ta.value);} });
    ta.addEventListener('input',function(){ ta.style.height='auto'; ta.style.height=Math.min(ta.scrollHeight,120)+'px'; });
    return c;
  }
  function nextGenChat(){
    // If a general chat is already open but UNUSED (no message sent), just focus it instead of
    // spawning a new number. The counter only advances once a chat is used (committed in send()).
    var open=null;
    Object.keys(chats).forEach(function(tid){ var c=chats[tid];
      if(c.d0&&c.d0.kind==='general'&&!c.used) open=c; });
    if(open){ minimize(open,false); var t0=open.el.querySelector('.rl-chat-ta');
      if(t0)setTimeout(function(){t0.focus();},20); return; }
    var n=(parseInt(lsGet(RL_SK('rl_bridge_gen'),0),10)||0)+1;   // provisional next number (persisted on first use)
    openChat([{kind:'general',target:'#'+n,purl:'',manifest:'',label:''}]);
  }
  function openModal(list){ openChat(list); }
  // ----- chat history: list past conversations and reopen any of them -----
  function histWhen(ts){
    try{ var t=Date.parse(ts); if(isNaN(t)) return '';
      var s=Math.max(0,(Date.now()-t)/1000);
      if(s<60) return 'just now';
      if(s<3600) return Math.floor(s/60)+'m ago';
      if(s<86400) return Math.floor(s/3600)+'h ago';
      if(s<2592000) return Math.floor(s/86400)+'d ago';
      return new Date(t).toISOString().slice(0,10);
    }catch(e){ return ''; }
  }
  function histSubject(s){
    if(s.kind==='general') return 'General chat '+(s.target||'');
    if(s.target) return s.target;
    if(s.kind==='package'&&s.purl) return s.purl.replace(/^pkg:[^/]+\\//,'').split('?')[0];
    return (KIND_LABEL[s.kind]||'finding')+(s.purl?(' \\u00b7 '+s.purl.replace(/^pkg:[^/]+\\//,'').split('?')[0]):'');
  }
  // Reopen a past conversation from a /threads summary -> reuse the stored thread id directly
  // (don't recompute via threadFor, so multi/general threads reopen correctly).
  function reopenThread(s){
    if(chats[s.thread]){ minimize(chats[s.thread],false); return; }
    var list=[{kind:s.kind||'cve',target:s.target||'',purl:s.purl||'',manifest:s.manifest||'',label:s.label||''}];
    buildChat({key:entityKey(list),tid:s.thread,list:list,subject:histSubject(s),
               subline:(s.purl||''),kind:list[0].kind,min:false});
    persistOpen(); ensurePoll(); pollChat(chats[s.thread]);
  }
  function stripMd(t){  // plain-text preview of a markdown snippet for the history list
    return String(t).replace(/!?\\[([^\\]]*)\\]\\([^)]*\\)/g,'$1').replace(/[*_`#>]/g,'').replace(/\\s+/g,' ').trim();
  }
  function deleteThread(s, rowEl){
    if(!online){ toast('Deleting history needs the bridge','err'); return; }
    fetch(BASE+'/control',{method:'POST',headers:window.RL_HDR(true),body:JSON.stringify({op:'delete-thread',thread:s.thread})})
      .then(function(r){ return r.ok?r.json():Promise.reject(); })
      .then(function(){
        if(chats[s.thread]) closeChatWin(chats[s.thread]);  // drop the open window too, if any
        if(rowEl) rowEl.remove();
        toast('Conversation deleted','ok');
        if(histPop && !histPop.querySelector('.rl-hist-item')){
          histPop.innerHTML='<div class="rl-hist-empty">No past conversations.</div>';
        }
      })
      .catch(function(){ toast('Could not delete conversation','err'); });
  }
  var histPop=null;
  function closeHistory(){ if(histPop){ histPop.remove(); histPop=null; document.removeEventListener('click',closeHistory); } }
  function openHistory(btn){
    if(histPop){ closeHistory(); return; }
    if(!online){ toast('Chat history needs the bridge \\u2014 start the rl-protect-run-report skill','err'); return; }
    fetch(BASE+'/threads',{cache:'no-store',headers:window.RL_HDR(false)})
      .then(function(r){ return r.ok?r.json():Promise.reject(); })
      .then(function(d){ renderHistory(btn, (d&&d.threads)||[]); })
      .catch(function(){ toast('Could not load chat history','err'); });
  }
  var HIST_MAX=50;
  function renderHistory(btn, threads){
    closeHistory();
    var total=threads.length; threads=threads.slice(0,HIST_MAX);  // newest 50 (server sorts desc)
    histPop=document.createElement('div'); histPop.className='rl-hist-pop';
    if(!total){
      histPop.innerHTML='<div class="rl-hist-empty">No past conversations yet.<br>Use \\u201cAsk an AI\\u201d on a finding or the + button.</div>';
    } else {
      histPop.innerHTML=threads.map(function(s){
        return '<div class="rl-hist-item">'
          +'<div class="rl-hist-main">'
          +'<div class="rl-hist-top"><span class="rl-hist-kind">'+esc(s.kind||'cve')+'</span>'
          +'<span class="rl-hist-subj">'+esc(histSubject(s))+'</span>'
          +'<span class="rl-hist-when">'+esc(histWhen(s.ts))+'</span></div>'
          +(s.snippet?'<div class="rl-hist-snip">'+esc(stripMd(s.snippet))+'</div>':'')
          +'</div>'
          +'<button type="button" class="rl-hist-del" title="Delete this conversation" aria-label="Delete conversation">'+window.RL_ICO.trash+'</button>'
          +'</div>';
      }).join('');
      Array.prototype.forEach.call(histPop.querySelectorAll('.rl-hist-item'),function(el,i){
        el.querySelector('.rl-hist-main').addEventListener('click',function(ev){ ev.stopPropagation(); closeHistory(); reopenThread(threads[i]); });
        el.querySelector('.rl-hist-del').addEventListener('click',function(ev){ ev.stopPropagation(); deleteThread(threads[i], el); });
      });
      if(total>HIST_MAX){
        var f=document.createElement('div'); f.className='rl-hist-foot';
        f.textContent='Showing '+HIST_MAX+' most recent of '+total;
        histPop.appendChild(f);
      }
    }
    document.body.appendChild(histPop);
    var r=btn.getBoundingClientRect();
    var w=histPop.offsetWidth||340;
    histPop.style.top=(r.bottom+6)+'px';
    histPop.style.left=Math.max(8,Math.min(r.right-w,window.innerWidth-w-8))+'px';
    setTimeout(function(){ document.addEventListener('click',closeHistory); },0);
  }
  function openChat(list){
    var key=entityKey(list), existing=null;
    Object.keys(chats).forEach(function(tid){ if(chats[tid].key===key) existing=chats[tid]; });
    if(existing){ minimize(existing,false); var t0=existing.el.querySelector('.rl-chat-ta'); if(t0)setTimeout(function(){t0.focus();},20); return; }
    var tid=threadFor(key);
    var d0=list[0]||{kind:'cve'}, multi=list.length>1;
    var targets=list.map(function(e){return e.target;}).filter(Boolean);
    var subject;
    // general chats: the '+' button uses '#N' (numbered scratch chats); a named target (e.g. the
    // risk hero's project chat) reads as its own title instead of "Ask an AI #N".
    if(d0.kind==='general') subject=/^#/.test(d0.target||'')?('Ask an AI '+d0.target):(d0.target||'Ask an AI');
    else if(multi) subject=list.length+' findings';
    else if(d0.target) subject=d0.target;
    else if(d0.kind==='package'&&d0.purl) subject=d0.purl.replace(/^pkg:[^/]+\\//,'').split('?')[0];
    else subject=KIND_LABEL[d0.kind]||'this finding';
    var subline=multi?targets.join(', '):(d0.kind==='codefix'?(d0.note||''):(d0.purl||''));
    var c=buildChat({key:key,tid:tid,list:list,subject:subject,subline:subline,kind:d0.kind,min:false});
    persistOpen(); ensurePoll(); pollChat(c);
    var ta=c.el.querySelector('.rl-chat-ta'); setTimeout(function(){ta.focus();},30);
  }
  // restore docked chats from a previous page load (minimized)
  (function(){
    var saved=lsGet(LS_OPEN,[]); if(!saved.length)return;
    saved.forEach(function(s){ if(chats[s.tid])return;
      buildChat({key:s.key,tid:s.tid,list:s.list||[],subject:s.subject,subline:s.subline,kind:s.kind,min:true}); });
    ensurePoll();
  })();
  // ================= staged-task plan bar =================
  // Accept / Triage / Fix no longer fire immediately — they stage tasks here. The user
  // commits the whole plan with one Execute (one batch -> one rescan). Keys are project-scoped
  // via RL_SK (document.title): the loopback origin/port is reused after a bridge idles out and all
  // file:// reports share one origin, so a bare key would restore another project's staged plan.
  var TASKS=lsGet(RL_SK('rl_tasks'),[]);
  // track = the live "Execute plan" state: a batch id and whether it is still running.
  // Empty batch => 'stage' mode; batch+executing => 'track'; batch+settled => 'done'.
  var track=lsGet(RL_SK('rl_track'),{batch:'',executing:false}), trackPoll=null;
  function saveTasks(){ lsSet(RL_SK('rl_tasks'),TASKS); lsSet(RL_SK('rl_track'),track); }
  function planMode(){ return track.batch?(track.executing?'track':'done'):'stage'; }
  function taskKey(t){ return t.action+'|'+(t.kind||'cve')+'|'+(t.target||'')+'|'+(t.purl||'')+'|'+(t.to||'')+'|'+(t.manifest||''); }
  var TASK_ICON={accept:window.RL_ICO.accept,triage:window.RL_ICO.triage,fix:window.RL_ICO.fix,upgrade:window.RL_ICO.swap,'find-versions':window.RL_ICO.swap,suppress:window.RL_ICO.suppress,revert:window.RL_ICO.revert,reapply:window.RL_ICO.refresh};
  var ACT_LABEL={suppress:'downgrade',revert:'revert','find-versions':'find versions'};  // UI labels; action ids stay unchanged
  // Consistent-UX rule: Fix/Upgrade are ALWAYS shown (never hidden by provenance) so the menu never
  // flickers between packages. When the user acts on a transitive dependency we explain, in one place,
  // why it can't be fixed directly — rather than silently omitting the option.
  var ACT_TRANSITIVE_MSG='Fix is not available for transitive dependencies \\u2014 this package is not declared in your manifest. Remediate the direct dependency that introduces it, or triage/accept it here.';
  function shortP(p){ p=p||''; var i=p.indexOf('/'); var s=i>=0?p.slice(i+1):p; var q=s.indexOf('?'); return (q>=0?s.slice(0,q):s)||p; }
  function dismissPlan(){ TASKS=[]; track={batch:'',executing:false}; stopTrack(); saveTasks(); }
  // While a plan is executing, the plan is frozen -- staging/dropping is rejected. Tell the user
  // why instead of silently doing nothing (returns true + toasts when locked).
  function planLocked(){
    if(track.batch&&track.executing){ toast('Plan is running \\u2014 press Stop to change it','err'); return true; }
    return false;
  }
  // Deterministic staging gate: rejects an action whose entity can't support it before it enters
  // the plan (single seam covering single kebab, bulk, chat-staged, drag and keyboard staging). Returns
  // '' when OK, else a user-facing reason — required-field completeness AND actionability (a transitive
  // package's Fix/Upgrade/find-versions -> ACT_TRANSITIVE_MSG). Callers must populate d.act for the
  // actionability check to fire (kebab/card carry data-rl-act; drag/bulk/chat/keyboard/vsel copy it).
  var STAGED_ACTIONS=['accept','triage','fix','upgrade','suppress','revert','find-versions'];
  function stagedTaskProblem(d,action){
    var k=d.kind||'cve', p=d.purl||'', t=d.target||'', m=d.manifest||'';
    if(STAGED_ACTIONS.indexOf(action)<0) return 'Unsupported staged action: '+action;
    if(action==='accept'){
      if(!p) return 'Accept requires a package.';
      if(['cve','policy','malware','safe'].indexOf(k)>=0&&!t) return 'Accept requires a finding target.';
    }
    if(action==='triage'){
      if(!p||!m) return 'Triage requires a package and manifest.';
      if(k!=='package'&&!t) return 'Triage requires a finding target.';
    }
    if((action==='fix'||action==='find-versions')&&!p) return (action==='fix'?'Fix':'Find versions')+' requires a package.';
    if(action==='upgrade'&&(!p||!t)) return 'Upgrade requires a package and selected version.';
    if(action==='suppress'&&!t) return 'Downgrade requires a policy or SAFE target.';
    // Actionability: a transitive package can't be edited through the selected manifest, so fix/upgrade/
    // find-versions can't produce a real patch. The button is shown (consistent UX); acting on it here
    // is where we explain why. One seam covering single kebab, bulk, chat, drag & keyboard staging.
    if((action==='fix'||action==='upgrade'||action==='find-versions')&&d.act==='transitive')
      return ACT_TRANSITIVE_MSG;
    return '';
  }
  function stageTasks(list,action){
    if(!list||!list.length)return;
    if(planLocked())return;
    if(track.batch) dismissPlan();  // a settled (non-executing) plan -> start fresh
    var added=0, invalid='';
    list.forEach(function(d){
      var problem=stagedTaskProblem(d,action); if(problem){ invalid=invalid||problem; return; }
      var t={id:'k'+(Date.now()).toString(36)+Math.random().toString(36).slice(2,6),
             action:action,kind:d.kind||'cve',target:d.target||'',purl:d.purl||'',
             manifest:d.manifest||'',label:d.label||d.target||shortP(d.purl),to:d.to||'',
             reverted:d.reverted||'',note:d.note||''};  // note carries an upgrade's acknowledgement statement; reverted = the change type being undone
      if(TASKS.some(function(x){return taskKey(x)===taskKey(t);}))return;
      TASKS.push(t); added++;
    });
    saveTasks(); renderBar();
    if(added) toast(VERB[action]+' \\u2192 staged'+(added>1?(' '+added):'')+' \\u00b7 '+TASKS.length+' in plan','ok');
    else if(invalid) toast(invalid,'err');
    else toast('Already in the plan','ok');
  }
  // A gear-editor profile save stages a single 'Reapply profile' task into the bar (joining any
  // other staged work) rather than re-scanning immediately. Deduped to one task; a later save
  // updates it (rescan latches true once any save changed overrides). The re-scan, if needed,
  // rides the one Execute-plan Phase-2 pass. Exposed on window so the profile editor's own IIFE
  // can reach it.
  function stageReapply(rescan, path, retriage){
    if(planLocked())return;
    if(track.batch) dismissPlan();  // a settled (non-executing) plan -> start fresh
    var ex=null; TASKS.forEach(function(t){ if(t.action==='reapply') ex=t; });
    if(ex){ ex.rescan=ex.rescan||!!rescan; ex.retriage=ex.retriage||!!retriage; if(path) ex.profilePath=path; }
    else { TASKS.push({id:'k'+(Date.now()).toString(36)+Math.random().toString(36).slice(2,6),
             action:'reapply',kind:'profile',target:'',purl:'',manifest:'',
             label:'Reapply profile',to:'',reverted:'',rescan:!!rescan,retriage:!!retriage,profilePath:path||''}); }
    saveTasks(); renderBar();
    // A modeling (threat-model) change re-runs triage judgment; an overrides change re-scans.
    var extra=rescan?' (re-scan on Execute)':(retriage?' (re-triage on Execute)':'');
    toast('Profile saved \\u00b7 staged Reapply'+extra+' \\u00b7 '+TASKS.length+' in plan','ok');
  }
  window.rlStageReapply=function(rescan,path,retriage){ stageReapply(rescan,path,retriage); };
  function removeTask(id){ TASKS=TASKS.filter(function(t){return t.id!==id;}); saveTasks(); renderBar(); }
  function clearTasks(){ TASKS=[]; saveTasks(); renderBar(); }
  var bar=null, barOpen=false, barMax=false, dragData=null;
  // Maximize the WHOLE plan-bar panel into a large centered overlay for auditing all task summaries
  // at once (with a dimmed backdrop). Opening the panel + expanding every row's Q&A as it grows.
  function _barMaxEsc(e){ if(e.key==='Escape') setBarMax(false); }
  function setBarMax(on){
    barMax=on; if(!bar) return;
    if(on){ barOpen=true;
      if(!document.querySelector('.rl-bar-maxbk')){ var bk=document.createElement('div');
        // opaque backdrop while executing/tracking (nothing distracting behind the zoom); the plain
        // audit-maximize of a staged plan keeps the translucent dim-context scrim.
        bk.className='rl-bar-maxbk'+(planMode()!=='stage'?' rl-bar-maxbk-solid':'');
        bk.addEventListener('click',function(){ setBarMax(false); });
        document.body.appendChild(bk); }
      document.documentElement.classList.add('rl-dmodal-open'); document.addEventListener('keydown',_barMaxEsc);
    } else {
      var b=document.querySelector('.rl-bar-maxbk'); if(b)b.remove();
      document.documentElement.classList.remove('rl-dmodal-open'); document.removeEventListener('keydown',_barMaxEsc);
    }
    bar.classList.toggle('rl-bar-max',on);
    var mb=bar.querySelector('.rl-bar-maxbtn');
    if(mb){ mb.innerHTML=on?window.RL_ICO.maxoff:window.RL_ICO.max; mb.title=on?'Restore panel':'Maximize panel'; }
    renderBar();
    // Maximizing no longer force-expands rows -- it preserves whatever was already open
    // (the "Expand all / Collapse all" header button gives explicit control instead).
    if(!on){
      // minimized/restored: collapse every expanded row back to the compact docked view
      Array.prototype.forEach.call(bar.querySelectorAll('.rl-task.rl-task-expanded'),function(r){
        r.classList.remove('rl-task-expanded'); var d=r.querySelector('.rl-task-detail'); if(d)d.hidden=true; });
    }
    syncExpAllLabel();   // keep the header button label in step with the real row state (esp. re-entering maximized)
  }
  // Derive the Expand/Collapse-all button label from LIVE row state (not the last action), so it
  // stays correct after a restore-collapse + re-maximize (the header isn't rebuilt then).
  function syncExpAllLabel(){
    var btn=bar&&bar.querySelector('.rl-bar-expall'); if(!btn) return;
    var anyExpandable=false, allExpanded=true;
    Array.prototype.forEach.call(bar.querySelectorAll('.rl-task'),function(r){
      var d=r.querySelector('.rl-task-detail');
      if(d&&d.getAttribute('data-note')){ anyExpandable=true;
        if(!r.classList.contains('rl-task-expanded')) allExpanded=false; } });
    btn.textContent=(anyExpandable&&allExpanded)?'Collapse all':'Expand all';
  }
  // Expand or collapse every row that has a built Q&A panel (maximized view header button).
  // Reads live DOM state: if any expandable row is collapsed -> expand all; else collapse all.
  function toggleAllRows(){
    if(!bar) return;
    var rows=bar.querySelectorAll('.rl-task'), anyCollapsed=false, anyExpandable=false;
    Array.prototype.forEach.call(rows,function(r){
      var d=r.querySelector('.rl-task-detail');
      if(d&&d.getAttribute('data-note')){ anyExpandable=true;
        if(!r.classList.contains('rl-task-expanded')) anyCollapsed=true; } });
    if(!anyExpandable) return;
    var expand=anyCollapsed;
    Array.prototype.forEach.call(rows,function(r){
      var d=r.querySelector('.rl-task-detail'); if(!(d&&d.getAttribute('data-note'))) return;
      if(expand){ r.classList.add('rl-task-expanded'); d.hidden=false; }
      else { r.classList.remove('rl-task-expanded'); d.hidden=true; } });
    syncExpAllLabel();
  }
  function buildBar(){
    bar=document.createElement('div'); bar.className='rl-bar';
    bar.innerHTML=
      '<div class="rl-bar-list"></div>'+
      '<div class="rl-bar-main">'+
        '<button type="button" class="rl-bar-toggle">'+window.RL_ICO.chev+
          '<span class="rl-bar-count"></span><span class="rl-bar-sub"></span></button>'+
        '<button type="button" class="rl-bar-auto" title="Auto-sort every flagged package into a bucket">'+window.RL_ICO.ffwd+'<span class="rl-auto-lbl">Auto-sort</span></button>'+
        '<div class="rl-zones">'+
          '<div class="rl-zone rl-zone-accept" data-zone="accept">'+window.RL_ICO.accept+' Accept<kbd class="rl-zone-key">A</kbd></div>'+
          '<div class="rl-zone rl-zone-triage" data-zone="triage">'+window.RL_ICO.triage+' Triage<kbd class="rl-zone-key">T</kbd></div>'+
          '<div class="rl-zone rl-zone-upgrade" data-zone="upgrade">'+window.RL_ICO.swap+' Upgrade<kbd class="rl-zone-key">U</kbd></div>'+
          '<div class="rl-zone rl-zone-fix" data-zone="fix">'+window.RL_ICO.fix+' Fix<kbd class="rl-zone-key">F</kbd></div>'+
        '</div>'+
        '<button type="button" class="rl-bar-exec">Execute plan</button>'+
        '<span class="rl-bar-rescan" hidden></span>'+
      '</div>';
    document.body.appendChild(bar);
    // the collapse toggle is inert when maximized (the list is always fully shown there)
    bar.querySelector('.rl-bar-toggle').addEventListener('click',function(){ if(barMax) return; barOpen=!barOpen; renderBar(); });
    // clicking anywhere on the bar surface that ISN'T a control button or a drop zone toggles the list
    bar.querySelector('.rl-bar-main').addEventListener('click',function(e){
      if(barMax||e.target.closest('button')||e.target.closest('.rl-zone')) return;
      barOpen=!barOpen; renderBar();
    });
    bar.querySelector('.rl-bar-exec').addEventListener('click',function(){
      var m=planMode();
      if(m==='done'){ dragData=null; dismissPlan(); renderBar(); }  // hard reset (also clears a stuck drag)
      else if(m==='track'){ stopPlan(); }
      else { executePlan(); } });
    Array.prototype.forEach.call(bar.querySelectorAll('.rl-zone'),function(z){
      z.addEventListener('dragover',function(e){ if(dragData&&planMode()!=='track'){ e.preventDefault(); z.classList.add('rl-zone-over'); } });
      z.addEventListener('dragleave',function(){ z.classList.remove('rl-zone-over'); });
      z.addEventListener('drop',function(e){ e.preventDefault(); z.classList.remove('rl-zone-over');
        var d=dragData; if(!d)return;  // stageTasks rejects (with a toast) while executing, or starts fresh on a 'done' plan
        var zone=z.getAttribute('data-zone');
        // A transitive package can't be upgraded/fixed through the manifest -- explain at the drop with
        // the same reason instead of staging an impossible patch (stagedTaskProblem is the real gate,
        // but for the upgrade zone we short-circuit its danger-modal path too).
        if((zone==='upgrade'||zone==='fix')&&d.act==='transitive'){
          toast(ACT_TRANSITIVE_MSG,'err'); return; }
        if(zone==='upgrade'){
          // Upgrade targets the version SELECTED in the dropdown (respected even if not approved);
          // with nothing picked it falls back to the first approved version (data-rl-upgrade).
          if(!d.upgrade){ toast('No approved version to upgrade to','err'); return; }
          var goUp=function(){ stageTasks([{kind:'version',target:d.upgrade,purl:d.purl,manifest:d.manifest,label:d.label,act:d.act}], 'upgrade'); };
          if(d.upgradeDanger) dangerModal(d.upgrade, goUp); else goUp();
          return;
        }
        stageTasks([{kind:'package',target:'',purl:d.purl,manifest:d.manifest,label:d.label,act:d.act}], zone); });
    });
    bar.querySelector('.rl-bar-list').addEventListener('click',function(e){
      if(e.target.closest('.rl-bar-minbtn')){ barOpen=false; setBarMax(false); return; }  // minimize: drop to bar, list collapsed
      if(e.target.closest('.rl-bar-maxbtn')){ setBarMax(!barMax); return; }   // maximize/restore the whole panel
      var ea=e.target.closest('.rl-bar-expall'); if(ea){ toggleAllRows(); return; }  // expand/collapse all (maximized)
      var rm=e.target.closest('.rl-task-rm'); if(rm){ removeTask(rm.getAttribute('data-id')); return; }
      var rt=e.target.closest('.rl-st-retry'); if(rt){ retryTask(rt.getAttribute('data-tid')); return; }
      // toggle the per-task summary panel (chevron, or the status text once a row has a write-up)
      var tg=e.target.closest('.rl-task-exp')||e.target.closest('.rl-st-txt');
      if(tg){ var row=tg.closest('.rl-task'), det=row&&row.querySelector('.rl-task-detail');
        if(det&&det.textContent){ var open=row.classList.toggle('rl-task-expanded'); det.hidden=!open; syncExpAllLabel(); } return; }
      if(e.target.closest('.rl-bar-clear')){ clearTasks(); }
    });
  }
  function setBarH(){ document.documentElement.style.setProperty('--rl-bar-h',
    (bar&&bar.classList.contains('rl-bar-show')&&!bar.classList.contains('rl-bar-max'))?(bar.offsetHeight+'px'):'0px'); }
  function findingHTML(t){
    if(t.action==='reapply'){
      // a profile-save sync task: no finding, just the profile. Show a re-scan chip when the
      // save changed scanner overrides, or a re-triage chip when it changed the threat model
      // (which re-runs triage judgment without the scanner). A re-scan re-triages anyway, so it wins.
      var chip=t.rescan?' <span class="rl-task-to">\\u2192 re-scan</span>':
               (t.retriage?' <span class="rl-task-to">\\u2192 re-triage</span>':'');
      return '<span class="rl-task-idtxt">'+esc(t.label||'Reapply profile')+'</span>'+chip;
    }
    var base=(t.purl||'').split('?')[0];  // purl WITHOUT the ?artifact qualifier (the qualifier is noise here)
    var baseD=window.RL_purlDisp(base);   // decoded for DISPLAY (@ scope); data-purl stays the raw purl
    var plink=base?('<a href="#" class="rl-jump rl-task-purl" data-purl="'+esc(t.purl||'')+'" title="'+esc(baseD)+'">'+esc(baseD)+'</a>'):'';
    if(t.action==='upgrade'){
      // upgrade carries the chosen version in target -> "Upgrade <purl> -> <version>"
      return '<span class="rl-task-idtxt">Upgrade</span> '+(plink||'')
             +' <span class="rl-task-to">\\u2192 '+esc(t.target||'')+'</span>';
    }
    // suppress carries a target gate tier -> show it as a trailing "-> Warning/Pass" chip
    var suf=(t.action==='suppress'&&t.to)?(' <span class="rl-task-to">\\u2192 '+esc(t.to.charAt(0).toUpperCase()+t.to.slice(1))+'</span>'):'';
    if(t.target){
      // a specific finding: "<descriptor> on <purl>". Only dashed-underline + tooltip it
      // when there is a real description beyond the descriptor (SAFE categories have none).
      var desc=(t.kind==='safe')?(t.target.charAt(0).toUpperCase()+t.target.slice(1)):t.target;
      var tip=(t.label&&t.label.toLowerCase()!==desc.toLowerCase())?t.label:'';
      var dspan='<span class="rl-task-idtxt'+(tip?' rl-tip':'')+'"'+(tip?(' title="'+esc(tip)+'"'):'')+'>'+esc(desc)+'</span>';
      return (plink?(dspan+'<span class="rl-task-on">on</span>'+plink):dspan)+suf;
    }
    return (plink||'')+suf;  // whole-package task — just the purl ("Package" is redundant with the Type badge)
  }
  function statusChip(t){
    var want=(t.status==='done'||t.status==='failed')?t.status:'busy';
    return '<span class="rl-st rl-st-'+want+'" data-st="'+want+'"></span>';  // filled by updateRowStatus
  }
  var STALL_MS=300000;  // 5 min — agent phases (triage/remediate) run minutes between progress posts; 90s gave false stalls
  // A Suppress re-scan re-runs the whole audit (a single phase like triaging can run many
  // minutes silently). Those phases announce themselves in the progress text, so we treat
  // them as known-long and never flip them to "stalled" (which would also offer a harmful Retry).
  var RESCAN_RE=/re-?scan|triag|rebuild|version|upgrad/i;
  // The collapsed status line and the detail-table question labels are generated HERE (programmatic
  // + standardized). The agent's resolve note carries ONLY the answers, one per line, in the order
  // of this action's questions. So the report owns structure; the agent owns content.
  var SUMMARY_VERB={accept:'Accepted',triage:'Triaged',fix:'Fixed',upgrade:'Upgraded','find-versions':'Explored versions for',
    suppress:'Downgraded',revert:'Reverted',reapply:'Reapplied profile'};
  var SUMMARY_QS={
    accept:  ['What was accepted?','Why is it acceptable?','Recorded where?'],
    triage:  ['Reachable?','Verdict &amp; severity?','Evidence?'],
    upgrade: ['New version?','CVEs cleared?','Tests &amp; behavior diff?'],
    fix:     ['What was fixed?','CVEs resolved?','Tests &amp; behavior diff?'],
    'find-versions':['What was explored?','Candidates found?','Result?'],
    suppress:['What was downgraded?','Why downgrade?','Effect after re-scan?'],
    revert:  ['What was reverted?','Why?','Effect?'],
    reapply: ['What synced?','Acceptances applied?','Re-scan needed?']
  };
  var SUMMARY_QS_DEFAULT=['What was done?','Why is it sound?','Result?'];
  function summaryLine(t){
    var verb=SUMMARY_VERB[t.action]||(t.action.charAt(0).toUpperCase()+t.action.slice(1));
    // A reapply has no entity label (purl/target are empty; its label is the generic "Reapply
    // profile"), and the verb "Reapplied profile" is already self-complete -- appending the label
    // would read "Reapplied profile Reapply profile". So the verb stands alone.
    if(t.action==='reapply') return verb;
    var lbl=(t.purl||'').split('?')[0]||t.label||t.target||'';   // same purl form as the Finding column
    if(t.action==='upgrade'&&t.target) return verb+(lbl?' '+lbl:'')+' \\u2192 '+t.target;
    return verb+(lbl?' '+lbl:'');
  }
  function summaryQs(t){ return SUMMARY_QS[t.action]||SUMMARY_QS_DEFAULT; }
  // a settled task has a presentable table once the agent supplied at least one answer line
  function summaryAnswers(t){ return String(t.note||'').split('\\n').map(function(s){return s.trim();}).filter(Boolean); }
  function summaryTable(t){
    var qs=summaryQs(t), ans=summaryAnswers(t);
    if(!ans.length) return '';
    var rows=qs.map(function(q,i){ var a=ans[i]||'';
      return '<tr><th>'+q+'</th><td>'+(a?window.rlMdToHtml(a):'<span class="rl-qa-empty">\\u2014</span>')+'</td></tr>';
    }).join('');
    return '<table class="rl-qa-table"><tbody>'+rows+'</tbody></table>';
  }
  function updateRowStatus(row,t){
    var raw=t.status||'queued';
    // 'stalled' is a display-only state: still working/queued but nothing has moved for a while
    // (Claude busy/offline/crashed). Keeps polling in case it recovers.
    var longop=RESCAN_RE.test(t.progress||'');
    var last=Math.max(t.tChange||0,track.tMove||0);
    var stalled=!longop&&(raw==='working'||raw==='queued')&&last>0&&(Date.now()-last>STALL_MS);
    var want = raw==='done'?'done':raw==='failed'?'failed':raw==='cancelled'?'cancelled'
             : raw==='notapplicable'?'na':stalled?'stalled':'busy';
    var chip=row.querySelector('.rl-st');
    if(chip&&(chip.getAttribute('data-st')!==want||!chip.firstChild)){
      // only rebuild the chip when the *kind* changes — keeps the spinner spinning while busy
      chip.setAttribute('data-st',want); chip.className='rl-st rl-st-'+want;
      chip.innerHTML = want==='done'?window.RL_ICO.resolved : want==='failed'?window.RL_ICO.blocked
                     : want==='cancelled'?window.RL_ICO.block : want==='na'?window.RL_ICO.info
                     : want==='stalled'?window.RL_ICO.pending
                     : '<span class="rl-spin"></span>';
    }
    var txtEl=row.querySelector('.rl-st-txt');
    // settled status line = the programmatic, standardized summary (verb + package), NOT the note
    var settled=(raw==='done'||raw==='failed'||raw==='cancelled'||raw==='notapplicable');
    // live (not settled): the report owns the standardized "Working:" label; the agent's progress
    // post supplies only the short activity phrase (e.g. "Triaging CVE-2024-39689").
    var v = want==='stalled' ? 'stalled \\u2014 Claude may be offline'
          : settled ? (summaryLine(t)+(raw==='failed'?' \\u2014 failed':raw==='cancelled'?' \\u2014 cancelled'
                       :raw==='notapplicable'?' \\u2014 not applicable':''))
          : (t.progress?('Working: '+t.progress):(raw==='working'?'Working\\u2026':'Queued'));
    if(txtEl&&txtEl.textContent!==v){ txtEl.textContent=v; txtEl.title=v; }
    var line=row.querySelector('.rl-st-line'), retry=row.querySelector('.rl-st-retry');
    if(want==='stalled'&&!retry&&line){ var b=document.createElement('button'); b.type='button';
      b.className='rl-st-retry'; b.setAttribute('data-tid',t.id); b.textContent='Retry'; line.appendChild(b); }
    else if(want!=='stalled'&&retry){ retry.remove(); }
    // The chevron reveals the per-action Q&A table (questions = code; answers = the agent's note,
    // one per line). Shown once the agent supplied at least one answer.
    var ans=settled?summaryAnswers(t):[];
    var sig=settled?(t.action+'|'+t.note):'';   // re-render the table only when action/note changes
    var exp=row.querySelector('.rl-task-exp'), det=row.querySelector('.rl-task-detail');
    if(ans.length){
      if(!exp&&line){ exp=document.createElement('button'); exp.type='button'; exp.className='rl-task-exp';
        exp.title='Show details'; exp.innerHTML=window.RL_ICO.chev; line.appendChild(exp); }
      if(det&&det.getAttribute('data-note')!==sig){ det.innerHTML=summaryTable(t); det.setAttribute('data-note',sig); }
    } else {
      if(exp) exp.remove();
      if(det){ det.hidden=true; det.innerHTML=''; det.removeAttribute('data-note'); }
      row.classList.remove('rl-task-expanded');
    }
    var wasExp=row.classList.contains('rl-task-expanded');
    row.className='rl-task rl-task-st-'+want+(wasExp?' rl-task-expanded':'');
  }
  function renderBar(){
    if(!bar) buildBar();
    // a dismissed/empty plan can't stay maximized — tear the overlay down (without recursing here)
    if(barMax&&!TASKS.length){ barMax=false; var _bk=document.querySelector('.rl-bar-maxbk'); if(_bk)_bk.remove();
      document.documentElement.classList.remove('rl-dmodal-open'); document.removeEventListener('keydown',_barMaxEsc);
      bar.classList.remove('rl-bar-max'); var _mb=bar.querySelector('.rl-bar-maxbtn');
      if(_mb){ _mb.innerHTML=window.RL_ICO.max; _mb.title='Maximize panel'; } }
    var m=planMode(), has=TASKS.length>0, dragging=!!dragData&&m!=='track';  // stage OR done accept drops
    bar.classList.toggle('rl-bar-show', has||dragging);
    bar.classList.toggle('rl-bar-droptarget', dragging);
    bar.classList.toggle('rl-bar-tracking', m!=='stage');
    if(!has){ barOpen=false; }
    bar.classList.toggle('rl-bar-open', barOpen&&has);
    var zones=bar.querySelector('.rl-zones'), ex=bar.querySelector('.rl-bar-exec'),
        cnt=bar.querySelector('.rl-bar-count'), subEl=bar.querySelector('.rl-bar-sub'),
        rescanEl=bar.querySelector('.rl-bar-rescan');
    if(has){
      var done=0, failed=0, cancelled=0, na=0;
      TASKS.forEach(function(t){ if(t.status==='done')done++; else if(t.status==='failed')failed++;
        else if(t.status==='cancelled')cancelled++; else if(t.status==='notapplicable')na++; });
      var settled=done+failed+cancelled+na;
      // ---- batch re-scan indicator (spinner + underlined label beside Stop). Managed in ONE
      // place and only flips hidden / rebuilds innerHTML on a real state change -- toggling
      // display:none or recreating the .rl-spin every poll restarts its CSS animation (the
      // stutter the tasks table avoids). The subtitle carries the count; full text is the title.
      // 'cancelled' is settled too: an older bridge cancelled the tracker like a task (LOCAL PATCH).
      var rs=track.rescan, rsActive=rs&&rs.status!=='done'&&rs.status!=='failed'&&rs.status!=='cancelled';
      var rsQueued=track.rescanExpected&&!rs&&(settled>=TASKS.length);  // expected but tracker not opened yet
      if(rescanEl){
        if(m==='track'&&(rsActive||rsQueued)){
          if(rescanEl.hidden||!rescanEl.firstChild){
            rescanEl.hidden=false;
            rescanEl.innerHTML='<span class="rl-spin"></span><span class="rl-rescan-lbl"></span>';
          }
          // Show the tracker's own phase message (posted via `bridge.py rescan <batch> scanning`),
          // so the indicator reads honestly per phase -- "Applying changes..." while mutations are
          // written, "Re-scanning..." only once the actual scan runs -- instead of a fixed
          // "Re-scanning" that misleads during Phase 1 (and for a batch that ends up not scanning).
          var _lbl=(rsActive&&!rsQueued)?((rs.progress)||'Re-scanning'):'Re-scan queued';
          var _lblEl=rescanEl.querySelector('.rl-rescan-lbl'); if(_lblEl&&_lblEl.textContent!==_lbl) _lblEl.textContent=_lbl;
          var _ttl=(rsActive&&!rsQueued)?'The plan\\u2019s single re-scan step':'Re-scan queued'; if(rescanEl.title!==_ttl) rescanEl.title=_ttl;
        } else if(!rescanEl.hidden){ rescanEl.hidden=true; rescanEl.innerHTML=''; rescanEl.title=''; }
      }
      ex.classList.remove('rl-bar-exec-busy','rl-bar-exec-stop');
      if(m==='stage'){
        var by={}; TASKS.forEach(function(t){ by[t.action]=(by[t.action]||0)+1; });
        var subt=['fix','find-versions','accept','triage','suppress','revert','reapply'].filter(function(a){return by[a];}).map(function(a){return by[a]+' '+(ACT_LABEL[a]||a);}).join(' \\u00b7 ');
        cnt.textContent=TASKS.length+(TASKS.length===1?' task':' tasks'); subEl.textContent=subt?('  '+subt):'';
        zones.style.display='';
        ex.innerHTML=window.RL_ICO.run+'Execute plan'; ex.disabled=!online;
        ex.title=online?'Send this plan to Claude':'Bridge offline \\u2014 connect to execute';
      } else if(m==='done'&&dragging){
        // completed plan + a drag in flight: reveal the drop zones so the next finding
        // starts a fresh plan (the drop clears this one via stageTasks/dismissPlan).
        zones.style.display='';
        cnt.textContent='Start a new plan'; subEl.textContent='  drop to begin';
        ex.innerHTML=window.RL_ICO.check+'Done'; ex.disabled=false; ex.title='Dismiss and view the updated report';
      } else {
        zones.style.display='none';
        if(m==='track'){
          if(!online){ cnt.textContent='Bridge offline'; subEl.textContent='  execution paused \\u2014 reconnect to continue'; }
          // The re-scan indicator beside Stop is the single re-scan signal -- don't repeat it in
          // the count/subtitle (that's the "Re-scanning twice" redundancy). Subtitle = task count only.
          else { cnt.textContent='Executing plan';
                 subEl.textContent='  '+settled+' / '+TASKS.length+' done'; }
          ex.innerHTML=window.RL_ICO.stopsq+'Stop'; ex.disabled=false; ex.title='Cancel the remaining tasks'; ex.classList.add('rl-bar-exec-stop');
        } else {
          cnt.textContent='Plan complete';
          var parts=[]; if(done)parts.push(done+' done'); if(failed)parts.push(failed+' failed'); if(cancelled)parts.push(cancelled+' cancelled'); if(na)parts.push(na+' n/a');
          if(rs&&rs.status==='done')parts.push('re-scanned'); else if(rs&&rs.status==='failed')parts.push('re-scan failed');
          subEl.textContent='  '+(parts.join(' \\u00b7 ')||'0 done');
          ex.innerHTML=window.RL_ICO.check+'Done'; ex.disabled=false; ex.title='Dismiss and view the updated report';
        }
      }
    } else {
      // Bar is visible on an EMPTY plan because a drag is in flight. Without this branch the
      // has=false case skips the block above, so zones/count keep their stale values from the
      // previous render -- that's the "after Done, re-drag shows 'Plan complete' and no drop
      // zones" bug. Reset to a clean, droppable staging bar.
      zones.style.display='';
      cnt.textContent='New plan'; subEl.textContent='  drop a finding to stage';
      ex.classList.remove('rl-bar-exec-stop','rl-bar-exec-busy');
      ex.innerHTML=window.RL_ICO.run+'Execute plan'; ex.disabled=true; ex.title='Drop a finding to begin';
      if(rescanEl&&!rescanEl.hidden){ rescanEl.hidden=true; rescanEl.innerHTML=''; rescanEl.title=''; }
    }
    if(barOpen&&has){
      var listEl=bar.querySelector('.rl-bar-list');
      var sig=m+'|'+TASKS.map(function(t){return t.id+(t.rescan?'R':'');}).join(',');
      if(listEl._sig===sig){
        // same rows + mode -> update status cells in place so the spinner animation is
        // never recreated (rebuilding innerHTML each poll made it restart twice a second).
        if(m!=='stage') TASKS.forEach(function(t){
          var row=listEl.querySelector('.rl-task[data-tid="'+t.id+'"]'); if(row) updateRowStatus(row,t);
        });
      } else {
        listEl._sig=sig;
        var rows=TASKS.map(function(t){
          var right=(m==='stage')
            ? '<span class="rl-col-rm"><button type="button" class="rl-task-rm" data-id="'+t.id+'" title="Remove">\\u00d7</button></span>'
            // detail panel lives INSIDE the status column so expanding grows the column, not the row
            : '<span class="rl-col-status"><span class="rl-st-line">'+statusChip(t)+'<span class="rl-st-txt"></span></span>'+
              '<div class="rl-task-detail" hidden></div></span>';
          return '<div class="rl-task" data-tid="'+t.id+'">'+
            '<span class="rl-col-act rl-task-act rl-task-'+t.action+'">'+(TASK_ICON[t.action]||'')+' '+(ACT_LABEL[t.action]||t.action)+'</span>'+
            '<span class="rl-col-type"><span class="rl-task-type rl-tt-'+esc(t.kind||'cve')+'">'+esc(t.kind||'cve')+'</span></span>'+
            '<span class="rl-col-id rl-task-id">'+findingHTML(t)+'</span>'+right+'</div>';
        }).join('');
        var last=(m==='stage')?'<button type="button" class="rl-bar-clear">Clear all</button>':'<span class="rl-col-status">Status</span>';
        // panel window-controls, top-right of the header. The minimize button is always in the DOM but
        // CSS-shown when the panel is open (docked) OR maximized (the header isn't rebuilt on a barMax
        // toggle, so don't gate it in JS). Minimize drops all the way to the docked bar with the list
        // collapsed (only the bar strip shows).
        var minBtn='<button type="button" class="rl-bar-minbtn" title="Minimize to bar" aria-label="Minimize to bar">'+window.RL_ICO.min+'</button>';
        var maxBtn='<button type="button" class="rl-bar-maxbtn" title="'+(barMax?'Restore panel':'Maximize panel')+
          '" aria-label="Maximize panel">'+(barMax?window.RL_ICO.maxoff:window.RL_ICO.max)+'</button>';
        // expand/collapse-all button: only meaningful once rows carry Q&A panels (not in stage mode);
        // CSS shows it only in the maximized view.
        var expBtn=(m!=='stage')?'<button type="button" class="rl-bar-expall" title="Expand or collapse all rows">Expand all</button>':'';
        listEl.innerHTML='<div class="rl-bar-listhd"><span class="rl-col-act">Action</span><span class="rl-col-type">Type</span>'+
          '<span class="rl-col-id">Finding</span>'+last+expBtn+minBtn+maxBtn+'</div>'+rows;
        if(m!=='stage') TASKS.forEach(function(t){ var row=listEl.querySelector('.rl-task[data-tid="'+t.id+'"]'); if(row) updateRowStatus(row,t); });
      }
    } else if(bar.querySelector('.rl-bar-list')){ bar.querySelector('.rl-bar-list')._sig=''; }
    setBarH();
  }
  function startTrack(){ if(trackPoll)return; trackPoll=setInterval(pollTrack,1500); pollTrack(); }
  function stopTrack(){ if(trackPoll){clearInterval(trackPoll);trackPoll=null;} }
  function pollTrack(){
    if(!track.batch||!track.executing){ stopTrack(); return; }
    fetch(BASE+'/actions?batch='+encodeURIComponent(track.batch),{cache:'no-store',headers:window.RL_HDR(false)})
      .then(function(r){return r.ok?r.json():Promise.reject();})
      .then(function(d){
        // The bridge keeps no record of this batch (its action log was replaced by a newer scan):
        // nothing is left to run or wait for, so the plan is over. Tracking only starts once every
        // task was accepted, so a live batch is never empty here (LOCAL PATCH).
        if(!(d.actions||[]).length){
          track.executing=false; track.rescanExpected=false; stopTrack(); saveTasks(); renderBar(); return;
        }
        var byId={}, rescan=null;
        // the synthetic 'rescan' record is the batch-level re-scan, tracked separately from rows
        (d.actions||[]).forEach(function(a){ if(a.action==='rescan'){rescan=a;} else {byId[a.id]=a;} });
        var was=track.rescan, moved=false;
        track.rescan = rescan ? {status:rescan.status, progress:rescan.progress||'', note:rescan.note||''} : null;
        if((was?was.status+'|'+was.progress:'')!==(track.rescan?track.rescan.status+'|'+track.rescan.progress:'')) moved=true;
        var settled=0;
        TASKS.forEach(function(t){
          var a=t.actionId?byId[t.actionId]:null; if(!a)return;
          var oldS=t.status, oldP=t.progress;
          t.progress=a.progress||'';
          if(a.status==='done'||a.status==='answered'||a.status==='dismissed'){ t.status='done'; t.note=a.note||''; }
          else if(a.status==='not_applicable'){ t.status='notapplicable'; t.note=a.note||''; }
          else if(a.status==='failed'){ t.status='failed'; t.note=a.note||''; }
          else if(a.status==='cancelled'){ t.status='cancelled'; t.note=a.note||'cancelled'; }
          else { t.status=a.progress?'working':'queued'; }
          if(t.status!==oldS||t.progress!==oldP){ t.tChange=Date.now(); moved=true; }  // last movement -> stall timer
          if(t.status==='done'||t.status==='failed'||t.status==='cancelled'||t.status==='notapplicable') settled++;
        });
        // The batch's single deferred re-scan runs after the rows; the plan isn't done until it
        // settles too. If a re-scan is expected (suppress/fix staged) but its tracker hasn't
        // appeared yet, keep waiting — don't prematurely mark the batch complete.
        if(moved) track.tMove=Date.now();
        var rowsDone=!TASKS.length||settled>=TASKS.length;
        var rescanPending=track.rescan&&track.rescan.status!=='done'&&track.rescan.status!=='failed'&&track.rescan.status!=='cancelled';
        var awaitingRescan=track.rescanExpected&&!track.rescan;
        if(rowsDone&&!rescanPending&&!awaitingRescan){ track.executing=false; stopTrack(); }
        saveTasks(); renderBar();
      }).catch(function(){});
  }
  function stopPlan(){
    if(planMode()!=='track')return;
    fetch(BASE+'/control',{method:'POST',headers:window.RL_HDR(true),
      body:JSON.stringify({batch:track.batch,op:'cancel'})})
      .then(function(r){return r.ok?r.json():Promise.reject();})
      .then(function(){ toast('Stopping \\u2014 cancelling remaining tasks','ok'); pollTrack(); })
      .catch(function(){ toast('Could not reach the bridge to stop','err'); });
  }
  function retryTask(id){
    if(!online)return; var t=null; TASKS.forEach(function(x){ if(x.id===id)t=x; }); if(!t)return;
    t.status='queued'; t.progress=''; t.note=''; t.tChange=Date.now(); track.tMove=Date.now(); track.executing=true;
    fetch(BASE+'/action',{method:'POST',headers:window.RL_HDR(true),
      body:JSON.stringify({action:t.action,kind:t.kind,target:t.target,purl:t.purl,
                           manifest:t.manifest,label:t.label,to:t.to||'',reverted:t.reverted||'',
                           note:t.profilePath||t.note||'',rescan:!!t.rescan,retriage:!!t.retriage,batch:track.batch})})
      .then(function(r){return r.ok?r.json():Promise.reject();})
      .then(function(j){ t.actionId=j.id; saveTasks(); startTrack(); renderBar(); toast('Re-queued','ok'); })
      .catch(function(){ toast('Bridge error \\u2014 retry failed','err'); });
  }
  function executePlan(){
    if(!online||planMode()!=='stage'||!TASKS.length)return;
    var batch='b'+(Date.now()).toString(36);
    TASKS.forEach(function(t){ t.status='queued'; t.progress=''; t.actionId=''; t.note=''; t.tChange=Date.now(); });
    // suppress/fix/upgrade touch scan inputs -> a batch-level re-scan is coming. Flag it so the bar
    // keeps tracking (and shows the indicator) even if the orchestrator opens the rescan
    // tracker slightly after the last row resolves -- no ordering race.
    // a downgrade (suppress), a fix, or an upgrade re-scans; so does reverting a downgrade (it
    // removes the override) and a profile reapply whose save changed scanner overrides. A reapply
    // whose save changed the threat model re-runs triage (no scanner) — also a tracked long op, so
    // the bar waits on the same tracker record until the re-triage + regenerate settle.
    var rescanExpected=TASKS.some(function(t){
      return t.action==='suppress'||t.action==='fix'||t.action==='upgrade'||(t.action==='revert'&&t.reverted==='suppress')||(t.action==='reapply'&&(t.rescan||t.retriage));
    });
    track={batch:batch,executing:true,rescanExpected:rescanExpected}; barOpen=true; saveTasks(); renderBar();
    Promise.all(TASKS.map(function(t){
      return fetch(BASE+'/action',{method:'POST',headers:window.RL_HDR(true),
        body:JSON.stringify({action:t.action,kind:t.kind,target:t.target,purl:t.purl,
                             manifest:t.manifest,label:t.label,to:t.to||'',reverted:t.reverted||'',
                             note:t.profilePath||t.note||'',rescan:!!t.rescan,retriage:!!t.retriage,batch:batch})})
        .then(function(r){return r.ok?r.json():Promise.reject();})
        .then(function(j){ t.actionId=j.id; });
    })).then(function(){
      saveTasks(); startTrack();
      toast('Plan sent \\u2014 tracking '+TASKS.length+' task'+(TASKS.length===1?'':'s'),'ok');
    }).catch(function(){
      // Promise.all rejects on the FIRST failed POST, but the others may have already enqueued. Cancel
      // the whole batch (same op as Stop) so the drainer doesn't execute a partial plan the UI has just
      // reset -- best-effort, then clear the bar.
      fetch(BASE+'/control',{method:'POST',headers:window.RL_HDR(true),
        body:JSON.stringify({batch:batch,op:'cancel'})}).catch(function(){});
      track={batch:'',executing:false}; TASKS.forEach(function(t){ t.status=''; t.actionId=''; });
      saveTasks(); renderBar(); toast('Bridge error \\u2014 plan not sent','err'); });
  }
  // drag source: the package card's left "drag zone" (links column excluded)
  document.addEventListener('dragstart',function(e){
    var hd=e.target.closest('.pkg-drag-surface'); if(!hd)return;
    var card=hd.closest('.pkg-card'); if(!card)return;
    dragData={purl:card.getAttribute('data-purl')||'',manifest:card.getAttribute('data-manifest')||'',
              label:shortP(card.getAttribute('data-purl')||''),
              act:card.getAttribute('data-rl-act')||'',                  // provenance level (gates fix/upgrade)
              upgrade:card.getAttribute('data-rl-upgrade')||'',          // selected (or first approved) version
              upgradeDanger:card.getAttribute('data-rl-upgrade-danger')==='1'};  // malware/tampering on target
    // Explicit drag image -- a mini-header (icon + purl + status badge). The browser renders the drag
    // image at ~50% alpha, so it must be a VIVID colour to stay solid-looking (a dark box vanishes);
    // hence the accent background with white content rather than the card's own dark surface.
    var head=card.querySelector('.pkg-vhead h3')||card.querySelector('h3');
    var hIco=head&&head.querySelector('.rl-ico');
    var stm=(card.className.match(/pkg-card-(reject|warn|pass)/)||[])[1];
    var stl={reject:'REJECTED',warn:'WARNING',pass:'APPROVED'}[stm]||'';
    var ghost=document.createElement('div'); ghost.className='rl-drag-ghost';
    ghost.innerHTML=(hIco?hIco.outerHTML:(window.RL_ICO.package||''))
      +'<span class="rl-dg-name">'+esc((dragData.purl||'').split('?')[0]||dragData.label)+'</span>'   // purl, no ?artifact qualifier
      +(stl?'<span class="rl-dg-badge">'+stl+'</span>':'');
    document.body.appendChild(ghost);
    try{ e.dataTransfer.setData('text/plain',dragData.purl); e.dataTransfer.effectAllowed='copy';
         e.dataTransfer.setDragImage(ghost,18,16); }catch(x){}
    // Defer the source dim + drop-zone reveal a tick (and clean up the ghost element).
    setTimeout(function(){ ghost.remove(); card.classList.add('rl-dragging'); renderBar(); },0);
  });
  document.addEventListener('dragend',function(){
    dragData=null;
    var c=document.querySelector('.pkg-card.rl-dragging'); if(c)c.classList.remove('rl-dragging');
    renderBar();
  });
  renderBar();
  if(track.executing) startTrack();  // resume tracking a plan that was mid-flight on reload
  // ================= end plan bar =================
  document.addEventListener('click',function(e){
    var k=e.target.closest('.rl-kebab');
    if(k){ e.preventDefault(); e.stopPropagation();
      if(menu&&menu._owner===k){closeMenu();} else {openMenu(k);} return; }
    if(menu&&!e.target.closest('.rl-menu')){closeMenu();}
  },true);
  window.addEventListener('resize',closeMenu);
  window.addEventListener('scroll',closeMenu,true);
  document.addEventListener('keydown',function(e){if(e.key==='Escape'){closeMenu(); if(Object.keys(chats).some(function(t){return chats[t].centered;}))uncenterAll();}});

  // --- version switcher: a rich dropdown that swaps the WHOLE card to the selected version's panel
  // (head + body), as if that version had been scanned. Current = the live interactive card;
  // alternates are read-only previews. Selecting a version also points the version kebab at it.
  function vselClose(){ Array.prototype.forEach.call(document.querySelectorAll('.pkg-vsel-menu'),function(m){m.hidden=true;}); }
  function vselPick(opt){
    var sel=opt.closest('.pkg-vsel'), card=opt.closest('.pkg-card'), ver=opt.getAttribute('data-ver');
    if(!sel||!card)return;
    Array.prototype.forEach.call(card.querySelectorAll('.pkg-vhead,.pkg-vbody'),function(el){
      el.hidden = el.getAttribute('data-ver')!==ver; });
    // swap the right-side "behind latest" status pill to the selected version's
    Array.prototype.forEach.call(card.querySelectorAll('.pkg-vstatus'),function(s){
      s.hidden = s.getAttribute('data-ver')!==ver; });
    Array.prototype.forEach.call(sel.querySelectorAll('.pkg-vsel-opt'),function(o){o.classList.toggle('is-active',o===opt);});
    var isCur=opt.getAttribute('data-cur')==='1', danger=opt.getAttribute('data-danger')==='1';
    var curVer=sel.getAttribute('data-cur')||'', role=(opt.querySelector('.vo-role')||{}).innerHTML||'';
    // trigger shows the switch the user is making: current -> picked (or just current when on current)
    var cur=sel.querySelector('.pkg-vsel-cur');
    if(cur){
      var verHtml = isCur ? ('<span class="vo-ver">'+esc(ver)+'</span>')
        : ('<span class="vo-ver">'+esc(curVer)+'</span><span class="vo-arrow">\\u2192</span><span class="vo-ver">'+esc(ver)+'</span>');
      cur.innerHTML='<span class="vo-role">'+role+'</span>'+verHtml;
    }
    // recolor the whole card to the selected version's status (reject/warn/pass)
    var st=opt.getAttribute('data-status');
    if(st) card.className=card.className.replace(/pkg-card-(reject|warn|pass)/,'pkg-card-'+st);
    // wrench appears for a pending switch (non-current) -> click to apply (upgrade to) this version
    var wr=card.querySelector('.pkg-vapply');
    if(wr){ wr.hidden=isCur; wr.setAttribute('data-ver',isCur?'':ver); wr.setAttribute('data-danger',(!isCur&&danger)?'1':''); }
    // drag-to-Upgrade respects the selected version (even if not approved); current -> default approved
    card.setAttribute('data-rl-upgrade', isCur?(card.getAttribute('data-rl-upgrade-default')||''):ver);
    card.setAttribute('data-rl-upgrade-danger', (!isCur&&danger)?'1':'');
    // point "Full report" at the selected version's report (hide it if that version has none)
    var fr=card.querySelector('.pkg-fullreport'), ru=opt.getAttribute('data-report-url')||'';
    if(fr){ if(ru){ fr.href=ru; fr.hidden=false; } else { fr.removeAttribute('href'); fr.hidden=true; } }
    var keb=card.querySelector('.pkg-version-kebab');
    if(keb){ keb.setAttribute('data-rl-target', isCur?'':ver); keb.classList.toggle('is-idle',isCur);
             var nm=sel.getAttribute('data-name')||''; keb.setAttribute('data-rl-label', nm+(isCur?'':(' '+ver))); }
    // Record the selection on the Deck model so it survives the card being unmounted + remounted while
    // virtualized (the model, not the DOM, is the source of truth for status/upgrade the filter reads).
    if(window.RL_DECK && window.RL_DECK.noteVsel)
      window.RL_DECK.noteVsel(card, isCur?null:ver, st||'', card.getAttribute('data-rl-upgrade')||'', (!isCur&&danger));
  }
  // Replay a stored version selection on a freshly mounted card (called by the virtualizer after mount).
  window.RL_vselApply=function(card, ver){ if(!card||!ver)return;
    var sel=card.querySelector('.pkg-vsel'); if(!sel)return;
    var opts=sel.querySelectorAll('.pkg-vsel-opt'), i;
    for(i=0;i<opts.length;i++){ if(opts[i].getAttribute('data-ver')===ver){ vselPick(opts[i]); return; } }
  };
  // Nicer-than-confirm() danger modal (reuses the .rl-amodal styling). Calls onOk() if confirmed.
  function dangerModal(ver, onOk){
    var bk=document.createElement('div'); bk.className='rl-amodal-bk';
    bk.innerHTML='<div class="rl-amodal rl-amodal-danger" role="alertdialog" aria-modal="true">'
      +'<div class="rl-amodal-h"><span class="rl-amodal-hico">'+(window.RL_ICO.err_circle||'')+'</span>'
      +'<span>Upgrade to a flagged version?</span></div>'
      +'<div class="rl-amodal-b"><div class="rl-amodal-note"><strong>'+esc(ver)+'</strong> is flagged for '
      +'<strong>malware or tampering</strong> \\u2014 the scanner rejected this version for supply-chain risk. '
      +'Upgrading will stage it anyway.</div></div>'
      +'<div class="rl-amodal-f"><button type="button" class="rl-amodal-cancel">Cancel</button>'
      +'<button type="button" class="rl-amodal-danger-btn">Upgrade anyway</button></div></div>';
    document.body.appendChild(bk);
    function close(){ bk.remove(); document.removeEventListener('keydown',onKey); }
    function onKey(e){ if(e.key==='Escape') close(); }
    bk.querySelector('.rl-amodal-cancel').addEventListener('click',close);
    bk.querySelector('.rl-amodal-danger-btn').addEventListener('click',function(){ close(); onOk(); });
    bk.addEventListener('click',function(e){ if(e.target===bk) close(); });
    document.addEventListener('keydown',onKey);
    setTimeout(function(){ var b=bk.querySelector('.rl-amodal-cancel'); if(b)b.focus(); },0);
  }
  // Reachability evidence browser: a wide modal showing the verdict path strip + the source
  // snippet at each call site. The content rides in an inert <template> beside the trigger.
  // show exactly one call-site card (by index) and sync the dropdown to it
  function reachShow(modal, idx){
    idx=String(idx);
    Array.prototype.forEach.call(modal.querySelectorAll('.reach-card'),function(c){
      c.hidden = c.getAttribute('data-idx')!==idx; });
    var sel=modal.querySelector('.reach-site-sel'); if(sel&&sel.value!==idx) sel.value=idx;
  }
  function reachModal(html, focusSite, title, evid){
    var bk=document.createElement('div'); bk.className='rl-amodal-bk';
    bk.innerHTML='<div class="rl-amodal rl-amodal-wide rl-reach-modal" role="dialog" aria-modal="true">'
      +'<div class="rl-amodal-h"><span>'+(title||'Reachability evidence')+'</span>'
      +'<button type="button" class="rl-reach-x" aria-label="Close">'+(window.RL_ICO.close||'\\u00d7')+'</button></div>'
      +'<div class="rl-amodal-b rl-reach-body"></div></div>';
    bk.querySelector('.rl-reach-body').innerHTML=html;
    document.body.appendChild(bk);
    var modal=bk.querySelector('.rl-reach-modal');
    if(evid) modal.setAttribute('data-evid', evid);   // lets the codefix chat reopen this same evidence
    // Rehydrate any previously generated AI fix into its card (the modal is a fresh clone of a static
    // template, so the answer lives in localStorage, not the DOM). Repaint every fix-capable card,
    // not just the visible one, so switching call sites still shows each site's stored fix.
    Array.prototype.forEach.call(modal.querySelectorAll('.reach-card[data-cve]'),function(card){
      if(!card.querySelector('.reach-fix-status'))return;   // not a fix-capable card
      var saved=getCodefix(card.getAttribute('data-cve'),card.getAttribute('data-site'));
      if(saved) reachFixRestore(card, saved);
    });
    // one card at a time; the dropdown switches which call site is shown
    var sel=modal.querySelector('.reach-site-sel');
    if(sel) sel.addEventListener('change',function(){ reachShow(modal,this.value); });
    var idx=0;   // default: first site; a clicked chip focuses its own site
    if(focusSite) Array.prototype.forEach.call(modal.querySelectorAll('.reach-card'),function(c){
      if(c.getAttribute('data-site')===focusSite) idx=c.getAttribute('data-idx'); });
    reachShow(modal,idx);
    function close(){ bk.remove(); document.removeEventListener('keydown',onKey); }
    function onKey(e){ if(e.key==='Escape') close(); }
    bk.querySelector('.rl-reach-x').addEventListener('click',close);
    bk.addEventListener('click',function(e){ if(e.target===bk) close(); });
    document.addEventListener('keydown',onKey);
  }
  // open the evidence modal from "View evidence" OR a clicked call-site chip; copy call-site paths.
  // the payload <template> is found by id (data-evid) so this works in any container (reachability
  // CVE rows AND malware investigation callouts).
  function reachOpenFrom(el, focusSite){
    var evid=el.getAttribute('data-evid')||'';
    var tpl=document.getElementById(evid);
    if(tpl) reachModal(tpl.innerHTML, focusSite, tpl.getAttribute('data-title'), evid);
  }
  document.addEventListener('click',function(e){
    var cp=e.target.closest('.reach-copy');
    if(cp){ e.preventDefault(); e.stopPropagation();   // don't also toggle the <details> summary
      window.RL_clip(cp.getAttribute('data-copy')||''); return; }
    var hc=e.target.closest('.inv-hash-copy');         // copy an infected file's SHA256
    if(hc){ e.preventDefault(); e.stopPropagation();
      window.RL_clip(hc.getAttribute('data-copy')||'', function(){toast('Hash copied','ok');}); return; }
    var ftg=e.target.closest('.reach-flow-toggle');    // collapse/expand the embedded taint dataflow
    if(ftg){ e.preventDefault(); var fl=ftg.closest('.reach-flow'); if(fl){
      var open=fl.getAttribute('data-open')==='1'; fl.setAttribute('data-open',open?'0':'1');
      ftg.setAttribute('aria-expanded',open?'false':'true'); } return; }
    var rj=e.target.closest('.rl-reach-jump');   // codefix chat header -> reopen this CVE's evidence
    if(rj){ e.preventDefault(); reachOpenFrom(rj, rj.getAttribute('data-site')); return; }
    var b=e.target.closest('.cvd-evid-btn'); if(b){ reachOpenFrom(b); return; }  // "View evidence"
    var sp=e.target.closest('.cvd-site-link');         // a clicked call-site chip -> focus that site
    if(sp){ reachOpenFrom(sp, sp.getAttribute('data-site')); return; }
    var kb=e.target.closest('.reach-kebab');           // header actions kebab -> toggle its menu
    if(kb){ e.preventDefault(); e.stopPropagation(); var mn=kb.parentNode.querySelector('.reach-kebab-menu');
      var willOpen=mn&&mn.hidden;
      Array.prototype.forEach.call(document.querySelectorAll('.reach-kebab-menu'),function(m){m.hidden=true;});
      if(mn) mn.hidden=!willOpen; return; }
    var ki=e.target.closest('.reach-kebab-item');      // a kebab action
    if(ki){ e.preventDefault(); var card=ki.closest('.reach-card'), act=ki.getAttribute('data-kact');
      var mn2=ki.closest('.reach-kebab-menu'); if(mn2) mn2.hidden=true;
      if(act==='copy-path'){ window.RL_clip(ki.getAttribute('data-copy')||'', function(){toast('Path copied','ok');}); }
      else if(act==='fix'){ reachFixStart(card); }
      else if(act==='regen'){ openCodefixChat(card); }
      else if(act==='apply'){ reachFixApply(card); }
      else if(act==='copy-fix'){ window.RL_clip((card&&card.getAttribute('data-fixcode'))||'', function(){toast('Fixed code copied','ok');}); }
      return; }
    var ft=e.target.closest('[data-fix-view]');        // Original / Fixed pill toggle
    if(ft){ e.preventDefault(); reachFixSet(ft.closest('.reach-card'), ft.getAttribute('data-fix-view')); return; }
    var nt=e.target.closest('.reach-fix-note-toggle'); // chevron: minimize/expand the AI response
    if(nt){ e.preventDefault(); var nb=nt.closest('.reach-fix-note');
      if(nb){ var col=nb.classList.toggle('collapsed'); nt.setAttribute('aria-expanded', col?'false':'true'); } return; }
    // click anywhere else closes any open kebab menu
    if(!e.target.closest('.reach-kebab-wrap'))
      Array.prototype.forEach.call(document.querySelectorAll('.reach-kebab-menu:not([hidden])'),function(m){m.hidden=true;});
  });
  // AI code-hardening: POST a `codefix` action for this call site, poll the queue for the answer,
  // then reveal an Original/Fixed toggle. Copy-only -- the AI never edits files; the user copies.
  function reachFixEsc(s){ return String(s==null?'':s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;'); }
  function reachFixParse(md){  // -> {code, expl}: first fenced block is the fix; text before it is the note
    md=String(md||''); var m=md.match(/```[a-zA-Z0-9_+-]*\\n([\\s\\S]*?)```/);
    if(m) return {code:m[1].replace(/\\n$/,''), expl:md.slice(0,m.index).trim()};
    return {code:'', expl:md.trim()};   // no fence -> advisory (no code fix); render the prose only
  }
  function reachFixSet(card, view){ if(!card)return; var fixed=(view==='fixed');
    var orig=card.querySelector('.reach-fix-orig'), panel=card.querySelector('.reach-fix-panel');
    if(orig) orig.style.display=fixed?'none':'';
    if(panel) panel.hidden=!fixed;
    // The AI-response bar explains the FIX, so bind it to the Fixed tab -- on the Original tab (your
    // untouched source) it's just noise. Only when a code fix exists ('data-fixnote'); an advisory /
    // error has no toggle and its prose stays always visible (it's the whole message).
    var note=card.querySelector('.reach-fix-note');
    if(note && card.getAttribute('data-fixnote')==='1') note.hidden=!fixed;
    var seg=card.querySelector('.reach-fix-toggle .age-seg'); if(seg) seg.setAttribute('data-active', fixed?'1':'0');
    Array.prototype.forEach.call(card.querySelectorAll('.reach-fix-toggle .age-seg-btn'),function(t){
      t.classList.toggle('active', t.getAttribute('data-fix-view')===view); }); }
  function reachFixStart(card){
    if(!online){ toast('Connect the report bridge to use AI fix','err'); return; }
    if(!card)return;
    var cve=card.getAttribute('data-cve')||'', site=card.getAttribute('data-site')||'', purl=card.getAttribute('data-purl')||'';
    var st=card.querySelector('.reach-fix-status'), fixItem=card.querySelector('.reach-kfix');
    if(fixItem) fixItem.hidden=true;      // consumed while working (restored on failure)
    if(st){ st.hidden=false; st.className='reach-fix-status'; st.textContent='Generating a hardened version\\u2026'; }
    // Carry a deterministic thread so this answer seeds the iterate chat (opened from the same site).
    fetch(BASE+'/action',{method:'POST',headers:window.RL_HDR(true),
      body:JSON.stringify({action:'codefix',kind:'codefix',target:cve,purl:purl,
        manifest:card.getAttribute('data-manifest')||'',label:card.getAttribute('data-label')||'',note:site,
        thread:codefixThread(cve,site,purl)})})
      .then(function(r){return r.json().then(function(j){return {ok:r.ok,j:j};});})
      .then(function(res){ if(!res.ok||!res.j||!res.j.id) throw ((res.j&&res.j.error)||'could not queue');
        reachFixPoll(card, res.j.id); })
      .catch(function(e){ if(st){ st.className='reach-fix-status err'; st.textContent='Could not start: '+(typeof e==='string'?e:'bridge offline?'); }
        if(fixItem) fixItem.hidden=false; });
  }
  function reachFixPoll(card, id){ var tries=0, last='';
    // The give-up clock counts SILENT polls only: each fresh progress line posted by whatever
    // processes the action (bridge.py `progress`) resets it, so a fix that is visibly working
    // is never falsely declared timed out; five quiet minutes still give up. A processor that
    // never posts progress keeps the original fixed five-minute timeout.
    var iv=setInterval(function(){
      if(!document.body.contains(card)){ clearInterval(iv); return; }   // modal closed -> stop
      var st=card.querySelector('.reach-fix-status'), fixItem=card.querySelector('.reach-kfix');
      if(++tries>200){ clearInterval(iv); if(st){st.className='reach-fix-status err';st.textContent='Timed out waiting for the fix.';} if(fixItem)fixItem.hidden=false; return; }
      fetch(BASE+'/actions',{cache:'no-store',headers:window.RL_HDR(false)})
        .then(function(r){return r.ok?r.json():Promise.reject();})
        .then(function(j){ var a=(j.actions||[]).filter(function(x){return x.id===id;})[0]; if(!a)return;
          if(a.status==='pending'){ if(a.progress&&a.progress!==last&&st){ last=a.progress; st.textContent=a.progress; tries=0; } return; }
          clearInterval(iv);
          // Success is an answer (bridge.py answer -> status 'answered', carries a.answer); a plain
          // resolve 'done' with a note also renders. Only a real failure shows "Fix failed".
          if(a.answer){ reachFixRender(card, a.answer); }
          else if(a.status==='done'){ reachFixRender(card, a.note||''); }
          else { if(st){ st.className='reach-fix-status err'; st.textContent='Fix failed'+(a.note?(': '+a.note):'.'); } if(fixItem)fixItem.hidden=false; }
        }).catch(function(){});
    },1500);
  }
  function reachFixReset(card){
    var kfix=card.querySelector('.reach-kfix'); if(kfix) kfix.hidden=false;
    ['.reach-kregen','.reach-kcopyfix','.reach-kapply','.reach-fix-toggle','.reach-fix-note','.reach-fix-status'].forEach(function(s){
      var el=card.querySelector(s); if(el) el.hidden=true; });
    var st=card.querySelector('.reach-fix-status'); if(st){ st.className='reach-fix-status'; st.textContent=''; }
    var expl=card.querySelector('.reach-fix-expl'); if(expl) expl.innerHTML='';
    var fixed=card.querySelector('.reach-fix-fixed'); if(fixed) fixed.innerHTML='';
    card.removeAttribute('data-fixcode'); card.removeAttribute('data-fixnote');
    reachFixSet(card, 'orig');
  }
  function reachFixRestore(card, md){
    var cve=card.getAttribute('data-cve')||'', site=card.getAttribute('data-site')||'', purl=card.getAttribute('data-purl')||'';
    reachFixRender(card, md);
    if(!online) return;
    fetch(BASE+'/thread?id='+encodeURIComponent(codefixThread(cve,site,purl)),{cache:'no-store',headers:window.RL_HDR(false)})
      .then(function(r){return r.ok?r.json():Promise.reject();})
      .then(function(d){ if(d.deleted) return;
        var live=(d.messages||[]).some(function(m){ return !!(m&&m.answer); });
        if(live) return;
        dropCodefix(cve,site); setApplied(cve,site,''); reachFixReset(card); })
      .catch(function(){});
  }
  function reachFixRender(card, md){
    var ex=reachFixParse(md), st=card.querySelector('.reach-fix-status');
    if(!ex.code && !ex.expl){ if(st){st.className='reach-fix-status err';st.textContent='The assistant returned no answer.';}
      var fi=card.querySelector('.reach-kfix'); if(fi)fi.hidden=false; return; }
    // Persist the answer so it survives a modal close/reopen and a reload (idempotent on rehydrate).
    saveCodefix(card.getAttribute('data-cve'), card.getAttribute('data-site'), md);
    // Once a fix exists, "Fix with AI" (one-shot) is superseded by "Regenerate" (iterate chat) --
    // show exactly one generate action, not both.
    var kfix=card.querySelector('.reach-kfix'); if(kfix) kfix.hidden=true;
    var regen=card.querySelector('.reach-kregen'); if(regen) regen.hidden=false;
    if(st) st.hidden=true;
    // The explanation renders as Markdown in the collapsible AI-response bar (same as the chat bubble
    // prose). The fixed code, though, is rendered in the card's OWN source style -- the same
    // .reach-code gutter as the Original tab -- so Original/Fixed are a clean A/B in one visual
    // language (the chat's themed codeBlock would look out of place beside the real source).
    var expl=card.querySelector('.reach-fix-expl'), note=card.querySelector('.reach-fix-note');
    if(expl) expl.innerHTML=(window.rlMdToHtml? window.rlMdToHtml(ex.expl||'') : reachFixEsc(ex.expl||''));
    if(note && ex.expl){ note.hidden=false; note.classList.remove('collapsed'); }  // shown, expanded
    if(ex.code){
      var code=reachFixPad(ex.code, reachOrigLines(card));
      var anchored=reachFixAnchored(card, code), base=anchored?reachOrigStart(card):1;
      var rows=code.split('\\n').map(function(l,i){
        return '<div class="reach-ln"><span class="reach-gut">'+(base+i)+'</span>'
             +'<code class="reach-src">'+(reachFixEsc(l)||'&nbsp;')+'</code></div>'; }).join('');
      var fixed=card.querySelector('.reach-fix-fixed'); if(fixed) fixed.innerHTML=rows;
      card.setAttribute('data-fixcode', code);
      // With a fix present the explanation belongs to the Fixed tab only (reachFixSet honours this);
      // set the flag only when there's actually prose to show, so an empty bar never appears.
      card.setAttribute('data-fixnote', ex.expl?'1':'0');
      var tabs=card.querySelector('.reach-fix-toggle'); if(tabs) tabs.hidden=false;
      var copyItem=card.querySelector('.reach-kcopyfix'); if(copyItem) copyItem.hidden=false;  // Copy fixed code
      var applyItem=card.querySelector('.reach-kapply'); if(applyItem) applyItem.hidden=!anchored;
      reachFixSet(card, 'fixed');
      var acve=card.getAttribute('data-cve'), asite=card.getAttribute('data-site'), state=getApplied(acve,asite);
      if(!anchored && state){ setApplied(acve,asite,''); state=''; }
      if(state==='done') reachApplied(card);
      else if(state==='refused'){ if(applyItem) applyItem.hidden=true; }
      else if(state.indexOf('pending:')===0){ if(applyItem) applyItem.hidden=true; reachApplyResume(card, state.slice(8)); }
    }
    // advisory / no code fix -> only the AI-response bar; the original snippet stays visible, no
    // pill (there's nothing to switch to).
  }
  function reachOrigLines(card){ return Array.prototype.map.call(card.querySelectorAll('.reach-fix-orig .reach-src'),function(c){ var t=c.textContent; return t==='\\u00a0'?'':t; }); }
  function reachOrigStart(card){ var g=card.querySelector('.reach-fix-orig .reach-gut'); return g?(parseInt(g.textContent,10)||1):1; }
  function reachFixPad(code, orig){ var l=String(code||'').split('\\n'), lead=0, trail=0, i;
    while(lead<orig.length&&orig[lead]==='') lead++;
    while(trail<orig.length-lead&&orig[orig.length-1-trail]==='') trail++;
    var body=l.slice(); while(body.length&&body[0]==='') body.shift(); while(body.length&&body[body.length-1]==='') body.pop();
    if(!body.length) return l.join('\\n');
    for(i=0;i<lead;i++) body.unshift(''); for(i=0;i<trail;i++) body.push('');
    return body.join('\\n'); }
  function reachTrimBlank(l){ var a=0, b=l.length; while(a<b&&l[a]==='') a++; while(b>a&&l[b-1]==='') b--; return l.slice(a,b); }
  function reachFixAnchored(card, code){ var o=reachTrimBlank(reachOrigLines(card)), l=reachTrimBlank(String(code||'').split('\\n'));
    return o.length>0 && l.length>0 && l[0]===o[0] && l[l.length-1]===o[o.length-1]; }
  function reachSiteFile(card){ return String(card.getAttribute('data-site')||'').replace(/:\\d+$/,''); }
  function reachApplied(card){ var st=card.querySelector('.reach-fix-status');
    if(st){ st.hidden=false; st.className='reach-fix-status ok'; st.innerHTML=((window.RL_ICO&&window.RL_ICO.resolved)||'')+'Applied to '+reachFixEsc(reachSiteFile(card)); }
    var ap=card.querySelector('.reach-kapply'); if(ap) ap.hidden=true; }
  function reachFixApply(card){
    if(!online){ toast('Connect the report bridge to apply the fix','err'); return; }
    if(!card)return;
    var cve=card.getAttribute('data-cve')||'', site=card.getAttribute('data-site')||'', purl=card.getAttribute('data-purl')||'';
    var st=card.querySelector('.reach-fix-status'), ap=card.querySelector('.reach-kapply');
    if(ap) ap.hidden=true;
    if(st){ st.hidden=false; st.className='reach-fix-status'; st.textContent='Applying to '+reachSiteFile(card)+'\\u2026'; }
    fetch(BASE+'/action',{method:'POST',headers:window.RL_HDR(true),
      body:JSON.stringify({action:'apply',kind:'codefix',target:cve,purl:purl,
        manifest:card.getAttribute('data-manifest')||'',label:card.getAttribute('data-label')||'',note:site,
        thread:codefixThread(cve,site,purl),orig:reachOrigLines(card).join('\\n'),
        fingerprint:fixFingerprint(card.getAttribute('data-fixcode'))})})
      .then(function(r){return r.json().then(function(j){return {ok:r.ok,j:j};});})
      .then(function(res){ if(!res.ok||!res.j||!res.j.id) throw ((res.j&&res.j.error)||'could not queue');
        setApplied(cve,site,'pending:'+res.j.id);
        reachApplyPoll(card, res.j.id); })
      .catch(function(){ if(st){ st.className='reach-fix-status err'; st.textContent='Could not apply the fix.'; } if(ap) ap.hidden=false; });
  }
  function reachApplyPoll(card, id){ var tries=0, last='';
    var iv=setInterval(function(){
      if(!document.body.contains(card)){ clearInterval(iv); return; }
      var st=card.querySelector('.reach-fix-status'), ap=card.querySelector('.reach-kapply');
      if(++tries>200){ clearInterval(iv); if(st){st.className='reach-fix-status err';st.textContent='Could not apply the fix.';} if(ap)ap.hidden=false; return; }
      fetch(BASE+'/actions',{cache:'no-store',headers:window.RL_HDR(false)})
        .then(function(r){return r.ok?r.json():Promise.reject();})
        .then(function(j){ var a=(j.actions||[]).filter(function(x){return x.id===id;})[0]; if(!a)return;
          if(a.status==='pending'){ if(a.progress&&a.progress!==last&&st){ last=a.progress; st.textContent=a.progress; tries=0; } return; }
          clearInterval(iv); reachApplyOutcome(card, a);
        }).catch(function(){});
    },1500);
  }
  function reachApplyOutcome(card, a){ var st=card.querySelector('.reach-fix-status'), ap=card.querySelector('.reach-kapply');
    var cve=card.getAttribute('data-cve'), site=card.getAttribute('data-site');
    if(a.status==='done'){ setApplied(cve,site,'done'); reachApplied(card); return; }
    setApplied(cve,site,a.status==='not_applicable'?'refused':'');
    if(st){ st.hidden=false; st.className='reach-fix-status err'; st.textContent=String(a.note||'').split('\\n')[0]||'Could not apply the fix.'; }
    if(ap) ap.hidden=(a.status==='not_applicable'); }
  function reachApplyResume(card, id){
    if(!online) return;
    fetch(BASE+'/actions',{cache:'no-store',headers:window.RL_HDR(false)})
      .then(function(r){return r.ok?r.json():Promise.reject();})
      .then(function(j){ var a=(j.actions||[]).filter(function(x){return x.id===id;})[0];
        if(!a){ setApplied(card.getAttribute('data-cve'), card.getAttribute('data-site'), ''); var ap=card.querySelector('.reach-kapply'); if(ap) ap.hidden=false; return; }
        if(a.status!=='pending'){ reachApplyOutcome(card, a); return; }
        var st=card.querySelector('.reach-fix-status');
        if(st){ st.hidden=false; st.className='reach-fix-status'; st.textContent='Applying to '+reachSiteFile(card)+'\\u2026'; }
        reachApplyPoll(card, id); })
      .catch(function(){});
  }
  // Iterate on a fix: open (or reattach to) the call site's codefix chat thread. The one-shot answer
  // already seeded the thread, so it shows as the first turn; the user's feedback turns regenerate it.
  function openCodefixChat(card){
    if(!card)return;
    if(!online){ toast('Connect the report bridge to iterate on the fix','err'); return; }
    // Capture the evidence id first (so the chat header can reopen this same evidence), then close it.
    var modal=card.closest('.rl-reach-modal'), evid=modal?(modal.getAttribute('data-evid')||''):'';
    openChat([{kind:'codefix',target:card.getAttribute('data-cve')||'',purl:card.getAttribute('data-purl')||'',
      manifest:card.getAttribute('data-manifest')||'',label:card.getAttribute('data-label')||'',
      note:card.getAttribute('data-site')||'',evid:evid}]);
    var bk=card.closest('.rl-amodal-bk'); if(bk) bk.remove();   // close the evidence modal
  }
  // A codefix chat answer is a regenerated fix -> persist it and repaint any live evidence card so the
  // Original/Fixed view updates in place while the chat window stays open.
  function codefixSync(cve, site, md){
    saveCodefix(cve, site, md);
    Array.prototype.forEach.call(document.querySelectorAll('.reach-card[data-cve]'),function(card){
      if((card.getAttribute('data-cve')||'')===cve && (card.getAttribute('data-site')||'')===site
         && card.querySelector('.reach-fix-status')) reachFixRender(card, md);
    });
  }
  // ---- Upgrade-review dialog (the .ack-* modal, ported from the app's #upgrade-ack-dialog) ----
  function ackEsc(s){ return String(s==null?'':s).replace(/[&<>"]/g,function(c){return{'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c];}); }
  function ackCommunityUrl(purl,version){
    if(!purl||!version) return null;
    var bare=purl.split('#')[0].split('?')[0].replace(/^pkg:/,'');
    var slash=bare.indexOf('/'); if(slash<0) return null;
    var eco=bare.slice(0,slash);
    var name=bare.slice(slash+1).replace(/@[^@/]*$/,'').split('/').map(decodeURIComponent).join('/');
    if(!eco||!name) return null;
    return 'https://secure.software/'+eco+'/packages/'+name+'/'+encodeURIComponent(version);
  }
  function ackTile(purl,ver,rec,pub){
    var cls=rec==='REJECT'?'bad':(rec==='APPROVE'?'ok':'');
    var word={REJECT:'REJECTED',WARN:'WARNING',APPROVE:'APPROVED',FIXED:'FIXED'}[rec]||rec;
    var url=ackCommunityUrl(purl,ver);
    var num=url?('<a href="'+ackEsc(url)+'" target="_blank" rel="noreferrer" title="View this version on Spectra Assure Community (opens in a new window)">'+ackEsc(ver)+window.RL_ICO.open_new+'</a>'):ackEsc(ver||'\\u2014');
    return '<div class="ack-version '+cls+'"><span class="v">'+num+'</span><span class="verdict">'+ackEsc(word||'\\u2014')+'</span><span class="meta">'+ackEsc((pub||'').slice(0,10)||'\\u2014')+'</span></div>';
  }
  function ackRow(kind,code,desc,trail){
    return '<li class="ack-row '+kind+'"><span class="sym">'+(kind==='add'?'+':'&minus;')+'</span><span class="code">'+ackEsc(code)+'</span><span class="desc">'+ackEsc(desc||'')+'</span><span class="occ">'+ackEsc(trail||'')+'</span></li>';
  }
  function ackCounts(a,d){ return '<span class="ack-counts"><b class="add">+'+a+'</b> / <b class="del">&minus;'+d+'</b></span>'; }
  function ackDataFor(purl,ver){
    function read(el){ try{ var d=JSON.parse(el.textContent); if(d.purl===purl) return d; }catch(e){} return null; }
    var found=null;
    function has(d){ return !!(ver&&d.cands&&Object.prototype.hasOwnProperty.call(d.cands,ver)&&d.cands[ver]); }
    function take(d){ if(!d) return false; if(has(d)){ if(!found||!has(found)||(!found.cands[ver].published&&d.cands[ver].published)) found=d; return !!d.cands[ver].published; } if(!found) found=d; return false; }
    var els=document.querySelectorAll('script.ack-vdata');
    for(var i=0;i<els.length;i++){ if(take(read(els[i]))) return found; }
    // A virtualized deck keeps each card in an inert <template>, which querySelectorAll never enters.
    var tpls=document.querySelectorAll('template.rl-card-tpl');
    for(var j=0;j<tpls.length;j++){ var s=tpls[j].content&&tpls[j].content.querySelector('script.ack-vdata'); if(s&&take(read(s))) return found; }
    return found;
  }
  // Open the upgrade-review dialog for purl@ver. Callable from the version-switcher wrench AND the
  // Actions section (both find the diff data by purl). act = the package's provenance level (transitive
  // gate). Returns false when there is no diff data (caller falls back).
  function openAckDialog(purl,ver,act,walk,manifest){
    var data=ackDataFor(purl,ver); if(!data) return false;
    var walking=!!(walk&&walk.total>1);
    var cand=(data.cands||{})[ver]; if(!cand||!cand.diff) return false;
    var diff=cand.diff, cur=data.current||{};
    var ic=diff.indicator_changes||{}, pc=diff.policy_violation_changes||{}, vc=diff.vulnerability_changes||{};
    var bAdd=ic.added||[], bDel=ic.removed||[];
    var beh=bAdd.map(function(e){return ackRow('add',e.id,e.description,(e.occurrences||'?')+' occurrence'+(String(e.occurrences)==='1'?'':'s'));}).concat(bDel.map(function(e){return ackRow('del',e.id,e.description,'removed');})).join('');
    var fAdd=(pc.added||[]).map(function(e){return ackRow('add',e.rule_id,e.description,e.violations!=null?(e.violations+' violation'+(String(e.violations)==='1'?'':'s')):'');}).concat((vc.added||[]).map(function(e){return ackRow('add',e.id,e.summary,e.cvss_label||'');}));
    var fDel=(pc.removed||[]).map(function(e){return ackRow('del',e.rule_id,e.description,'removed');}).concat((vc.fixed||[]).map(function(e){return ackRow('del',e.id,e.summary,'fixed');}));
    var find=fAdd.concat(fDel).join('');
    var nm=shortP(purl);
    var bk=document.createElement('div'); bk.className='rl-amodal-bk';
    bk.innerHTML='<div class="rl-amodal rl-amodal-wide" role="dialog" aria-modal="true" aria-label="Approve upgrade">'
      +'<div class="ack-head'+(walking?' ack-head-row':'')+'">'+(walking?'<div>':'')+'<div class="ack-eyebrow">Upgrade review</div><div class="ack-title">Approve upgrade &middot; '+ackEsc(nm)+'</div><p class="ack-lede">The remediator blocked this upgrade: the target version introduces behaviors only you may accept.</p>'+(walking?'</div><button type="button" class="ack-close" aria-label="Stop reviewing">'+window.RL_ICO.close+'</button>':'')+'</div>'
      +'<div class="ack-body"><div class="ack-versions">'+ackTile(purl,cur.version,(diff.old||{}).recommendation,cur.published)+'<span class="ack-arrow">&rarr;</span>'+ackTile(purl,ver,(diff.new||{}).recommendation,cand.published)+'</div>'
      +'<div class="ack-section"><h3>Behavior changes'+ackCounts(bAdd.length,bDel.length)+'</h3>'+(beh?('<ul class="ack-list">'+beh+'</ul>'):'<p class="ack-quiet">No behavior changes recorded.</p>')+'</div>'
      +'<div class="ack-section"><h3>Finding changes (SQ / TH / CVE)'+ackCounts(fAdd.length,fDel.length)+'</h3>'+(find?('<ul class="ack-list">'+find+'</ul>'):'<p class="ack-quiet">No finding changes recorded.</p>')+'</div>'
      +'<div class="ack-section"><h3>Acknowledgement statement</h3><textarea class="ack-statement">I reviewed the '+bAdd.length+' behavior'+(bAdd.length===1?'':'s')+' introduced by '+ackEsc(nm)+' '+ackEsc(ver)+' and accept them as legitimate library behavior.</textarea></div></div>'
      +'<div class="rl-amodal-f">'+(walking?'<span class="ack-queue-note">'+(walk.done+1)+' of '+walk.total+' pending</span>':'')+'<button type="button" class="rl-amodal-cancel">Keep existing</button><button type="button" class="rl-amodal-replace">Replace version</button></div></div>';
    function close(){ if(bk.parentNode)bk.parentNode.removeChild(bk); document.removeEventListener('keydown',onKey); }
    function onKey(e){ if(e.key==='Escape')close(); }
    function answered(){ close(); if(walk) walk.next(); }
    bk.addEventListener('click',function(e){ if(e.target===bk)close(); });
    bk.querySelector('.rl-amodal-cancel').addEventListener('click',answered);
    var x=bk.querySelector('.ack-close'); if(x) x.addEventListener('click',close);
    bk.querySelector('.rl-amodal-replace').addEventListener('click',function(){
      var stmt=(bk.querySelector('.ack-statement').value||'').trim();
      stageTasks([{kind:'version',target:ver,purl:purl,manifest:manifest||data.manifest||'',label:nm+' '+ver,act:(act||''),note:stmt}],'upgrade');
      answered();
    });
    document.addEventListener('keydown',onKey);
    document.body.appendChild(bk);
    var ta=bk.querySelector('.ack-statement'); if(ta)ta.focus();
    return true;
  }
  function vselApply(btn){
    var ver=btn.getAttribute('data-ver')||''; var card=btn.closest('.pkg-card');
    if(!card)return;
    var sel=card.querySelector('.pkg-vsel'), cur=sel?(sel.getAttribute('data-cur')||''):'';
    if(!ver||ver===cur){ toast((cur||'This')+' is the version already in use \\u2014 pick another version to apply an upgrade','err'); return; }
    // The upgrade-review dialog IS the confirmation + acknowledgement (it carries the behavior diff);
    // it opens ONLY on this explicit apply click, never automatically.
    var p=card.getAttribute('data-purl')||'';
    if(openAckDialog(p,ver,card.getAttribute('data-rl-act')||'')) return;
    // Fallback (no diff data for this version, e.g. an added version): stage directly, danger-gated.
    function go(){ stageTasks([{kind:'version',target:ver,purl:p,
      manifest:card.getAttribute('data-manifest')||'',label:shortP(p)+' '+ver,
      act:card.getAttribute('data-rl-act')||''}],'upgrade'); }
    if(btn.getAttribute('data-danger')==='1') dangerModal(ver, go); else go();
  }
  // Actions section: "Review upgrade" opens the SAME dialog by purl (client-side, manual).
  document.addEventListener('click',function(e){
    var b=e.target.closest?e.target.closest('.rl-action-btn'):null; if(!b)return;
    var row=b.closest('.rl-action'); if(!row)return;
    if(!openAckDialog(row.getAttribute('data-purl')||'',row.getAttribute('data-ver')||'',row.getAttribute('data-act')||'',null,row.getAttribute('data-manifest')||''))
      toast('Upgrade details are not available for this package','err');
  });
  function openBulkDialog(rows){
    var items=rows.map(function(r){
      var data=ackDataFor(r.purl,r.ver)||{}, cand=((data.cands||{})[r.ver])||{}, diff=cand.diff||{}, cur=data.current||{};
      var name=shortP(r.purl), at=name.lastIndexOf('@'), bare=at>0?name.slice(0,at):name;
      try{ bare=decodeURIComponent(bare); }catch(err){}
      return {purl:r.purl,ver:r.ver,act:r.act,manifest:r.manifest||data.manifest||'',name:bare,sum:r.sum||'',
              from:ackTile(r.purl,cur.version||(at>0?name.slice(at+1):''),(diff.old||{}).recommendation,cur.published),
              to:ackTile(r.purl,r.ver,(diff.new||{}).recommendation,cand.published)};
    });
    if(!items.length) return false;
    var bk=document.createElement('div'); bk.className='rl-amodal-bk';
    bk.innerHTML='<div class="rl-amodal rl-amodal-wide rl-amodal-bulk" role="dialog" aria-modal="true" aria-label="Bulk upgrade">'
      +'<div class="ack-head ack-head-row"><div><div class="ack-eyebrow">Upgrade review</div><div class="ack-title">Bulk upgrade &middot; '+items.length+' need no review</div></div>'
      +'<button type="button" class="ack-close" aria-label="Close">'+window.RL_ICO.close+'</button></div>'
      +'<div class="ack-body"><div class="rl-bulk-up"><div class="rl-bulk-up-head"><input type="checkbox" class="rl-bulk-up-all" aria-label="Select all" title="Select all" checked>'
      +'<span>Package</span><span>Current &rarr; target</span><span>Resolves</span></div><div class="rl-bulk-up-body">'
      +items.map(function(it,i){ return '<label class="rl-bulk-up-row"><input type="checkbox" class="rl-bulk-up-check" data-i="'+i+'" checked>'
        +'<span class="rl-action-name">'+ackEsc(it.name)+'</span><div class="ack-versions rl-bulk-up-vers">'+it.from+'<span class="ack-arrow">&rarr;</span>'+it.to+'</div>'
        +'<span class="rl-action-sum" title="'+ackEsc(it.sum)+'">'+ackEsc(it.sum)+'</span></label>'; }).join('')
      +'</div></div></div>'
      +'<div class="rl-amodal-f"><span class="ack-queue-note"></span><button type="button" class="rl-amodal-cancel">Keep existing</button><button type="button" class="rl-amodal-replace">Replace selected</button></div></div>';
    var all=bk.querySelector('.rl-bulk-up-all'), note=bk.querySelector('.ack-queue-note'), replace=bk.querySelector('.rl-amodal-replace');
    function checks(){ return [].slice.call(bk.querySelectorAll('.rl-bulk-up-check')); }
    function sync(){ var n=checks().filter(function(c){return c.checked;}).length; all.checked=n===items.length; note.textContent='Last step \\u00b7 '+n+' selected'; replace.disabled=n===0; }
    function close(){ if(bk.parentNode)bk.parentNode.removeChild(bk); document.removeEventListener('keydown',onKey); }
    function onKey(e){ if(e.key==='Escape')close(); }
    all.addEventListener('change',function(){ var on=all.checked; checks().forEach(function(c){c.checked=on;}); sync(); });
    bk.addEventListener('change',function(e){ if(e.target.classList.contains('rl-bulk-up-check')) sync(); });
    bk.addEventListener('click',function(e){ if(e.target===bk)close(); });
    bk.querySelector('.rl-amodal-cancel').addEventListener('click',close);
    bk.querySelector('.ack-close').addEventListener('click',close);
    replace.addEventListener('click',function(){
      var picked=checks().filter(function(c){return c.checked;}).map(function(c){ var it=items[+c.getAttribute('data-i')];
        return {kind:'version',target:it.ver,purl:it.purl,manifest:it.manifest,label:it.name+' '+it.ver,act:it.act}; });
      if(picked.length){ if(planLocked()) return; stageTasks(picked,'upgrade'); }
      close();
    });
    document.addEventListener('keydown',onKey);
    document.body.appendChild(bk); sync();
    var first=bk.querySelector('.rl-bulk-up-check'); if(first) first.focus();
    return true;
  }
  function openAckWalk(rows,bulk){
    var i=0, opened=0;
    function step(){
      while(i<rows.length){
        var r=rows[i]; i+=1;
        if(openAckDialog(r.purl,r.ver,r.act,{done:i-1,total:rows.length,next:step},r.manifest)){ opened+=1; return; }
      }
      if(bulk&&bulk.length&&openBulkDialog(bulk)) return;
      if(!opened) toast('Upgrade details are not available for the pending packages','err');
    }
    step();
  }
  document.addEventListener('click',function(e){
    var b=e.target.closest?e.target.closest('#rl-upgrade-mode'):null; if(!b)return;
    var rows=[].slice.call(document.querySelectorAll('#actions .rl-action[data-review="1"]')).map(function(r){
      return {purl:r.getAttribute('data-purl')||'',ver:r.getAttribute('data-ver')||'',act:r.getAttribute('data-act')||'',manifest:r.getAttribute('data-manifest')||''};
    });
    var bulk=[].slice.call(document.querySelectorAll('#actions .rl-action:not([data-review])')).map(function(r){
      var s=r.querySelector('.rl-action-sum');
      return {purl:r.getAttribute('data-purl')||'',ver:r.getAttribute('data-ver')||'',act:r.getAttribute('data-act')||'',manifest:r.getAttribute('data-manifest')||'',sum:s?s.textContent:''};
    });
    if(!rows.length&&!bulk.length){ toast('Nothing awaits your review','err'); return; }
    openAckWalk(rows,bulk);
  });
  document.addEventListener('click',function(e){
    var a=e.target.closest?e.target.closest('a.impl-review'):null; if(!a)return;
    e.preventDefault();
    if(!openAckDialog(a.getAttribute('data-purl')||'',a.getAttribute('data-ver')||'',a.getAttribute('data-act')||''))
      toast('Upgrade details are not available for this package','err');
  });
  function vselAdd(btn){
    if(!online){ toast('Connect the report bridge to add a version','err'); return; }
    var purl=btn.getAttribute('data-rl-purl')||'', manifest=btn.getAttribute('data-rl-manifest')||'',
        nm=btn.getAttribute('data-name')||'';
    var bk=document.createElement('div'); bk.className='rl-amodal-bk';
    bk.innerHTML='<div class="rl-amodal" role="dialog" aria-modal="true">'
      +'<div class="rl-amodal-h"></div>'
      +'<div class="rl-amodal-b"><label>Version</label><input class="rl-amodal-in" type="text">'
      +'<div class="rl-amodal-note">The assistant scans this version of <b class="rl-amodal-nm"></b> and adds it to the table so you can compare it (requires a connected Claude session). Just the version number \\u2014 the package is already known.</div></div>'
      +'<div class="rl-amodal-f"><button type="button" class="rl-amodal-cancel">Cancel</button>'
      +'<button type="button" class="rl-amodal-add">Add version</button></div></div>';
    bk.querySelector('.rl-amodal-h').textContent='Add a version of '+nm;
    bk.querySelector('.rl-amodal-nm').textContent=nm;   // text node, not innerHTML (escape-safe)
    var input=bk.querySelector('.rl-amodal-in'); input.placeholder='e.g. 3.2.1';
    document.body.appendChild(bk);
    function close(){ bk.remove(); }
    function submit(){ var v=(input.value||'').trim(); if(!v){ input.focus(); return; }
      // Insert a pending row (spinner + version) into THIS package's dropdown so progress is visible
      // inline -- add-version now scans AND triages the new findings, so it can take a while.
      var menu=btn.closest('.pkg-vsel-menu'), prow=null;
      if(menu){ prow=document.createElement('div'); prow.className='pkg-vsel-opt pkg-vsel-pending';
        prow.innerHTML='<span class="vo-spinner"></span><span class="vo-pending-ver"></span>'
          +'<span class="vo-pending-msg">Scanning\\u2026</span>'
          +'<button type="button" class="vo-pending-x" title="Dismiss" aria-label="Dismiss">\\u00d7</button>';
        // display the version only, even if a full purl was pasted (pkg:pypi/n@1.2.3?artifact=... -> 1.2.3)
        var at=v.lastIndexOf('@'), vl=(at<0?v:v.slice(at+1)); var q=vl.search(/[?#]/); if(q>=0) vl=vl.slice(0,q);
        prow.querySelector('.vo-pending-ver').textContent=vl;
        prow.querySelector('.vo-pending-x').addEventListener('click',function(){prow.remove();});
        menu.insertBefore(prow, btn); }
      fetch(BASE+'/action',{method:'POST',headers:window.RL_HDR(true),
        body:JSON.stringify({action:'add-version',kind:'version',purl:purl,manifest:manifest,target:v,label:nm})})
        .then(function(r){return r.json().then(function(j){return {ok:r.ok,j:j};});})
        .then(function(res){ if(!res.ok||!res.j||!res.j.id) throw ((res.j&&res.j.error)||'could not queue');
          vselPollAdd(res.j.id, nm, v, prow); })
        .catch(function(e){ if(prow)prow.remove(); toast('Could not add '+v+(typeof e==='string'?(' \\u2014 '+e):''),'err',7000);});
      close();
    }
    bk.querySelector('.rl-amodal-cancel').addEventListener('click',close);
    bk.querySelector('.rl-amodal-add').addEventListener('click',submit);
    bk.addEventListener('click',function(e){ if(e.target===bk) close(); });
    input.addEventListener('keydown',function(e){ if(e.key==='Enter'){e.preventDefault();submit();} else if(e.key==='Escape'){close();} });
    setTimeout(function(){input.focus();},0);
  }
  function vselPollAdd(id, nm, ver, row){
    // add-version is an AI action: poll its queue status so a failure (unknown version / mismatched
    // purl / scan error) actually surfaces in the report instead of silently doing nothing. The
    // pending dropdown row (row) shows live progress; on success the watch-loop regenerates the report
    // -> the reload nudge (report_version) swaps the pending row for the real one.
    function setMsg(m){ if(row){ var e=row.querySelector('.vo-pending-msg'); if(e)e.textContent=m; } }
    var tries=0, last='';
    var iv=setInterval(function(){
      if(++tries>240){ clearInterval(iv); return; }   // ~6 min safety stop
      fetch(BASE+'/actions',{cache:'no-store',headers:window.RL_HDR(false)})
        .then(function(r){return r.ok?r.json():Promise.reject();})
        .then(function(j){
          var a=(j.actions||[]).filter(function(x){return x.id===id;})[0];
          if(!a) return;
          if(a.status==='pending'){ if(a.progress&&a.progress!==last){ last=a.progress; setMsg(a.progress); } return; }
          clearInterval(iv);
          if(a.status==='done'){ if(row)row.classList.add('is-done'); setMsg('Added \\u2014 reload to compare'); toast(a.note||('Added '+nm+'@'+ver),'ok'); probe(); }
          else { if(row)row.classList.add('is-err'); setMsg(a.note||'failed'); toast('Could not add '+nm+'@'+ver+(a.note?(' \\u2014 '+a.note):''),'err',8000); }
        })
        .catch(function(){});
    },1500);
  }
  function vselRemove(el){
    // remove-version is bridge-direct (no scan): the bridge drops the candidate + regenerates and
    // returns success/error synchronously, so we surface the real result here.
    if(!online){ toast('Connect the report bridge to remove a version','err'); return; }
    var ver=el.getAttribute('data-ver')||'';
    fetch(BASE+'/action',{method:'POST',headers:window.RL_HDR(true),
      body:JSON.stringify({action:'remove-version',kind:'version',purl:el.getAttribute('data-rl-purl')||'',
        manifest:el.getAttribute('data-rl-manifest')||'',target:ver})})
      .then(function(r){return r.json().then(function(j){return {ok:r.ok,j:j};});})
      .then(function(res){ if(!res.ok) throw ((res.j&&res.j.error)||'remove failed');
        toast('Removed '+ver+' \\u2014 reload to update','ok'); })
      .catch(function(e){ toast('Could not remove '+ver+(typeof e==='string'?(' \\u2014 '+e):''),'err'); });
  }
  // Sort the dropdown's rows by a column -- same mechanism as the CVE table (cellText -> sortCmp,
  // sort-asc/sort-desc header classes). The dropdown is a grid not a <table>, so a cell is the
  // option's Nth child and we read data-sort the same way cellText does. The "Add another version"
  // row stays last (it's outside the sortable rows).
  function voCell(opt,col){ var c=opt.children[col]; return c?(c.dataset.sort!=null?c.dataset.sort:c.textContent.trim()):''; }
  function vselSort(sh){
    var head=sh.parentNode, menu=head.parentNode, cols=Array.prototype.slice.call(head.children), col=cols.indexOf(sh);
    var dir=(head.getAttribute('data-sort-col')===String(col) && head.getAttribute('data-sort-dir')==='1')?-1:1;
    head.setAttribute('data-sort-col',col); head.setAttribute('data-sort-dir',dir);
    cols.forEach(function(h){ h.classList.remove('sort-asc','sort-desc'); });
    sh.classList.add(dir===1?'sort-asc':'sort-desc');
    var opts=Array.prototype.slice.call(menu.querySelectorAll('.pkg-vsel-opt'));
    opts.sort(function(a,b){ return dir*sortCmp(voCell(a,col),voCell(b,col)); });
    var addRow=menu.querySelector('.pkg-vsel-add');
    opts.forEach(function(o){ menu.insertBefore(o,addRow); });   // re-place in sorted order, before the add-row
  }
  document.addEventListener('click',function(e){
    var sh=e.target.closest('.pkg-vsel-head .sortable');
    if(sh){ e.preventDefault(); e.stopPropagation(); vselSort(sh); return; }
    var trig=e.target.closest('.pkg-vsel-trigger');
    if(trig){ e.preventDefault(); var menu=trig.parentNode.querySelector('.pkg-vsel-menu'); var willOpen=menu.hidden; vselClose(); menu.hidden=!willOpen; return; }
    var rm=e.target.closest('.vo-remove');
    if(rm){ e.preventDefault(); e.stopPropagation(); vselClose(); vselRemove(rm); return; }
    var add=e.target.closest('.pkg-vsel-add');
    if(add){ e.preventDefault(); vselClose(); vselAdd(add); return; }
    var ap=e.target.closest('.pkg-vapply');
    if(ap){ e.preventDefault(); vselApply(ap); return; }
    var opt=e.target.closest('.pkg-vsel-opt');
    if(opt){ e.preventDefault();
      // A drift ("Other") row jumps to the sibling version's card instead of swapping a preview.
      var ja=opt.getAttribute('data-jump-anchor');
      if(ja){ vselClose(); var t=document.getElementById(ja);
        if(t&&window.rlRevealAndScroll){ window.rlRevealAndScroll(t); }
        else if(t){ t.scrollIntoView({behavior:'smooth',block:'start'}); }
        else if(window.RL_DECK){ var jr=window.RL_DECK.findByAnchor(ja); if(jr) window.rlRevealRec(jr); }
        return; }
      vselPick(opt); vselClose(); return; }
    if(!e.target.closest('.pkg-vsel')) vselClose();
  });

  // --- pipeline-step menu (the kebab on the Assessed/Triaged/Remediated strip) ---
  function plClose(){ var m=document.querySelector('.pl-menu'); if(m)m.hidden=true; }
  // "Fetch again" — re-scan a package that scanned "unavailable, check later" and merge it back.
  // An AI action (it scans), so we POST then POLL the action for its outcome and surface it inline
  // (a re-fetch that comes back STILL unavailable shows a plain message, not a misleading reload
  // nudge -> the user isn't sent to refresh only to find nothing changed). Offline -> paste prompt.
  function doRefetch(d){
    // d.label on a SAFE card is the category ("Repository"); the package is what we're re-fetching.
    var nm=shortP(d.purl)||d.label||'the package';
    if(online){
      fetch(BASE+'/action',{method:'POST',headers:window.RL_HDR(true),
        body:JSON.stringify({action:'refetch',kind:'package',purl:d.purl,manifest:d.manifest,label:nm})})
        .then(function(r){return r.json();})
        .then(function(j){ if(!j||!j.ok)throw 0;
          toast('Re-fetching '+nm+'\\u2026','ok',2500); refetchPoll(j.id, nm); })
        .catch(function(){ toast('Could not start re-fetch for '+nm,'err'); });
    } else {
      copy('Re-fetch the package '+(d.purl||'')+' (its scan came back "unavailable, check later"): '
        +'re-scan just this purl with rl-protect and merge it back via plan.py refresh-package, then regenerate the report.',
        'Copied \\u2014 paste into Claude Code');
    }
  }
  // Poll a refetch action to its resolution and surface the drainer's note inline. Still-unavailable
  // reads as an amber message and does NOT push a reload (probe() self-gates on a real report change,
  // and the drainer only regenerates when something actually changed). "available" -> reload nudge.
  function refetchPoll(id, nm){
    var tries=0, last='';
    var iv=setInterval(function(){
      if(++tries>200){ clearInterval(iv); return; }   // ~5 min safety stop
      fetch(BASE+'/actions',{cache:'no-store',headers:window.RL_HDR(false)})
        .then(function(r){return r.ok?r.json():Promise.reject();})
        .then(function(j){
          var a=(j.actions||[]).filter(function(x){return x.id===id;})[0];
          if(!a) return;
          if(a.status==='pending'){ if(a.progress&&a.progress!==last){ last=a.progress; toast(a.progress,'ok',2500); } return; }
          clearInterval(iv);
          var note=a.note||'';
          if(a.status==='done'){
            var warn=/unavailable/i.test(note);   // still not ingested -> amber, no reload push
            toast(note||(warn?(nm+' is still unavailable \\u2014 try again later')
                            :('Re-fetched '+nm+' \\u2014 reload to see the update')), warn?'err':'ok', warn?8000:6000);
            probe();   // only nudges a reload if the report actually changed on disk
          } else {
            toast('Re-fetch failed for '+nm+(note?(' \\u2014 '+note):''),'err',8000);
          }
        })
        .catch(function(){});
    },1500);
  }
  // --- run-stage progress ribbon (the pipeline strip's live tracker) ---
  // A kebab step runs for minutes via the AI; instead of a fire-and-forget toast we reveal the
  // ribbon under the stage chips and poll /actions for the launched action's live `progress`
  // phrase (the same lines the drainer posts with `bridge.py progress`), reverting on done/fail.
  var plRun={id:null,iv:null,tick:null,t0:0,current:'',stopping:false,scope:'',prose:false};
  function plFmtTime(s){var m=Math.floor(s/60),ss=s%60;return m+':'+(ss<10?'0':'')+ss;}
  // Live stage counts (PACKAGES, not CVE rows): while a triage/remediate/assess step runs, poll
  // /stages and tick the Triaged / Remediated chips up IN PLACE as whole packages get cleared.
  // Monotonic within a run so a rebuild (plan.py create wipes then re-imports every finding) never
  // shows the count going backwards; a transient total<=0 (read mid-wipe) is ignored. The final
  // truth still comes from the post-run report regenerate + reload.
  var plStage={total:0,triaged:0,closed:0};
  function plStageReset(){ plStage={total:0,triaged:0,closed:0}; }
  function plStageChip(key,n,total){
    var el=document.getElementById('stage-val-'+key); if(!el) return;
    el.className='stage-val stage-progress';
    el.innerHTML=(window.RL_ICO.pending||'')+' '+n+'/'+total+' done';
  }
  function plStagesTick(){
    fetch(BASE+'/stages'+(plRun.scope?('?scope='+plRun.scope):''),{cache:'no-store',headers:window.RL_HDR(false)})
      .then(function(r){return r.ok?r.json():Promise.reject();})
      .then(function(j){
        if(!j||!j.ok) return;
        // which package the agent is on right now — derived from the plan (the first package still
        // carrying pending work); the phase line reads "Working on pkg:pypi/requests@2.33.1" (full
        // purl from /stages) with no agent prose.
        plRun.current = j.current || '';
        // don't relabel once the user pressed Stop — the 'Stopping...' message must stick (no blink)
        if(plRun.current && !plRun.stopping && !plRun.prose){ var pc=document.getElementById('pl-run-phase'); if(pc) pc.textContent='Working on '+window.RL_purlDisp(plRun.current); }
        var total=j.pkg_total|0;
        if(total<=0) return;                         // transient mid-rebuild wipe -> ignore
        var triageTotal=(j.pkg_triage_total==null)?total:(j.pkg_triage_total|0);
        plStage.total=total;
        plStage.triaged=Math.max(plStage.triaged, j.pkg_triaged|0);
        plStage.closed =Math.max(plStage.closed,  j.pkg_closed|0);
        if(triageTotal>0) plStageChip('triaged', plStage.triaged, triageTotal);
        plStageChip('remediated', plStage.closed, total);
      })
      .catch(function(){});
  }
  function plRunStop(){
    if(plRun.iv){clearInterval(plRun.iv);plRun.iv=null;}
    if(plRun.tick){clearInterval(plRun.tick);plRun.tick=null;}
    plRun.id=null;
    var el=document.getElementById('pl-run'); if(el) el.hidden=true;
    var b=document.getElementById('pl-run-stop'); if(b){ b.hidden=true; b.disabled=false; }
  }
  // Cooperative stop: POST /control {op:'stop-run'} -> the bridge writes a stop-signal file the
  // running agent polls at each package boundary. It finishes the current package, then halts; the
  // drainer resolves the run and the ribbon's poll then hides it. Never a hard kill (no half-written
  // package). Button is only shown for package-iterative steps (triage / remediate).
  function plSendStop(){
    if(!plRun.id) return;
    plRun.stopping=true;   // freeze the phase label at 'Stopping...' so the /stages poll can't blink it back to 'Working on'
    var b=document.getElementById('pl-run-stop'); if(b) b.disabled=true;
    var ph=document.getElementById('pl-run-phase'); if(ph) ph.textContent='Stopping after the current package\\u2026';
    fetch(BASE+'/control',{method:'POST',headers:window.RL_HDR(true),body:JSON.stringify({op:'stop-run'})})
      .then(function(r){return r.json();})
      .then(function(j){ if(!j||!j.ok) throw 0; toast('Will stop after the current package finishes','ok',3500); })
      .catch(function(){ toast('Could not send stop','err'); if(b) b.disabled=false; });
  }
  function plRunStart(step,label,id,startMs){
    var el=document.getElementById('pl-run'); if(!el) return;
    plRun.id=id; plRun.t0=startMs||Date.now(); plRun.current=''; plRun.stopping=false;
    // 'triage important' only touches priority 0/1 findings -> scope `current` so it doesn't point at
    // a priority 2/3 package the run skips. triage-all / remediate track all pending packages.
    plRun.scope=(step==='triage')?'important':'';
    plRun.prose=(step==='upgrade'||step==='remediate');
    plStageReset();
    // only the verdict-committing steps tick the chips / show "Working on <pkg>". assess (re-scan +
    // rebuild) and explore (version scan) change no per-package verdicts, so they show progress prose only.
    var trackCounts=(step==='triage'||step==='triage-all'||step==='remediate'||step==='investigate'||step==='upgrade');
    var ttl=document.getElementById('pl-run-title'); if(ttl) ttl.textContent=label;
    var ph=document.getElementById('pl-run-phase'); if(ph) ph.textContent='Starting\\u2026';
    var tm=document.getElementById('pl-run-time'); if(tm) tm.textContent='0:00';
    var stopBtn=document.getElementById('pl-run-stop');
    if(stopBtn){
      var showStop=(step==='triage'||step==='triage-all'||step==='remediate'||step==='investigate'||step==='upgrade'||step==='explore');
      stopBtn.hidden=!showStop; stopBtn.disabled=false;
      // match the "Ask an AI" button's EXACT width so the two are perfectly aligned (same width, and
      // right edges already aligned). offsetWidth is border-box; the Stop is box-sizing:border-box too.
      if(showStop){ var ask=document.querySelector('.rl-risk-ask'); if(ask&&ask.offsetWidth) stopBtn.style.width=ask.offsetWidth+'px'; }
    }
    el.hidden=false;
    plRun.tick=setInterval(function(){
      var t=document.getElementById('pl-run-time');
      if(t) t.textContent=plFmtTime(Math.floor((Date.now()-plRun.t0)/1000));
    },1000);
    var last='',fails=0;
    plRun.iv=setInterval(function(){
      if(trackCounts) plStagesTick();
      fetch(BASE+'/actions',{cache:'no-store',headers:window.RL_HDR(false)})
        .then(function(r){return r.ok?r.json():Promise.reject();})
        .then(function(j){
          var a=(j.actions||[]).filter(function(x){return x.id===id;})[0];
          // Stop only when the BRIDGE is unreachable/the action is gone for ~60s straight -- NOT on a
          // fixed elapsed cap. A triage-all/remediate run on a 2000-package plan can run well past the
          // old 20-min limit while the action stays 'pending'; killing the ribbon mid-run hid the
          // progress + Stop button. A present action (any status) resets the failure counter.
          if(!a){ if(++fails>40) plRunStop(); return; }
          fails=0;
          if(a.status==='pending'){
            // agent prose is a fallback — the derived "Working on <pkg>" (from /stages) wins when
            // present unless the step's prose owns the line; once Stop is pressed 'Stopping...' wins over both.
            if(a.progress&&a.progress!==last){ last=a.progress;
              var ph=document.getElementById('pl-run-phase'); if(ph && (plRun.prose||!plRun.current) && !plRun.stopping) ph.textContent=a.progress; }
            return;
          }
          plRunStop();
          if(a.status==='done'||a.status==='answered'){
            toast(label+' \\u2014 complete'+(a.note?(': '+a.note):''),'ok',5000);
            probe();   // the drainer regenerated the report on disk -> reveal the reload nudge
          } else {
            toast(label+' failed'+(a.note?(' \\u2014 '+a.note):''),'err',8000);
          }
        })
        .catch(function(){ if(++fails>40) plRunStop(); });   // bridge unreachable -> give up after ~60s
    },1500);
  }
  function runStage(step,label){
    if(online){
      if(plRun.id){ toast('A pipeline step is already running','err'); return; }
      fetch(BASE+'/action',{method:'POST',headers:window.RL_HDR(true),
        body:JSON.stringify({action:'run-stage',kind:'general',target:step,label:label})})
        .then(function(r){return r.json();})
        .then(function(j){ if(!j||!j.ok||!j.id)throw 0;
          toast(label+' \\u2014 launched','ok',2200); plRunStart(step,label,j.id); })
        .catch(function(){ toast('Could not launch '+label,'err'); });
    } else {
      copy('Run the '+label+' step on the rl-protect remediation plan in this project.',
           'Copied \\u2014 paste into Claude Code');
    }
  }
  // Re-attach the ribbon to an already-running run-stage after a page reload. The ribbon is shown on
  // click (plRunStart); without this a reload would silently drop it while the agent keeps working.
  // We restore the title/step and the REAL elapsed time (from the action's ts), and resume polling.
  function plRunAttach(){
    if(plRun.id) return;
    fetch(BASE+'/actions',{cache:'no-store',headers:window.RL_HDR(false)})
      .then(function(r){return r.ok?r.json():Promise.reject();})
      .then(function(j){
        if(plRun.id) return;   // a click may have started one in the meantime
        var a=(j.actions||[]).filter(function(x){return x.action==='run-stage'&&x.status==='pending';})[0];
        if(!a) return;
        var ms=a.ts?Date.parse(a.ts):0; if(isNaN(ms)) ms=0;
        plRunStart(a.target, a.label||a.target, a.id, ms||Date.now());
      })
      .catch(function(){});
  }
  plRunAttach();
  // Download the VEX document. The bridge re-exports it fresh from the current plan into
  // .rl-protect/reports/rl-protect.vex.json and serves it back, so it always reflects the latest
  // triage/accept state -- no stale copy embedded in the page. Bridge-only (the item is hidden
  // offline via CSS); guard anyway.
  function downloadVex(){
    if(!online){ toast('Start the bridge to export the VEX document','err'); return; }
    toast('Exporting VEX document\\u2026','ok',1500);
    fetch(BASE+'/vex',{headers:window.RL_HDR(false)})
      .then(function(r){ if(r.ok) return r.blob();
        return r.json().then(function(j){ throw (j&&j.error)||'export failed'; }); })
      .then(function(blob){
        var url=URL.createObjectURL(blob);
        var a=document.createElement('a'); a.href=url; a.download='rl-protect.vex.json';
        document.body.appendChild(a); a.click(); a.remove();
        setTimeout(function(){URL.revokeObjectURL(url);},1000);
        toast('VEX exported to .rl-protect/reports/ and downloaded','ok');
      })
      .catch(function(e){ toast('Could not export VEX: '+e,'err'); });
  }
  function downloadCopy(){
    if(!online){ toast('Start the bridge to download the report','err'); return; }
    fetch(BASE+'/report-copy',{headers:window.RL_HDR(false)})
      .then(function(r){ if(r.ok) return r.blob().then(function(blob){ return {blob:blob,disposition:r.headers.get('Content-Disposition')||''}; });
        return r.json().then(function(j){ throw (j&&j.error)||'download failed'; }); })
      .then(function(copy){
        var named=/filename="([^"]+)"/.exec(copy.disposition);
        var url=URL.createObjectURL(copy.blob);
        var a=document.createElement('a'); a.href=url; a.download=named?named[1]:'sscs-report.html';
        document.body.appendChild(a); a.click(); a.remove();
        setTimeout(function(){URL.revokeObjectURL(url);},1000);
      })
      .catch(function(e){ toast('Could not save a copy: '+e,'err'); });
  }
  document.addEventListener('click',function(e){
    if(e.target.closest('#pl-run-stop')){ e.preventDefault(); plSendStop(); return; }
    var k=e.target.closest('.pl-kebab');
    if(k){ e.preventDefault(); var m=k.parentNode.querySelector('.pl-menu'); var willOpen=m.hidden; plClose(); m.hidden=!willOpen; return; }
    var v=e.target.closest('.pl-vex');
    if(v){ e.preventDefault(); plClose(); downloadVex(); return; }
    var sc=e.target.closest('.pl-copy');
    if(sc){ e.preventDefault(); plClose(); downloadCopy(); return; }
    var pp=e.target.closest('.pl-plan');
    if(pp){ e.preventDefault(); plClose(); if(window.rlPlanFromTable) window.rlPlanFromTable(false); return; }
    var s=e.target.closest('.pl-step');
    if(s){ e.preventDefault(); plClose(); runStage(s.getAttribute('data-step'), s.getAttribute('data-label')||s.textContent.trim()); return; }
    if(!e.target.closest('.pl-menu')) plClose();
  });

  // --- planning mode: focused, one-package-at-a-time review (deck built from the packages table) ---
  (function(){
    var deck=[], idx=0, ghost=null, active=false, autoRunning=false, autoTimer=null;
    var ui=document.getElementById('rl-plan-ui');
    var prog=document.getElementById('rl-plan-progress');
    var prevB=document.getElementById('rl-plan-prev');
    var nextB=document.getElementById('rl-plan-next');
    var pkgs=document.getElementById('rl-pkgs');
    if(!ui||!pkgs) return;

    // The deck is a list of Deck model records (in table order, honouring the current sort/filter).
    // Records carry every field planning needs (purl, category, upgrade target); the live card element is
    // materialised on demand via RL_DECK.planningMount only for the focused record, so a huge report
    // keeps a single card in the DOM while planning.
    function deckFromTable(visibleOnly){
      var out=[], seen={}, deck=window.RL_DECK;
      Array.prototype.forEach.call(document.querySelectorAll('table.pkg-table tbody tr[data-purl]'),function(tr){
        if(visibleOnly && tr.hidden) return;
        var rec=deck?deck.find(tr.getAttribute('data-purl')||'', tr.getAttribute('data-manifest')||''):null;
        if(!rec) return;
        if(rec.status==='pass') return;   // skip APPROVE/FIXED/all-resolved — no decision needed
        // The diff's changed-only scope hides package CARDS but never these summary rows, so a
        // diff render used to deal scope-hidden packages into the deck as BLANK slides. The
        // scope is part of the view's definition: planning walks only the cards the user can
        // SEE (the change-navigation rule), and Show all re-admits everything through the same
        // __diffScope consultation the filter pipeline makes.
        if(window.__diffScope && !window.__diffScope.ok(rec)) return;
        var k=rec.purl+'|'+(rec.manifest||'');
        if(seen[k]) return; seen[k]=1; out.push(rec);
      });
      return out;
    }
    function ensureGhost(){
      if(ghost) return ghost;
      ghost=document.createElement('div'); ghost.className='pkg-card pkg-card-ghost';
      pkgs.appendChild(ghost); return ghost;
    }
    function renderGhost(){
      var g=ensureGhost(), n=deck.length;
      var check='<div class="pkg-ghost-check">'+(window.RL_ICO.check||'')+'</div>';
      if(n===0){
        g.innerHTML=check+'<h3>Nothing needs attention</h3>'+
          '<div>No flagged packages in this view. Press Esc or \\u00d7 to exit planning mode.</div>';
        return;
      }
      var staged=(typeof TASKS!=='undefined')?TASKS.length:0;
      var by={}; if(typeof TASKS!=='undefined') TASKS.forEach(function(t){ by[t.action]=(by[t.action]||0)+1; });
      var order=['upgrade','find-versions','fix','accept','suppress','triage','revert','reapply'];
      Object.keys(by).forEach(function(a){ if(order.indexOf(a)<0) order.push(a); });
      var chips=order.filter(function(a){return by[a];}).map(function(a){
        return '<span class="rl-task-act rl-task-'+a+'">'+(TASK_ICON[a]||'')+
          ' <span class="pkg-ghost-cnt">'+by[a]+'</span> '+(ACT_LABEL[a]||a)+'</span>';
      }).join('');
      var sum = staged
        ? '<div class="pkg-ghost-sum">'+chips+'</div>'
        : '<div>No decisions staged \\u2014 drag a card onto the plan bar to stage one.</div>';
      g.innerHTML=check+'<h3>All set</h3>'+
        '<div>You reviewed all '+n+' package'+(n===1?'':'s')+'.</div>'+sum+
        '<button type="button" class="rl-plan-exec"'+(staged?'':' disabled')+'>Execute plan</button>';
    }
    // a package is "decided" once a task referencing its purl sits in the plan bar (TASKS)
    function decidedSet(){ var s={}; if(typeof TASKS!=='undefined') TASKS.forEach(function(t){ if(t.purl) s[t.purl]=1; }); return s; }
    function actionFor(purl){ var a=''; if(typeof TASKS!=='undefined') TASKS.forEach(function(t){ if(t.purl===purl) a=t.action; }); return a; }
    function markDecided(){
      deck.forEach(function(rec){
        var a=actionFor(rec.purl), el=rec.el; rec.decided=!!a;
        if(!el) return;                                  // not mounted (virtualized) -> ringed on next mount
        if(a){ el.classList.add('pkg-decided'); el.setAttribute('data-rl-zone', a); }  // ring it in the action's colour
        else { el.classList.remove('pkg-decided'); el.removeAttribute('data-rl-zone'); }
      });
    }
    function nextUndecided(from){ var d=decidedSet(); for(var i=from;i<deck.length;i++){ if(!d[deck[i].purl]) return i; } return deck.length; }
    function saveState(){ try{ sessionStorage.setItem('rl_plan', JSON.stringify({active:active,idx:idx})); }catch(e){} }
    function setActive(el, block, dir){
      var already = el && el.classList.contains('pkg-active');   // re-selecting the same card?
      Array.prototype.forEach.call(pkgs.querySelectorAll('.pkg-active'),
        function(c){ if(c!==el) c.classList.remove('pkg-active','pkg-slide-l','pkg-slide-r'); });
      // real cards align to their TOP (the drag handle is there; tall cards must not open mid-card);
      // the dashed end card centers between the arrows. scroll-margin-top (CSS) clears the top chrome.
      if(el){
        if(!already){                                   // animate ONLY on a real card change (no blink re-selecting)
          el.classList.add('pkg-active'); void el.offsetWidth;   // reflow restarts the slide animation
          el.classList.add(dir<0?'pkg-slide-l':'pkg-slide-r');
        }
        el.scrollIntoView({block:block||'start'});
      }
    }
    function goTo(i){
      var max=deck.length, prev=idx;             // index == max -> the dashed end card
      idx=Math.max(0,Math.min(i,max));
      var dir = idx<prev ? -1 : 1;
      document.body.classList.toggle('rl-plan-end', idx>=max);   // hide Auto-sort on the end card
      if(idx>=max){ renderGhost(); setActive(ghost,'center',dir); }
      else { var el=window.RL_DECK?window.RL_DECK.planningMount(deck[idx]):deck[idx].el; setActive(el,'start',dir); }
      markDecided();                                             // ring the freshly focused (now mounted) card
      if(prevB) prevB.disabled=idx<=0;
      if(nextB) nextB.disabled=idx>=max;
      if(prog) prog.textContent=(idx>=max?'Done':(idx+1)+' / '+max);
      saveState();
    }
    function onStaged(){ if(!active) return; markDecided(); if(autoRunning) return; goTo(nextUndecided(idx+1)); }   // auto-advance (Auto-sort drives its own pacing)
    // --- Auto-sort: classify each failed package by its reason and play it into a bucket ---
    function classify(rec){
      var cat=rec.cat||'', up=rec.upgrade||'', danger=rec.danger==='1';
      if(cat==='governance') return {zone:'accept'};          // freshness / governance blocks
      // A transitive package can't be upgraded/fixed through the manifest -> never route it to an
      // upgrade/fix bucket; send it to Triage (remediate the direct dependency that introduces it).
      if(rec.act==='transitive') return {zone:'triage'};
      if(cat==='vuln' && up && !danger) return {zone:'upgrade', target:up};  // a safe resolving version exists
      return {zone:'triage'};                                  // malware, policy, license, no-fix vulns -> AI
    }
    function stageForCard(rec, c){
      var purl=rec.purl||'', mid=rec.manifest||'', lbl=shortP(purl), act=rec.act||'';
      if(c.zone==='upgrade'&&c.target){ stageTasks([{kind:'version',target:c.target,purl:purl,manifest:mid,label:lbl,act:act}],'upgrade'); }
      else { stageTasks([{kind:'package',target:'',purl:purl,manifest:mid,label:lbl,act:act}], c.zone); }
    }
    function flashZone(zone, cb){
      var bar=document.querySelector('.rl-bar'), z=bar&&bar.querySelector('.rl-zone-'+zone);
      if(!z){ cb&&cb(); return; }
      z.classList.add('rl-zone-fire');
      setTimeout(function(){ z.classList.remove('rl-zone-fire'); cb&&cb(); }, 1000);
    }
    // keyboard shortcut -> stage the focused card into a bucket (mirrors the drop handler, incl.
    // the Upgrade approved-version requirement + malware danger modal).
    function keyStage(rec, zone){
      if(!rec) return;
      flashZone(zone);                                   // same bucket-glow feedback as a drop/Auto-sort
      if(zone==='upgrade'){
        var up=rec.upgrade||'';
        if(!up){ toast('No approved version to upgrade to','err'); return; }
        var go=function(){ stageForCard(rec,{zone:'upgrade',target:up}); };
        if(rec.danger==='1' && typeof dangerModal==='function') dangerModal(up, go); else go();
        return;
      }
      stageForCard(rec,{zone:zone});
    }
    function setAutoUI(on){
      var b=document.querySelector('.rl-bar-auto');
      if(b){ b.classList.toggle('is-running',on);
        b.innerHTML=(on?window.RL_ICO.stopsq:window.RL_ICO.ffwd)+'<span class="rl-auto-lbl">'+(on?'Stop':'Auto-sort')+'</span>';
        b.title=(on?'Stop auto-sort':'Auto-sort every flagged package into a bucket'); }
      var bar=document.querySelector('.rl-bar'); if(bar) bar.classList.toggle('rl-bar-autorun',on);
    }
    function stopAuto(done){
      autoRunning=false; if(autoTimer){ clearTimeout(autoTimer); autoTimer=null; } setAutoUI(false);
      if(done) toast('Auto-sort complete \\u2014 review the buckets and Execute','ok');
    }
    function stepFrom(){
      if(!autoRunning) return;
      var i=nextUndecided(0);                                             // always the first still-undecided card
      if(i>=deck.length){ goTo(deck.length); stopAuto(true); return; }   // none left -> end card, done
      goTo(i);                                                            // bring it into focus (slides in)
      var card=deck[i], c=classify(card);
      autoTimer=setTimeout(function(){                                    // let the card settle so it reads, then
        if(!autoRunning) return;
        try{ flashZone(c.zone); stageForCard(card,c); }catch(e){}        // bucket + card glow together
        autoTimer=setTimeout(stepFrom, 1100);                            // hold, then the next undecided card
      }, 700);
    }
    function startAuto(){
      if(!active) enterPlanning(deckFromTable(false), true);
      if(!deck.length){ toast('Nothing to auto-sort','err'); return; }
      if(autoRunning) return;
      autoRunning=true; setAutoUI(true);
      stepFrom();                                                         // begin at the first undecided card
    }
    function enterPlanning(d, silent){
      deck=d||[]; active=true; idx=0;
      document.body.classList.add('rl-planning');
      if(typeof renderBar==='function') renderBar();   // ensure the plan bar (with Auto-sort) is built + shown
      goTo(0);
      if(!silent) toast(deck.length?('Planning mode \\u2014 '+deck.length+' package'+(deck.length===1?'':'s')+' to review'):'Planning mode \\u2014 nothing needs attention','ok');
    }
    function exitPlanning(){
      if(!active) return;
      stopAuto(false);                                 // halt any in-progress Auto-sort
      active=false;
      document.body.classList.remove('rl-planning','rl-plan-end');
      Array.prototype.forEach.call(pkgs.querySelectorAll('.pkg-active'),function(c){c.classList.remove('pkg-active','pkg-slide-l','pkg-slide-r');});
      // the action-colour ring is a planning-only overlay -> clear it so none linger in the normal report.
      Array.prototype.forEach.call(pkgs.querySelectorAll('.pkg-decided'),function(c){c.classList.remove('pkg-decided'); c.removeAttribute('data-rl-zone');});
      if(ghost&&ghost.parentNode){ ghost.parentNode.removeChild(ghost); } ghost=null;  // don't leave the end card in the normal report
      if(window.RL_DECK) window.RL_DECK.planningEnd();   // remove the single planning-mounted card + restore windowing
      saveState();
      if(typeof renderBar==='function') renderBar();   // restore the bar's natural visibility
    }
    function planFromTable(visibleOnly){ enterPlanning(deckFromTable(visibleOnly)); }
    window.rlPlanFromTable=planFromTable;               // kebab (false) + table button (true)
    window.rlExitPlanning=exitPlanning;                 // so an out-of-band jump (scrollToRec) can leave planning cleanly

    if(prevB) prevB.addEventListener('click',function(){ goTo(idx-1); });
    if(nextB) nextB.addEventListener('click',function(){ goTo(idx+1); });
    var exitBtn=document.getElementById('rl-exit-plan');
    if(exitBtn) exitBtn.addEventListener('click',exitPlanning);
    var tableBtn=document.getElementById('assess-plan');
    if(tableBtn) tableBtn.addEventListener('click',function(){ planFromTable(true); });
    document.addEventListener('click',function(e){
      if(e.target.closest('.rl-plan-exec')){
        var ex=document.querySelector('.rl-bar-exec'); if(ex) ex.click();   // execute the staged plan
        // if it actually started executing, leave planning mode and open the maximized execution view
        if(typeof planMode==='function'&&planMode()==='track'){
          exitPlanning(); if(typeof setBarMax==='function') setBarMax(true); }
        return; }
      if(e.target.closest('.rl-bar-auto')){ if(autoRunning) stopAuto(false); else startAuto(); }
    });
    var ZONE_KEYS={a:'accept',t:'triage',u:'upgrade',f:'fix'};   // single-key bucket shortcuts (planning only)
    document.addEventListener('keydown',function(e){
      if(!active) return;
      if(e.key==='ArrowLeft'){ e.preventDefault(); goTo(idx-1); return; }
      if(e.key==='ArrowRight'){ e.preventDefault(); goTo(idx+1); return; }
      if(e.key==='Escape'){ exitPlanning(); return; }
      if(e.metaKey||e.ctrlKey||e.altKey) return;                 // let real shortcuts through
      var tg=e.target, tag=(tg&&tg.tagName||'').toLowerCase();   // don't hijack typing or autosort
      if(tag==='input'||tag==='textarea'||tag==='select'||(tg&&tg.isContentEditable)||autoRunning) return;
      if(idx>=deck.length) return;                               // end card -> no focused package
      var zone=ZONE_KEYS[(e.key||'').toLowerCase()];
      if(!zone) return;
      e.preventDefault(); keyStage(deck[idx], zone);
    });
    // touch swipe (left = next, right = prev); touch-only so it never fights the card's mouse drag
    var tsx=0,tsy=0,tst=0;
    document.addEventListener('touchstart',function(e){ if(!active||e.touches.length!==1) return;
      var t=e.touches[0]; tsx=t.clientX; tsy=t.clientY; tst=Date.now(); },{passive:true});
    document.addEventListener('touchend',function(e){ if(!active) return;
      var t=e.changedTouches[0], dx=t.clientX-tsx, dy=t.clientY-tsy;
      if(Date.now()-tst<600 && Math.abs(dx)>60 && Math.abs(dx)>Math.abs(dy)*1.5){ goTo(idx+(dx<0?1:-1)); } },{passive:true});
    // auto-advance: when a decision is staged for the focused card, mark it and move to the next undecided
    if(typeof stageTasks==='function'){ var _origStage=stageTasks;
      stageTasks=function(){ var r=_origStage.apply(this,arguments); try{onStaged();}catch(e){} return r; }; }
    // remember position within the session (survives a report reload)
    try{ var st=JSON.parse(sessionStorage.getItem('rl_plan')||'null');
      if(st&&st.active){ enterPlanning(deckFromTable(false), true); goTo(Math.max(0,st.idx||0)); } }catch(e){}
  })();

  // Read-only preview (alternate version) CVE checkboxes: native indeterminate (dash) + disabled,
  // signalling "not applicable" without a custom overlay. (indeterminate is a JS-only property.)
  function _initPrevChk(root){ Array.prototype.forEach.call(
    root.querySelectorAll('.pkg-vpanel-preview .rl-cve-check, .pkg-vpanel-preview .rl-cve-all'),
    function(c){ c.indeterminate=true; }); }
  _initPrevChk(document);
  if(window.RL_CARD_INITS) window.RL_CARD_INITS.push(_initPrevChk);   // set the dash state per mounted card

  // --- bulk selection in the CVE table ---
  function blockOf(el){ return el.closest('.rl-cve-block'); }
  function checksIn(b){ return Array.prototype.slice.call(b.querySelectorAll('.rl-cve-check')); }
  function dataFromCheck(c){
    var card=c.closest&&c.closest('.pkg-card');   // bulk is per-cve-block = per-card -> read its act level
    return {kind:'cve',target:c.getAttribute('data-rl-target')||'',purl:c.getAttribute('data-rl-purl')||'',
            manifest:c.getAttribute('data-rl-manifest')||'',label:c.getAttribute('data-rl-label')||'',
            act:card?(card.getAttribute('data-rl-act')||''):''};
  }
  function selectedIn(b){ return checksIn(b).filter(function(c){return c.checked;}).map(dataFromCheck); }
  function updateBulk(b){
    if(!b)return;
    var checks=checksIn(b), n=checks.filter(function(c){return c.checked;}).length;
    var all=b.querySelector('.rl-cve-all');
    if(all){ all.checked=n>0&&n===checks.length; all.indeterminate=n>0&&n<checks.length; }
    var row=b.querySelector('.rl-bulk-row');
    if(row){ row.hidden=n===0; var c=row.querySelector('.rl-bulk-count'); if(c)c.textContent=n+' selected'; }
  }
  document.addEventListener('change',function(e){
    if(e.target.classList.contains('rl-cve-all')){
      var b=blockOf(e.target), on=e.target.checked;
      checksIn(b).forEach(function(c){c.checked=on;}); updateBulk(b);
    } else if(e.target.classList.contains('rl-cve-check')){ updateBulk(blockOf(e.target)); }
  });
  document.addEventListener('click',function(e){
    var ba=e.target.closest('.rl-bulk [data-rl-bulk]'); if(!ba)return;
    var b=blockOf(ba), act=ba.getAttribute('data-rl-bulk');
    if(act==='clear'){ checksIn(b).forEach(function(c){c.checked=false;}); updateBulk(b); return; }
    var list=selectedIn(b); if(!list.length)return;
    if(act==='ask'){ openModal(list); } else { stageTasks(list,act); }
  });

  // Reveal a card the packages filter has hidden (clean packages drop out under "All issues", a
  // manifest filter can hide others), then smooth-scroll to it and flash it. Shared by EVERY
  // in-page jump so a link never silently no-ops on a filtered-out target. `el` is the card or any
  // node inside it.
  window.rlRevealAndScroll=function(el){ if(!el)return;
    var card=(el.closest&&el.closest('.pkg-card'))||el;
    if(card.hidden||el.offsetParent===null){
      // switch to "All packages" (shows every card); clear a manifest filter too, in case that hid it
      var allb=document.querySelector('.assess-seg-btn[data-assess="__all__"]');
      if(allb&&!allb.classList.contains('active')) allb.click();
      var mf=document.getElementById('manifest-filter'); if(mf&&mf.value){ mf.value=''; if(mf.onchange)mf.onchange(); mf.dispatchEvent(new Event('change')); }
      var sa=document.getElementById('rl-diff-showall');
      if(sa&&window.__diffScope&&window.__diffScope.on) sa.click();
    }
    requestAnimationFrame(function(){ (card||el).scrollIntoView({behavior:'smooth',block:'start'});
      var fc=(el.closest&&el.closest('.pkg-card'))||card;
      if(fc&&fc.classList){ fc.classList.remove('rl-flash'); void fc.offsetWidth; fc.classList.add('rl-flash'); } });
  };
  // Model-path reveal: when the target card may be virtualized (not a live DOM node), reveal it by its
  // Deck record -- clear any filter hiding it, then scroll-to-index (which mounts + flashes it).
  window.rlRevealRec=function(rec){ if(!rec||!window.RL_DECK)return;
    if(rec.hidden){
      var allb=document.querySelector('.assess-seg-btn[data-assess="__all__"]');
      if(allb&&!allb.classList.contains('active')) allb.click();   // -> applyFilters -> setVisible unhides it
      var mf=document.getElementById('manifest-filter'); if(mf&&mf.value){ mf.value=''; mf.dispatchEvent(new Event('change')); }
      // Same third reducer as rlRevealAndScroll: a diff's changed-only scope keeps an unchanged
      // record hidden after both releases above. Toggle-guarded click on the real control.
      var sa=document.getElementById('rl-diff-showall');
      if(sa&&window.__diffScope&&window.__diffScope.on) sa.click();
    }
    window.RL_DECK.scrollToRec(rec,true);
  };
  // --- jump links in chat answers AND codefix explanations (rl-pkg:<purl> -> the package card) ---
  document.addEventListener('click',function(e){
    var j=e.target.closest('.rl-jump'); if(!j)return; e.preventDefault();
    // If the link is inside a modal (e.g. the reachability evidence browser), close it first so the
    // target card is actually visible; drop the scroll-lock immediately so the jump can scroll.
    var bk=j.closest('.rl-amodal-bk'); if(bk){ bk.remove(); document.documentElement.classList.remove('rl-scroll-lock'); }
    var purl=(j.getAttribute('data-purl')||''); if(!purl)return;
    if(window.RL_DECK){
      var rec=window.RL_DECK.find(purl);
      if(!rec){ toast('That package is not shown in this report','err'); return; }
      window.rlRevealRec(rec); return;
    }
    // Encoding-insensitive base match (decode %-escapes) so a decoded scoped-npm link resolves too.
    var nb=function(p){ var b=(p||'').split('?')[0]; try{ return decodeURIComponent(b); }catch(e){ return b.replace(/%40/gi,'@'); } };
    var base=nb(purl);
    var cards=document.querySelectorAll('.pkg-card[data-purl]'), card=null;
    for(var i=0;i<cards.length;i++){ if(nb(cards[i].getAttribute('data-purl'))===base){ card=cards[i]; break; } }
    if(!card){ toast('That package is not shown in this report','err'); return; }
    window.rlRevealAndScroll(card);
  });
  // --- in-page anchor jumps (e.g. the "via" link on a transitive CVE row -> its source package
  // card). Intercepted so every jump behaves the same: a package-card target ALWAYS goes through the
  // shared reveal (smooth scroll + flash) -- native anchor nav on a visible card was an instant,
  // glowless teleport that also ignored the card's scroll-margin-top (the target <a id> sits inside
  // the card). Non-card anchors keep native behaviour unless the target is hidden.
  document.addEventListener('click',function(e){
    var a=e.target.closest('a[href^="#"]'); if(!a)return;
    var id=a.getAttribute('href').slice(1); if(!id)return;   // skip bare href="#" (handled elsewhere)
    // A card anchor is ALWAYS routed through the Deck (whether or not something with that id is currently
    // mounted), so the browser's native anchor scroll never fights the virtualizer. In a small (baked)
    // report findByAnchor is empty, so this falls through to the element path below.
    if(window.RL_DECK){
      var rec=window.RL_DECK.findByAnchor(id);
      if(rec){ e.preventDefault(); window.rlRevealRec(rec); return; }
    }
    var t=document.getElementById(id); if(!t)return;
    var card=(t.closest&&t.closest('.pkg-card'))||null;
    if(card||t.hidden||t.offsetParent===null){ e.preventDefault(); window.rlRevealAndScroll(t); }
  });

  // --- per-card "Ask an AI" button -> open a generic chat about the component ---
  document.addEventListener('click',function(e){
    var a=e.target.closest('.rl-ask-pkg'); if(!a)return; e.preventDefault();
    openChat([{kind:'package',target:'',purl:a.getAttribute('data-rl-purl')||'',
               manifest:a.getAttribute('data-rl-manifest')||'',label:a.getAttribute('data-rl-label')||''}]);
  });
})();
"""

# ---------------------------------------------------------------------------
# Scan-profile editor — gear (⚙) opens a form that reads/writes the project's
# custom rl-profile.json via the bridge's GET/POST /profile. No AI in the loop.
# ---------------------------------------------------------------------------

_PROFILE_CSS = """
.pf-back{position:fixed;inset:0;z-index:210;background:rgba(0,0,0,.5);display:flex;
  align-items:center;justify-content:center;padding:24px;}
.pf-modal{width:min(820px,96vw);height:min(680px,88vh);display:flex;flex-direction:column;
  background:var(--surface);border:1px solid var(--border);border-radius:12px;
  box-shadow:0 18px 50px rgba(0,0,0,.42);overflow:hidden;}
.pf-head{display:flex;align-items:flex-start;justify-content:space-between;gap:10px;padding:14px 18px 12px;
  border-bottom:1px solid var(--border);}
.pf-title{font-size:16px;font-weight:700;color:var(--text);}
.pf-path{font-size:11px;color:var(--text-muted);font-family:ui-monospace,Menlo,Consolas,monospace;
  word-break:break-all;margin-top:3px;}
.pf-x{background:none;border:none;line-height:0;cursor:pointer;color:var(--text-muted);
  padding:4px 6px;border-radius:5px;flex:0 0 auto;display:inline-flex;align-items:center;}
.pf-x:hover{background:var(--bg);color:var(--text);}
.pf-tabs{display:flex;gap:2px;flex-wrap:wrap;padding:0 14px;border-bottom:1px solid var(--border);}
.pf-tab{font:inherit;font-size:12.5px;font-weight:600;cursor:pointer;background:none;border:none;
  color:var(--text-muted);padding:9px 12px;border-bottom:2px solid transparent;margin-bottom:-1px;}
.pf-tab:hover{color:var(--text);}
.pf-tab.active{color:var(--link);border-bottom-color:var(--link);}
.pf-tabs.pf-tabs-fit{flex-wrap:nowrap;overflow:hidden;}
.pf-tabs.pf-tabs-fit .pf-tab{flex:0 0 auto;white-space:nowrap;}
.pf-tab.pf-tab-more{margin-left:auto;display:inline-flex;align-items:center;gap:3px;}
.pf-tab.pf-tab-more .rl-ico{transform:rotate(90deg);}
.pf-field.pf-var{gap:10px;}
.pf-field.pf-var .pf-cin{flex:1 1 auto;width:auto;min-width:0;font-family:ui-monospace,Menlo,Consolas,monospace;font-weight:600;}
.pf-field.pf-var .pf-del{flex:0 0 auto;}
.pf-secbody .pf-addbtn{margin-top:10px;}
.pf-secbody .pf-field .pf-csel,.pf-secbody .pf-field .pf-num{box-sizing:border-box;width:140px;height:30px;padding:5px 8px;border:1px solid var(--border);border-radius:6px;font-size:12px;font-weight:700;text-align:left;text-transform:none;color:var(--text);background:var(--bg);}
.pf-body{flex:1;overflow-y:auto;padding:18px;}
.pf-cin{width:100%;box-sizing:border-box;border:1px solid transparent;background:transparent;
  font:inherit;font-size:13px;color:var(--text);padding:4px 6px;border-radius:5px;}
.pf-cin:hover{border-color:var(--border);}
.pf-cin:focus{outline:none;border-color:var(--link);background:var(--surface);}
.pf-cta{display:block;resize:none;overflow:hidden;min-height:28px;line-height:1.45;font-family:inherit;}
.pf-idin{font-family:ui-monospace,Menlo,Consolas,monospace;font-weight:600;}
.pf-csel{border:1px solid var(--border);background:var(--bg);border-radius:5px;font:inherit;
  font-size:12px;padding:4px 6px;color:var(--text);text-transform:capitalize;cursor:pointer;max-width:100%;}
.pf-act{width:36px;text-align:center;}
.pf-del{border:none;background:none;color:var(--text-muted);cursor:pointer;padding:4px 6px;border-radius:5px;line-height:0;}
.pf-del svg{display:block;}
.pf-del:hover{background:rgba(176,74,47,.13);color:#b04a2f;}
.pf-norow td{color:var(--text-muted);font-style:italic;font-size:12px;padding:14px 10px;}
.pf-addbtn{border:1px dashed var(--border);background:none;color:var(--text-muted);font:inherit;
  font-size:12px;font-weight:600;cursor:pointer;padding:8px 12px;border-radius:7px;width:100%;
  margin-top:11px;transition:border-color .12s,color .12s;}
.pf-addbtn:hover{border-color:var(--link);color:var(--link);background:var(--bg);}
.pf-gridwrap{border:1px solid var(--border);border-radius:9px;overflow:hidden;}
.pf-grid{width:100%;border-collapse:collapse;table-layout:fixed;font-size:13px;}
.pf-grid thead th{text-align:left;font-size:10px;font-weight:700;text-transform:uppercase;
  letter-spacing:.05em;color:var(--text-muted);background:var(--surface-alt);
  padding:9px 10px;border-bottom:1px solid var(--border);}
.pf-grid tbody td{padding:5px 8px;border-bottom:1px solid var(--border-faint);vertical-align:top;
  overflow:hidden;text-overflow:ellipsis;}
.pf-grid tbody tr:last-child td{border-bottom:none;}
.pf-grid tbody tr:hover td{background:var(--bg);}
.pf-grid td:has(.pf-cta){overflow:visible;}
/* icon-only cells (chevron toggle, trash button) hold an SVG a hair wider than their content
   box -- the base text-overflow:ellipsis then paints a stray "..." beside the icon. Opt them out. */
.pf-grid td.pf-togc,.pf-grid td.pf-act{overflow:visible;text-overflow:clip;}
.pf-grid .pf-norow td{text-align:center;}
.pf-grid .pf-ctr{text-align:center;}
.pf-grid tr.pf-arow td{vertical-align:middle;}
.pf-grid tr.pf-arow td.pf-togc{padding:5px 8px;}
.pf-grid td.pf-togc{cursor:pointer;color:var(--text-muted);text-align:center;user-select:none;padding-top:9px;}
.pf-grid td.pf-togc:hover{color:var(--text);}
.pf-chev{display:inline-block;font-size:.65rem;transition:transform .12s;}
.pf-arow.open .pf-chev{transform:rotate(90deg);}
.pf-grid tr.pf-det>td{background:var(--bg);padding:0;}
.pf-grid tr.pf-det .pf-detform{display:flex;flex-direction:column;gap:10px;padding:2px 12px 12px;max-width:560px;}
.pf-dl{display:flex;flex-direction:column;gap:3px;font-size:11px;font-weight:600;color:var(--text-muted);}
.pf-dl .pf-cin{border:1px solid var(--border);background:var(--surface);font-weight:400;color:var(--text);}
.pf-dwhen{font-size:11.5px;color:var(--text-muted);padding-top:1px;}
.pf-dwk{font-weight:700;text-transform:uppercase;font-size:10px;letter-spacing:.04em;margin-right:7px;}
.pf-tag{display:inline-block;font-size:11px;font-weight:600;padding:1px 9px;border-radius:10px;
  background:var(--bg);border:1px solid var(--border);color:var(--text);text-transform:capitalize;}
.pf-form{display:flex;flex-direction:column;gap:18px;max-width:460px;}
.pf-field{display:flex;align-items:center;justify-content:space-between;gap:18px;}
.pf-flabel{font-size:13px;font-weight:600;color:var(--text);}
.pf-flabel span{display:block;font-weight:400;font-size:11px;color:var(--text-muted);margin-top:2px;}
.pf-num{width:84px;font:inherit;font-size:14px;color:var(--text);background:var(--bg);
  border:1px solid var(--border);border-radius:7px;padding:7px 9px;text-align:center;}
.pf-note{font-size:11.5px;color:var(--text-muted);margin-bottom:12px;font-style:italic;}
.pf-tmcards{display:grid;grid-template-columns:repeat(2,1fr);gap:9px;margin-bottom:12px;}
.pf-tmcard{text-align:left;border:1px solid var(--border);background:var(--surface);border-radius:8px;
  padding:10px 12px;cursor:pointer;font:inherit;transition:border-color .12s,background .12s;}
.pf-tmcard:hover{border-color:var(--link);}
.pf-tmcard.on{border-color:var(--link);background:color-mix(in srgb,var(--link) 8%,var(--surface));box-shadow:0 0 0 1px var(--link) inset;}
.pf-tmc-t{font-size:12.5px;font-weight:650;color:var(--text);margin-bottom:2px;}
.pf-tmc-h{font-size:11px;color:var(--text-muted);line-height:1.35;}
.pf-tmta{width:100%;box-sizing:border-box;min-height:150px;line-height:1.5;resize:vertical;}
.pf-tmfoot{display:flex;justify-content:flex-end;margin-top:9px;}
.pf-on{color:#16794a;font-weight:700;font-size:11px;text-transform:uppercase;}
.pf-off{color:var(--text-muted);font-size:11px;text-transform:uppercase;}
.pf-foot{display:flex;justify-content:flex-end;gap:9px;padding:13px 18px;border-top:1px solid var(--border);}
.pf-cancel,.pf-save{font:inherit;font-size:13px;font-weight:600;border-radius:7px;padding:8px 16px;cursor:pointer;}
.pf-cancel{background:var(--surface);color:var(--text);border:1px solid var(--border);}
.pf-save{background:var(--primary);color:var(--primary-fg);border:1px solid var(--primary);}
.pf-save:hover{filter:brightness(.92);}
.pf-modal.pf-modal-create{height:auto;max-height:88vh;}
.pf-empty{display:flex;flex-direction:column;align-items:center;justify-content:center;text-align:center;
  gap:11px;padding:36px 28px 40px;min-height:180px;}
.pf-empty-t{font-size:16px;font-weight:700;color:var(--text);}
.pf-empty-d{font-size:13px;color:var(--text-muted);line-height:1.6;max-width:430px;}
.pf-empty-d code{font-size:11.5px;font-family:ui-monospace,Menlo,Consolas,monospace;color:var(--text);}
.pf-create{font:inherit;font-size:14px;font-weight:600;border-radius:8px;padding:10px 22px;cursor:pointer;
  margin-top:6px;background:var(--primary);color:var(--primary-fg);border:1px solid var(--primary);}
.pf-create:hover{filter:brightness(.92);}
/* "Start from a preset" cards (create mode only) */
.pf-presets{display:flex;flex-direction:column;gap:9px;width:100%;max-width:460px;margin-top:4px;}
.pf-preset{font:inherit;text-align:left;display:flex;flex-direction:column;gap:3px;cursor:pointer;
  background:var(--surface);border:1px solid var(--border);border-radius:9px;padding:11px 13px;
  transition:border-color .12s,background .12s,box-shadow .12s;}
.pf-preset:hover{border-color:var(--link);background:var(--bg);box-shadow:0 2px 8px var(--shadow);}
.pf-preset-name{font-size:13.5px;font-weight:700;color:var(--text);display:flex;align-items:center;gap:8px;}
.pf-preset-badge{font-size:9.5px;font-weight:700;text-transform:uppercase;letter-spacing:.04em;color:var(--text-muted);
  background:var(--bg);border:1px solid var(--border);border-radius:5px;padding:1px 6px;}
.pf-preset-info{font-size:11.5px;color:var(--text-muted);line-height:1.5;}
.pf-ai{font:inherit;font-size:13px;font-weight:600;border-radius:7px;padding:8px 14px;cursor:pointer;
  margin-right:auto;background:var(--surface);color:var(--link);border:1px solid var(--border);
  display:inline-flex;align-items:center;gap:6px;}
.pf-ai:hover{border-color:var(--link);background:var(--bg);}
.pf-chatback{font:inherit;font-size:13px;font-weight:600;border-radius:7px;padding:8px 14px;cursor:pointer;
  margin-right:auto;background:var(--surface);color:var(--text);border:1px solid var(--border);}
.pf-chatback:hover{border-color:var(--link);color:var(--link);}
/* Chat reuses the dock-chat classes (rl-chat-log/-quick/-input, rl-chip, rl-msg/rl-bubble)
   so it looks identical; only the container + the editor-specific Apply button are custom. */
.pf-body.pf-chatbody{padding:0;display:flex;flex-direction:column;}
.pf-cintro{padding:12px 14px 2px;font-size:12px;color:var(--text-muted);line-height:1.5;}
.pf-secs{display:flex;flex-direction:column;gap:14px;}
.pf-sec{border:1px solid var(--border);border-radius:10px;overflow:hidden;background:var(--surface);}
.pf-sechd{display:flex;align-items:center;justify-content:space-between;gap:14px;padding:12px 15px;}
.pf-sec.pf-secoff .pf-sechd{opacity:.72;}
.pf-secname{font-size:13.5px;font-weight:700;color:var(--text);}
.pf-secname span{display:block;font-weight:400;font-size:11px;color:var(--text-muted);margin-top:2px;}
.pf-secbody{border-top:1px solid var(--border-faint);padding:4px 15px 12px;display:flex;flex-direction:column;}
.pf-sec.pf-secoff .pf-secbody{opacity:.42;pointer-events:none;}
.pf-secbody .pf-field{padding:8px 0;border-bottom:1px solid var(--border-faint);}
.pf-secbody .pf-field:last-child{border-bottom:none;}
.pf-subhd{font-size:10.5px;font-weight:700;text-transform:uppercase;letter-spacing:.05em;
  color:var(--text-muted);margin:12px 0 0;}
.pf-sev{border:1px solid var(--border);border-radius:6px;font:inherit;font-size:12px;font-weight:700;
  padding:5px 8px;text-transform:capitalize;cursor:pointer;min-width:104px;flex:0 0 auto;}
.pf-sev:focus{outline:none;box-shadow:0 0 0 2px var(--link);}
.pf-sev:disabled{opacity:.4;cursor:not-allowed;filter:saturate(.5);}
.pf-sev[data-sev="default"]{color:var(--text-muted);background:var(--bg);border-color:var(--border);}
.pf-sev[data-sev="pass"]{color:var(--badge-pass-text);background:var(--badge-pass-bg);border-color:var(--badge-pass-text);}
.pf-sev[data-sev="warning"]{color:var(--badge-warn-text);background:var(--badge-warn-bg);border-color:var(--badge-warn-text);}
.pf-sev[data-sev="fail"]{color:var(--badge-fail-text);background:var(--badge-fail-bg);border-color:var(--badge-fail-text);}
.pf-switch{position:relative;display:inline-block;width:38px;height:21px;flex:0 0 auto;cursor:pointer;}
.pf-switch input{opacity:0;width:0;height:0;position:absolute;}
.pf-slider{position:absolute;inset:0;background:var(--border);border-radius:21px;transition:background .15s;}
.pf-slider:before{content:"";position:absolute;height:15px;width:15px;left:3px;top:3px;background:#fff;
  border-radius:50%;transition:transform .15s;box-shadow:0 1px 2px rgba(0,0,0,.3);}
.pf-switch input:checked+.pf-slider{background:#16794a;}
.pf-switch input:checked+.pf-slider:before{transform:translateX(17px);}
"""

_PROFILE_JS = """
(function(){
  var PORT=window.RL_BRIDGE_PORT||7357,
      BASE=(location.protocol==='http:'||location.protocol==='https:')?location.origin:'http://127.0.0.1:'+PORT;
  function esc(s){return String(s==null?'':s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');}
  function toast(msg,ok){ var t=document.createElement('div'); t.className='rl-toast rl-toast-show '+(ok?'rl-toast-ok':'rl-toast-err'); t.innerHTML='<span class="rl-toast-ico">'+((ok?window.RL_ICO.ok_circle:window.RL_ICO.err_circle)||'')+'</span><span class="rl-toast-msg">'+esc(msg)+'</span>'; document.body.appendChild(t); var dur=Math.min(Math.max(ok?2800:4200,(msg||'').length*60),11000); setTimeout(function(){t.remove();},dur); }
  function getPath(o,p){ var s=p.split('.'); for(var i=0;i<s.length&&o!=null;i++) o=o[s[i]]; return o; }
  function setPath(o,p,v){ var s=p.split('.'); for(var i=0;i<s.length-1;i++){ if(o[s[i]]==null) o[s[i]]={}; o=o[s[i]]; } o[s[s.length-1]]=v; }
  function deletePath(o,p){ var s=p.split('.'); for(var i=0;i<s.length-1;i++){ if(o[s[i]]==null)return; o=o[s[i]]; } delete o[s[s.length-1]]; }
  function nowISO(){ try{ return new Date().toISOString(); }catch(e){ return ''; } }
  var CATS=['secrets','licenses','vulnerabilities','hardening','tampering','malware','governance'];
  var GOV_KINDS=['allow','block','private'], AI_PATH='configuration.policy.ai_code_intent';
  var origGateSig='', tabsObserver=null, moreMenu=null;
  var TARGET_PATH='configuration.target', ENV_PATH='configuration.environment', envRows=[], lastTarget=null, origPlatSig='';
  var TARGET_LABELS={linux:'Linux',macos:'macOS',windows:'Windows',cp:'CPython',pp:'PyPy',jy:'Jython',ip:'IronPython',py:'Generic Python'};
  var back=null, prof=null, accRows=[], ovRows=[], activeTab='target', mode='edit', isNew=false, profPath='';
  var origOvSig='';  // overrides signature as loaded -> diffed on save to decide if a re-scan is needed
  var origModel='';  // threat model as loaded -> diffed on save to decide if a re-triage is needed
  var origAssessSig='';  // disabled-category signature as loaded -> diffed on save (a disabled category
                         // changes scanner output, exactly like an override, so it needs a re-scan)
  // "Start from a preset" (shown only in create mode, when the project has no profile yet): the 3
  // predefined rl-protect profiles fetched from the bridge; presetPicked forces a re-scan on save
  // (a preset changes the whole gate policy, not just overrides, so ovSig-diffing wouldn't catch it).
  var PRESETS=[], presetsFetched=false, presetsLoading=false, presetPicked=false;
  // Normalised signature of the policy overrides (the disabled-policy entries). Order-independent
  // so a save only counts as an "overrides change" (needs re-scan) when a rule's disable actually differs.
  function ovSig(o){ o=o||{}; return Object.keys(o).sort().map(function(k){ var e=o[k]||{};
    return k+':'+(e.enabled===false?0:1)+':'+(e.blocker||'')+':'+((e.apply_to||[]).join(','))+':'+(e.patterns?e.patterns.join(','):'*'); }).join('|'); }
  // Order-independent signature of which assessment categories are turned OFF (assessments.<cat>.ignored).
  function assessSig(a){ a=a||{}; return Object.keys(a).filter(function(k){ return a[k]&&a[k].ignored; }).sort().join(','); }
  function gateSig(p){ p=p||{}; var gov=(p.governance||{}).community||{}, list=Array.isArray(gov.private)?gov.private:[];
    return (p.ai_code_intent===true?'1':'0')+'|'+list.map(function(r){ return ((r&&r.pattern)||'').trim(); }).filter(Boolean).sort().join(','); }
  function filledKeys(o){ o=(o&&typeof o==='object'&&!Array.isArray(o))?o:{}; return Object.keys(o).filter(function(k){ return o[k]!=null&&String(o[k]).trim()!==''; }).sort(); }
  function platSig(c){ c=c||{}; var t=c.target||{}, e=c.environment||{};
    return filledKeys(t).map(function(k){ return k+'='+t[k]; }).join(',')+'|'+filledKeys(e).map(function(k){ return k+'='+e[k]; }).join(','); }
  var chatTid='', chatPoll=null, chatMsgs=[], chatSig='', chatApplied={}, chatPrimed=false;
  var APP_PROFILE=false, appProfileWaits={}, appProfileSeq=0;
  window.addEventListener('message',function(e){ var d=e&&e.data;
    if(window.parent===window||!d||e.source!==window.parent)return;
    if(d.type==='spectra-profile-channel'){ APP_PROFILE=true; return; }
    if(d.type!=='spectra-profile-loaded'&&d.type!=='spectra-profile-saved')return;
    var fin=appProfileWaits[d.token]; if(!fin)return; delete appProfileWaits[d.token]; fin(d); });
  function appProfile(type,profile){ return new Promise(function(resolve){ var token='pf'+(++appProfileSeq);
    appProfileWaits[token]=resolve;
    try{ window.parent.postMessage({type:type,token:token,profile:profile||null},'*'); }catch(e){ delete appProfileWaits[token]; resolve({ok:false}); } }); }
  function close(){ chatStopPoll(); if(back){ if(tabsObserver){tabsObserver.disconnect();tabsObserver=null;} back.remove();back=null;moreMenu=null;prof=null;accRows=[];ovRows=[];chatMsgs=[];chatTid='';} }
  function cellIn(path,val,ph){ return '<input class="pf-cin" data-path="'+path+'" value="'+esc(val)+'" placeholder="'+esc(ph||'')+'">'; }
  function del(act,attrs){ return '<button class="pf-del" data-act="'+act+'" '+attrs+' title="Remove">'+window.RL_ICO.trash+'</button>'; }

  var ASSESS=[
    {key:'secrets',label:'Secrets',desc:'Hardcoded credentials, keys, and tokens.'},
    {key:'licenses',label:'Licenses',desc:'License compliance and obligation risks.'},
    {key:'vulnerabilities',label:'Vulnerabilities',desc:'Known CVEs in dependencies.',subs:[{fields:[
      {p:'detections.mandate',label:'Patching-mandated',hint:'CVEs under an active patching mandate'},
      {p:'detections.exploit',label:'Known exploit',hint:'CVEs with public exploits'},
      {p:'detections.malware',label:'Used in malware',hint:'CVEs seen in malware campaigns'},
      {p:'detections.critical',label:'Critical severity',hint:'CVSS score 9.0 or higher'}]}]},
    {key:'hardening',label:'Hardening',desc:'Missing build and runtime mitigations.'},
    {key:'tampering',label:'Tampering',desc:'Signs of package tampering.',subs:[{fields:[
      {p:'ml_hunting',label:'ML anomaly hunting',hint:'ML-based anomaly detections'}]}]},
    {key:'malware',label:'Malware',desc:'Malicious code and behavior detections.',subs:[
      {fields:[
        {p:'rl_analyst',label:'Analyst-vetted',hint:'Findings from RL analyst vetting'},
        {p:'rl_scanner',label:'Scanner',hint:'Findings from the RL scanner'},
        {p:'suspicious',label:'Suspicious',hint:'Findings from the RL scanner'}]},
      {title:'Dependency context',fields:[
        {p:'dependency.develop',label:'Development',hint:'Malicious dependency in a dev context'},
        {p:'dependency.release',label:'Release',hint:'Malicious dependency in a release context'}]},
      {title:'Malware types',fields:[
        {p:'detections.adware',label:'Adware'},
        {p:'detections.riskware',label:'Riskware'},
        {p:'detections.protestware',label:'Protestware'},
        {p:'detections.spam',label:'Spam'}]}]},
  ];
  function sevSel(path,val,dis){ var v=(val==null||val==='')?'default':val, list=['default','pass','warning','fail'];
    var o=list.map(function(s){return '<option value="'+s+'"'+(s===v?' selected':'')+'>'+(s==='default'?'Default':s)+'</option>';}).join('');
    return '<select class="pf-sev" data-path="'+path+'" data-sev="'+esc(v)+'"'+(dis?' disabled':'')+'>'+o+'</select>'; }
  function assessSec(c){ var base='configuration.policy.assessments.'+c.key, ign=!!getPath(prof,base+'.ignored');
    var rows=(c.subs||[]).map(function(sub){
      var head=sub.title?'<div class="pf-subhd">'+esc(sub.title)+'</div>':'';
      return head+sub.fields.map(function(f){ var p=base+'.'+f.p;
        return '<div class="pf-field"><div class="pf-flabel">'+esc(f.label)+(f.hint?'<span>'+esc(f.hint)+'</span>':'')+'</div>'+sevSel(p,getPath(prof,p),ign)+'</div>';
      }).join('');
    }).join('');
    var body=rows?'<div class="pf-secbody">'+rows+'</div>':'';
    return '<div class="pf-sec'+(ign?' pf-secoff':'')+'">'
      +'<div class="pf-sechd"><div class="pf-secname">'+esc(c.label)+'<span>'+esc(c.desc)+'</span></div>'
      +'<label class="pf-switch" title="'+(ign?'Ignored \\u2014 click to enable':'Enabled \\u2014 click to ignore')+'"><input type="checkbox" class="pf-igntog" data-base="'+base+'"'+(ign?'':' checked')+'><span class="pf-slider"></span></label></div>'
      +body+'</div>'; }
  function aiTitle(on){ return on?'On \\u2014 click to turn off':'Off \\u2014 click to turn on'; }
  function aiSec(){ var on=getPath(prof,AI_PATH)===true;
    return '<div class="pf-sec'+(on?'':' pf-secoff')+'"><div class="pf-sechd"><div class="pf-secname">AI code review<span>Leverage AI to flag malicious packages.</span></div>'
      +'<label class="pf-switch" title="'+aiTitle(on)+'"><input type="checkbox" data-path="'+AI_PATH+'"'+(on?' checked':'')+'><span class="pf-slider"></span></label></div></div>'; }
  function targetLabel(v){ var s=String(v), i=s.indexOf(':'), b=i<0?s:s.slice(0,i); return (TARGET_LABELS[b]||b)+(i<0?'':' '+s.slice(i+1)); }
  function targetValue(key){ var t=getPath(prof,TARGET_PATH)||lastTarget||{}, v=t[key]; return v==null?'':String(v); }
  function targetSel(key,dis){ var cur=targetValue(key), list=((window.RL_TARGET_CHOICES||{})[key]||[]).slice();
    if(cur&&list.indexOf(cur)<0) list.unshift(cur);
    var o=(cur?'':'<option value="" selected></option>')+list.map(function(s){ return '<option value="'+esc(s)+'"'+(s===cur?' selected':'')+'>'+esc(targetLabel(s))+'</option>'; }).join('');
    return '<select class="pf-csel" data-path="'+TARGET_PATH+'.'+key+'"'+(dis?' disabled':'')+'>'+o+'</select>'; }
  function targetIn(key,dis){ return '<input type="text" class="pf-num" data-path="'+TARGET_PATH+'.'+key+'" value="'+esc(targetValue(key))+'"'+(dis?' disabled':'')+'>'; }
  function targetField(label,hint,control){ return '<div class="pf-field"><div class="pf-flabel">'+label+(hint?'<span>'+hint+'</span>':'')+'</div>'+control+'</div>'; }
  function targetTitle(on){ return on?'Set \\u2014 click to clear':'Not set \\u2014 click to set'; }
  function platformSec(){ var on=getPath(prof,TARGET_PATH)!=null, dis=!on;
    return '<div class="pf-sec'+(on?'':' pf-secoff')+'"><div class="pf-sechd"><div class="pf-secname">Python platform<span>Which build of each Python package is assessed.</span></div>'
      +'<label class="pf-switch" title="'+targetTitle(on)+'"><input type="checkbox" class="pf-igntog" data-base="'+TARGET_PATH+'"'+(on?' checked':'')+'><span class="pf-slider"></span></label></div>'
      +'<div class="pf-secbody">'+targetField('Python version','',targetIn('python',dis))+targetField('System','',targetSel('os',dis))+targetField('Architecture','',targetSel('arch',dis))
      +targetField('C library','Linux only',targetSel('libc',dis))+targetField('Runtime','',targetSel('implementation',dis))+targetField('ABI','optional',targetIn('abi',dis))+'</div></div>'; }
  function envSec(){ var rows=envRows.map(function(r,i){ return '<div class="pf-field pf-var"><input class="pf-cin pf-idin" data-env-i="'+i+'" data-env-field="name" value="'+esc(r.name)+'" placeholder="NAME"><input type="text" class="pf-num" data-env-i="'+i+'" data-env-field="value" value="'+esc(r.value)+'" placeholder="value">'+del('env-rm','data-i="'+i+'"')+'</div>'; }).join('');
    return '<div class="pf-sec"><div class="pf-sechd"><div class="pf-secname">Manifest variables<span>Values for the variables your manifests reference.</span></div></div><div class="pf-secbody">'+rows+addBtn('env-add','+ Add variable')+'</div></div>'; }
  function renderPlatform(){ return '<div class="pf-secs">'+platformSec()+envSec()+'</div>'; }
  function renderAssess(){ return '<div class="pf-note">Per-category scan policy. Toggle a category off to ignore it entirely, or set the severity each detection type contributes \\u2014 leave it on Default to inherit the built-in scanner level.</div><div class="pf-secs">'+ASSESS.map(assessSec).join('')+aiSec()+'</div>'; }

  function renderFreshness(){
    var cb='configuration.policy.governance.community.';
    return '<div class="pf-form">'
      +'<div class="pf-field"><div class="pf-flabel">Minimum package age<span>days since the package first appeared</span></div><input type="number" min="0" class="pf-num" data-path="'+cb+'min_package_age" value="'+esc(getPath(prof,cb+'min_package_age'))+'"></div>'
      +'<div class="pf-field"><div class="pf-flabel">Minimum version age<span>days since this version was published</span></div><input type="number" min="0" class="pf-num" data-path="'+cb+'min_version_age" value="'+esc(getPath(prof,cb+'min_version_age'))+'"></div>'
      +'</div>';
  }
  function gridTable(cols,rows,emptyMsg){
    var cg='<colgroup>'+cols.map(function(c){return '<col style="width:'+c.w+'">';}).join('')+'</colgroup>';
    var th='<thead><tr>'+cols.map(function(c){return '<th'+(c.cls?' class="'+c.cls+'"':'')+'>'+esc(c.h||'')+'</th>';}).join('')+'</tr></thead>';
    var tb=rows||'<tr class="pf-norow"><td colspan="'+cols.length+'">'+esc(emptyMsg)+'</td></tr>';
    return '<div class="pf-gridwrap"><table class="pf-grid">'+cg+th+'<tbody>'+tb+'</tbody></table></div>';
  }
  function addBtn(act,label,attrs){ return '<button class="pf-addbtn" data-act="'+act+'" '+(attrs||'')+'>'+esc(label)+'</button>'; }
  function accIn(i,field,val,ph){ return '<input class="pf-cin" data-acc-i="'+i+'" data-acc-field="'+field+'" value="'+esc(val)+'" placeholder="'+esc(ph||'')+'">'; }
  function fmtTs(ts){ ts=ts||''; return ts?ts.slice(0,16).replace('T',' '):'\\u2014'; }
  function whenRow(ts){ return '<div class="pf-dwhen"><span class="pf-dwk">Added</span>'+esc(fmtTs(ts))+'</div>'; }
  function ovIn(i,field,val,ph,cls){ return '<input class="pf-cin'+(cls?' '+cls:'')+'" data-ov-i="'+i+'" data-ov-field="'+field+'" value="'+esc(val)+'" placeholder="'+esc(ph||'')+'">'; }
  function ovSev(i,val,dis){ var v=val||'fail';
    var o=['pass','fail'].map(function(s){return '<option'+(s===v?' selected':'')+'>'+s+'</option>';}).join('');
    // when the rule isn't enabled the blocker is moot -> disable the dropdown
    return '<select class="pf-sev" data-ov-i="'+i+'" data-ov-field="blocker" data-sev="'+esc(v)+'"'+(dis?' disabled':'')+'>'+o+'</select>'; }

  function renderGov(kind){
    var base='configuration.policy.governance.community.'+kind, list=getPath(prof,base)||[], ph=kind==='private'?'pkg:npm/@acme/*':'pkg:pypi/name@*';
    var rows=list.map(function(r,i){ var b=base+'.'+i+'.', a=r.audit||{};
      return '<tr class="pf-arow"><td class="pf-togc"><span class="pf-chev">'+window.RL_ICO.chev+'</span></td>'
        +'<td>'+cellIn(b+'pattern',r.pattern,ph)+'</td>'
        +'<td>'+cellIn(b+'audit.reason',a.reason,'why this rule exists')+'</td>'
        +'<td class="pf-act">'+del('gov-rm','data-list="'+kind+'" data-i="'+i+'"')+'</td></tr>'
        +'<tr class="pf-det" hidden><td></td><td colspan="3"><div class="pf-detform">'
          +'<label class="pf-dl">Author'+cellIn(b+'audit.author',a.author,'who added it')+'</label>'
          +whenRow(a.timestamp)
        +'</div></td></tr>';
    }).join('');
    var cols=[{h:'',w:'30px'},{h:'PURL pattern',w:'32%'},{h:'Reason',w:'auto'},{h:'',w:'40px',cls:'pf-act'}];
    return gridTable(cols,rows,'No '+kind+' rules yet.')+addBtn('gov-add','+ Add '+kind+' rule','data-list="'+kind+'"');
  }
  function renderAllow(){ return renderGov('allow'); }
  function renderBlock(){ return renderGov('block'); }
  function renderPrivate(){ return renderGov('private'); }
  function renderAccept(){
    var rows=accRows.map(function(r,i){
      var opts=CATS.map(function(c){return '<option'+(c===r.cat?' selected':'')+'>'+c+'</option>';}).join('');
      return '<tr class="pf-arow"><td class="pf-togc"><span class="pf-chev">'+window.RL_ICO.chev+'</span></td>'
        +'<td><select class="pf-csel" data-acc-i="'+i+'" data-acc-field="cat">'+opts+'</select></td>'
        +'<td><textarea class="pf-cin pf-cta" rows="1" data-acc-i="'+i+'" data-acc-field="statement" placeholder="risk tolerance the AI triager applies">'+esc(r.statement)+'</textarea></td>'
        +'<td class="pf-act">'+del('acc-rm','data-i="'+i+'"')+'</td></tr>'
        +'<tr class="pf-det" hidden><td></td><td colspan="3"><div class="pf-detform">'
          +'<label class="pf-dl">Reason (business justification)'+accIn(i,'reason',r.reason,'why this risk is acceptable')+'</label>'
          +'<label class="pf-dl">Author'+accIn(i,'author',r.author,'who approved it')+'</label>'
          +whenRow(r.timestamp)
        +'</div></td></tr>';
    }).join('');
    var cols=[{h:'',w:'30px'},{h:'Risk type',w:'19%'},{h:'AI prompt',w:'auto'},{h:'',w:'40px',cls:'pf-act'}];
    return gridTable(cols,rows,'No acceptance statements yet.')+addBtn('acc-add','+ Add statement','');
  }
  function renderOverrides(){
    var rows=ovRows.map(function(r,i){
      return '<tr class="pf-arow pf-ovrow"><td class="pf-togc"><span class="pf-chev">'+window.RL_ICO.chev+'</span></td>'
        +'<td>'+ovIn(i,'id',r.id,'SQ14101','pf-idin')+'</td>'
        +'<td><textarea class="pf-cin pf-cta" rows="1" data-ov-i="'+i+'" data-ov-field="reason" placeholder="why this override exists">'+esc(r.reason)+'</textarea></td>'
        +'<td>'+ovSev(i,r.blocker,!r.enabled)+'</td>'
        +'<td class="pf-ctr"><label class="pf-switch" title="'+(r.enabled?'Enabled \\u2014 click to disable':'Disabled \\u2014 click to enable')+'"><input type="checkbox" data-ov-i="'+i+'" data-ov-field="enabled"'+(r.enabled?' checked':'')+'><span class="pf-slider"></span></label></td>'
        +'<td class="pf-act">'+del('ov-rm','data-i="'+i+'"')+'</td></tr>'
        +'<tr class="pf-det" hidden><td></td><td colspan="5"><div class="pf-detform">'
          +'<label class="pf-dl">Only for packages<textarea class="pf-cin pf-cta" rows="1" data-ov-i="'+i+'" data-ov-field="patterns" placeholder="all packages">'+esc((r.patterns||[]).join('\\n'))+'</textarea></label>'
          +'<label class="pf-dl">Author'+ovIn(i,'author',r.author,'who added it')+'</label>'
          +whenRow(r.timestamp)
        +'</div></td></tr>';
    }).join('');
    var cols=[{h:'',w:'30px'},{h:'Rule',w:'100px'},{h:'Reason',w:'auto'},{h:'Blocker',w:'120px'},{h:'Enabled',w:'78px',cls:'pf-ctr'},{h:'',w:'40px',cls:'pf-act'}];
    return gridTable(cols,rows,'No policy overrides yet.')+addBtn('ov-add','+ Add override','');
  }
  // Threat-model presets — seed the free-text prompt; the user then edits. The profile stores
  // only the final string (configuration.policy.modeling); which preset was picked is not saved.
  // They span the OSS<->enterprise range and each declares its trust boundaries.
  var TM_PRESETS=[
    {key:'oss',label:'Open-source library',hint:'Published package; inputs from downstream callers',
     text:"This project is an open-source library published to a public package registry. It has no runtime network surface of its own; its inputs come from the downstream applications that call its API - semi-trusted developers, not anonymous attackers. The primary threats are supply-chain compromise (malicious or compromised transitive dependencies) and vulnerabilities in code paths this library actually invokes. Prioritize findings in dependencies reachable from the library's public API; a vulnerability in an unused code path or a dev-only dependency is low priority. There is no production data here - reachability from the library's own API is the deciding factor."},
    {key:'internal',label:'Internal tool / CLI',hint:'Operator-run; config and CLI are trusted',
     text:"This project is an internal tool run by our own operators in a trusted environment (developer machines or internal infrastructure). It is not exposed to the public internet and has no untrusted inbound network surface. Configuration files, command-line arguments, and environment variables are operator-controlled and are NOT reachable by an external attacker - treat them as trusted input sources. The realistic threats are compromised dependencies and vulnerabilities triggered by data the tool fetches from external systems. A vulnerability whose only trigger is a local config file, CLI flag, or operator-supplied input is not exploitable in this deployment and may be downgraded on that basis."},
    {key:'service',label:'Public-facing service',hint:'Internet-exposed; all input untrusted',
     text:"This project is a public-facing production service exposed to the internet and used by untrusted, potentially anonymous users. Treat ALL externally supplied data as attacker-controlled: HTTP parameters, headers, bodies, uploaded files, and any content fetched from user-supplied URLs or third-party systems. Make no trust assumptions about inbound data. Network-exposed classes - injection, deserialization, SSRF, auth bypass, and RCE - are highest priority, and availability (DoS/ReDoS) is in scope. Be conservative about accepting risk: a reachable vulnerability on an internet-facing path should be fixed, not accepted, absent a documented compensating control."},
    {key:'enterprise',label:'Enterprise / regulated',hint:'Compliance-driven; conservative, audited',
     text:"This project runs in an enterprise, compliance-regulated environment (e.g. finance, healthcare, government) where confidentiality and integrity are paramount and every risk decision must be auditable. Assume defense-in-depth and least-privilege boundaries; treat all data crossing a trust boundary as untrusted, including inputs from other internal services. Prioritize confidentiality (data exposure) and integrity (tampering, RCE, privilege escalation) at the highest level, and require a documented justification before accepting any confirmed, reachable finding. Supply-chain provenance (unmaintained, unvetted, or freshly published dependencies) is in scope. Default to the conservative interpretation when evidence is ambiguous."}
  ];
  function curModel(){ return getPath(prof,'configuration.policy.modeling')||''; }
  function renderModel(){ var cur=curModel();
    var cards=TM_PRESETS.map(function(p){ var on=(cur.trim()===p.text.trim());
      return '<button type="button" class="pf-tmcard'+(on?' on':'')+'" data-tm="'+p.key+'">'
        +'<div class="pf-tmc-t">'+esc(p.label)+'</div><div class="pf-tmc-h">'+esc(p.hint)+'</div></button>';
    }).join('');
    return '<div class="pf-note">A threat model gives the AI triager general context for judging findings \\u2014 above all, which inputs an attacker can actually control. There is <b>no threat model by default</b>. Pick a starting point, then edit the text to fit your project.</div>'
      +'<div class="pf-tmcards">'+cards+'</div>'
      +'<textarea class="pf-cin pf-cta pf-tmta" data-path="configuration.policy.modeling" rows="8" placeholder="No threat model. Pick a preset above, or describe your deployment, trust boundaries (which inputs are attacker-controlled), and priorities.">'+esc(cur)+'</textarea>'
      +'<div class="pf-tmfoot">'+addBtn('tm-clear','Clear threat model','')+'</div>'; }
  var TABS=[['target','Platform',renderPlatform],['assess','Assessment',renderAssess],['fresh','Governance',renderFreshness],['model','Threat model',renderModel],['allow','Allow list',renderAllow],['block','Block list',renderBlock],['private','Private list',renderPrivate],['accept','Acceptance',renderAccept],['over','Overrides',renderOverrides]];
  function tabsHTML(){ return TABS.map(function(t){return '<button type="button" class="pf-tab'+(t[0]===activeTab?' active':'')+'" data-tab="'+t[0]+'">'+t[1]+'</button>';}).join(''); }
  function activeHTML(){ for(var i=0;i<TABS.length;i++){ if(TABS[i][0]===activeTab) return TABS[i][2](); } return ''; }
  function autosize(t){ t.style.height='auto'; t.style.height=(t.scrollHeight)+'px'; }
  function autosizeAll(){ if(back) Array.prototype.forEach.call(back.querySelectorAll('.pf-cta'),autosize); }
  function fitCount(widths,avail,more){ var total=widths.reduce(function(s,w){ return s+w; },0), used=0, n=0;
    if(total<=avail) return widths.length;
    while(n<widths.length&&used+widths[n]+more<=avail){ used+=widths[n]; n++; }
    return n; }
  function tabFit(o){ var n=fitCount(o.widths,o.avail,o.moreWidth);
    if(n<o.widths.length&&o.active>=n) n=fitCount(o.widths,o.avail,Math.max(o.moreWidth,o.activeWidth));
    return {visible:n,moreActive:n<o.widths.length&&o.active>=n}; }
  function moreTab(label){ var b=document.createElement('button'); b.type='button'; b.className='pf-tab pf-tab-more';
    b.setAttribute('aria-haspopup','menu'); b.setAttribute('aria-expanded','false'); b.innerHTML=esc(label)+window.RL_ICO.chev; return b; }
  function fitTabs(){ var bar=back&&back.querySelector('.pf-tabs'); if(!bar)return; closeMoreMenu();
    var stale=bar.querySelector('.pf-tab-more'); if(stale)stale.remove();
    var tabs=Array.prototype.slice.call(bar.querySelectorAll('.pf-tab')), at=-1;
    tabs.forEach(function(t,i){ t.hidden=false; if(t.getAttribute('data-tab')===activeTab)at=i; });
    var cs=getComputedStyle(bar), gap=parseFloat(cs.columnGap)||0, avail=bar.clientWidth-parseFloat(cs.paddingLeft)-parseFloat(cs.paddingRight);
    var widths=tabs.map(function(t){ return t.offsetWidth+gap; });
    if(fitCount(widths,avail,0)===tabs.length)return;
    var more=bar.appendChild(moreTab(at>=0?tabs[at].textContent:'More')), activeWidth=more.offsetWidth+gap;
    more.innerHTML='More'+window.RL_ICO.chev;
    var fit=tabFit({widths:widths,avail:avail,moreWidth:more.offsetWidth+gap,activeWidth:activeWidth,active:at});
    if(fit.moreActive){ more.innerHTML=esc(tabs[at].textContent)+window.RL_ICO.chev; more.classList.add('active'); }
    tabs.forEach(function(t,i){ t.hidden=i>=fit.visible; }); }
  function observeTabs(){ if(tabsObserver){ tabsObserver.disconnect(); tabsObserver=null; }
    var bar=back&&back.querySelector('.pf-tabs'); if(!bar||typeof ResizeObserver==='undefined')return;
    tabsObserver=new ResizeObserver(function(){ fitTabs(); }); tabsObserver.observe(bar); }
  function closeMoreMenu(){ if(moreMenu){ moreMenu.remove(); moreMenu=null; }
    var mb=back&&back.querySelector('.pf-tab-more'); if(mb)mb.setAttribute('aria-expanded','false'); }
  function openMoreMenu(btn){ closeMoreMenu();
    var hidden=Array.prototype.filter.call(back.querySelectorAll('.pf-tabs .pf-tab[data-tab]'),function(t){ return t.hidden; });
    moreMenu=document.createElement('div'); moreMenu.className='rl-menu'; moreMenu.setAttribute('role','menu');
    moreMenu.innerHTML=hidden.map(function(t){ var id=t.getAttribute('data-tab'), on=id===activeTab;
      return '<button type="button" class="rl-menu-item" role="menuitemradio" aria-checked="'+on+'" data-tab="'+id+'"><span class="rl-menu-ic">'+(on?window.RL_ICO.check:'')+'</span>'+esc(t.textContent)+'</button>'; }).join('');
    back.appendChild(moreMenu); btn.setAttribute('aria-expanded','true');
    var r=btn.getBoundingClientRect();
    moreMenu.style.top=(r.bottom+4)+'px'; moreMenu.style.left=Math.max(8,r.right-moreMenu.offsetWidth)+'px';
    var first=moreMenu.querySelector('[aria-checked="true"]')||moreMenu.querySelector('.rl-menu-item'); if(first)first.focus(); }
  function stepFocus(list,cur,dir){ list=Array.prototype.slice.call(list); var next=list[list.indexOf(cur)+dir]; if(next)next.focus(); }
  function tabKey(e){ var t=e.target;
    if(moreMenu&&t.closest('.rl-menu')){
      if(e.key==='Escape'){ e.preventDefault(); e.stopPropagation(); closeMoreMenu(); var mb=back.querySelector('.pf-tab-more'); if(mb)mb.focus(); }
      else if(e.key==='ArrowDown'||e.key==='ArrowUp'){ e.preventDefault(); stepFocus(moreMenu.querySelectorAll('.rl-menu-item'),t,e.key==='ArrowDown'?1:-1); }
      return; }
    if(t.classList.contains('pf-tab')&&(e.key==='ArrowLeft'||e.key==='ArrowRight')){ e.preventDefault();
      stepFocus(Array.prototype.filter.call(back.querySelectorAll('.pf-tabs .pf-tab'),function(b){ return !b.hidden; }),t,e.key==='ArrowRight'?1:-1); } }
  function rerender(){ if(!back||mode!=='edit')return; back.querySelector('.pf-tabs').innerHTML=tabsHTML(); fitTabs(); var bd=back.querySelector('.pf-body'); bd.innerHTML=activeHTML(); bd.scrollTop=0; autosizeAll(); }
  function openLastRow(){ if(!back)return; var rs=back.querySelectorAll('.pf-body tbody tr.pf-arow'), rw=rs[rs.length-1]; if(!rw)return;
    var det=rw.nextElementSibling; if(det&&det.classList.contains('pf-det')){ det.hidden=false; rw.classList.add('open'); Array.prototype.forEach.call(det.querySelectorAll('.pf-cta'),autosize); }
    var inp=rw.querySelector('input,textarea,select'); if(inp){ inp.focus(); inp.scrollIntoView({block:'nearest'}); } }
  function flattenAcc(){ accRows=[]; var acc=getPath(prof,'configuration.policy.acceptance')||{}; CATS.forEach(function(c){ (acc[c]||[]).forEach(function(st){ accRows.push({cat:c,enabled:st.enabled!==false,statement:st.statement||'',author:(st.audit||{}).author||'',reason:(st.audit||{}).reason||'',timestamp:(st.audit||{}).timestamp||''}); }); }); }
  function groupAcc(){ var out={}; accRows.forEach(function(r){ if(!(r.statement||'').trim())return; (out[r.cat]=out[r.cat]||[]).push({enabled:r.enabled!==false,statement:r.statement,audit:{author:r.author||'profile-editor',timestamp:r.timestamp||nowISO(),reason:r.reason||r.statement}}); }); setPath(prof,'configuration.policy.acceptance',out); }
  function flattenOv(){ ovRows=[]; var ov=getPath(prof,'configuration.policy.overrides')||{}; Object.keys(ov).forEach(function(id){ var o=ov[id]||{}, a=o.audit||{}; ovRows.push({id:id,blocker:o.blocker||'fail',enabled:o.enabled!==false,reason:a.reason||'',author:a.author||'',timestamp:a.timestamp||'',apply_to:o.apply_to||['any'],patterns:Array.isArray(o.patterns)?o.patterns.slice():null}); }); }
  function groupOv(){ var out={}; ovRows.forEach(function(r){ var id=(r.id||'').trim(); if(!id)return; out[id]={enabled:r.enabled!==false,blocker:r.blocker||'fail',apply_to:r.apply_to||['any'],audit:{author:r.author||'profile-editor',timestamp:r.timestamp||nowISO(),reason:r.reason||''}}; if(r.patterns)out[id].patterns=r.patterns; }); setPath(prof,'configuration.policy.overrides',out); }
  function cleanupGov(){ GOV_KINDS.forEach(function(kind){ var base='configuration.policy.governance.community.'+kind, list=getPath(prof,base); if(list==null&&kind==='private')return; setPath(prof,base,(list||[]).filter(function(r){return (r.pattern||'').trim();})); }); }
  function patternLines(text){ var out=String(text||'').split(/\\r?\\n/).map(function(s){ return s.trim(); }).filter(Boolean); return out.length?out:null; }
  function ovValue(el){ if(el.type==='checkbox') return el.checked; if(el.getAttribute('data-ov-field')==='patterns') return patternLines(el.value); return el.value; }
  function flattenEnv(){ var e=getPath(prof,ENV_PATH); e=(e&&typeof e==='object'&&!Array.isArray(e))?e:{}; lastTarget=null;
    envRows=Object.keys(e).map(function(k){ return {name:k,value:e[k]==null?'':String(e[k]),raw:e[k]}; }); }
  function groupEnv(){ var out={}, n=0; envRows.forEach(function(r){ var k=(r.name||'').trim(); if(!k)return; out[k]=(r.raw!=null&&String(r.raw)===r.value)?r.raw:r.value; n++; });
    if(n) setPath(prof,ENV_PATH,out); else deletePath(prof,ENV_PATH); }
  function cleanupTarget(){ var t=getPath(prof,TARGET_PATH); if(t==null)return; if(typeof t!=='object'||Array.isArray(t)){ deletePath(prof,TARGET_PATH); return; }
    Object.keys(t).forEach(function(k){ if(t[k]==null||String(t[k]).trim()==='') delete t[k]; }); if(!Object.keys(t).length) deletePath(prof,TARGET_PATH); }
  function cleanupAssess(){ var a=getPath(prof,'configuration.policy.assessments')||{};
    ['vulnerabilities','malware'].forEach(function(c){ var o=a[c]; if(o&&o.detections&&!Object.keys(o.detections).length) delete o.detections; });
    if(a.malware&&a.malware.dependency&&!Object.keys(a.malware.dependency).length) delete a.malware.dependency; }
  function validPurl(p){ return /^pkg:[a-z0-9][a-z0-9.+-]*\\/\\S+$/i.test((p||'').trim()); }
  function validate(){ var errs=[], seen={};
    ovRows.forEach(function(r){ var id=(r.id||'').trim(), reason=(r.reason||'').trim(), author=(r.author||'').trim();
      if(!id&&!reason&&!author)return;
      if(!id){ errs.push({tab:'over',msg:'An override row is missing its rule ID.'}); return; }
      if(!/^(SQ|TH)\\d{3,6}$/i.test(id)) errs.push({tab:'over',msg:'"'+id+'" is not a valid policy code (e.g. SQ14101 or TH15104).'});
      var k=id.toUpperCase(); if(seen[k]) errs.push({tab:'over',msg:'Duplicate override for '+id+'.'}); seen[k]=true;
      if(!reason) errs.push({tab:'over',msg:'Override '+id+' needs a reason.'});
      if(!author) errs.push({tab:'over',msg:'Override '+id+' needs an author.'}); });
    GOV_KINDS.forEach(function(kind){
      (getPath(prof,'configuration.policy.governance.community.'+kind)||[]).forEach(function(r){ var a=r.audit||{}, pat=(r.pattern||'').trim(), author=(a.author||'').trim();
        if(!pat&&!author&&!((a.reason||'').trim()))return;
        if(!pat){ errs.push({tab:kind,msg:'A '+kind+' rule is missing its package pattern.'}); return; }
        if(!validPurl(pat)) errs.push({tab:kind,msg:'"'+pat+'" is not a valid package URL pattern (e.g. pkg:pypi/requests@*).'});
        if(!author) errs.push({tab:kind,msg:'The '+kind+' pattern '+pat+' needs an author.'}); }); });
    accRows.forEach(function(r){ var st=(r.statement||'').trim(), author=(r.author||'').trim();
      if(!st&&!author&&!((r.reason||'').trim()))return;
      if(!st){ errs.push({tab:'accept',msg:'An acceptance row is missing its statement.'}); return; }
      if(!author) errs.push({tab:'accept',msg:'An acceptance statement needs an author.'}); });
    return errs; }
  function save(){ var errs=validate();
    if(errs.length){ if(activeTab!==errs[0].tab){ activeTab=errs[0].tab; rerender(); } toast('Not saved: '+errs[0].msg,false); return; }
    cleanupGov(); cleanupAssess(); cleanupTarget(); groupEnv(); groupAcc(); groupOv();
    // Did this save change scanner overrides OR disable/enable an assessment category? -> reapply
    // carries a re-scan (both change what the scanner emits). Did it change the threat model? ->
    // reapply carries a re-triage (re-run triage judgment, no scanner).
    var ovChanged=ovSig(getPath(prof,'configuration.policy.overrides'))!==origOvSig;
    var assessChanged=assessSig(getPath(prof,'configuration.policy.assessments'))!==origAssessSig;
    var gateChanged=gateSig(getPath(prof,'configuration.policy'))!==origGateSig;
    var platChanged=platSig(getPath(prof,'configuration'))!==origPlatSig;
    var mdlChanged=(getPath(prof,'configuration.policy.modeling')||'').trim()!==(origModel||'').trim();
    (APP_PROFILE
      ? appProfile('rl-report-profile-save',prof).then(function(d){ if(d.cancelled)return null; if(!d.ok)throw d; return d; })
      : fetch(BASE+'/profile',{method:'POST',headers:window.RL_HDR(true),body:JSON.stringify({profile:prof,path:profPath||undefined})})
        .then(function(r){ return r.ok?r.json():r.json().then(function(j){throw j;}); }))
      .then(function(resp){
        if(!resp)return;
        // The POST response carries the authoritative path the file was written to; adopt it so the
        // staged Reapply's note (below) always names the profile for the queue-draining worker.
        if(resp&&resp.path) profPath=resp.path;
        // Don't re-scan/re-triage now -- stage a Reapply task into the plan bar so it joins any
        // other staged work and rides the single Execute-plan pass.
        origOvSig=ovSig(getPath(prof,'configuration.policy.overrides'));  // saved state is the new baseline
        origAssessSig=assessSig(getPath(prof,'configuration.policy.assessments'));
        origGateSig=gateSig(getPath(prof,'configuration.policy'));
        origPlatSig=platSig(getPath(prof,'configuration'));
        origModel=getPath(prof,'configuration.policy.modeling')||'';
        // A preset, an overrides change, or turning an assessment category off/on all change the
        // scanner's output -> force the Reapply's re-scan so the plan is re-derived under the new profile.
        if(window.rlStageReapply){ window.rlStageReapply(ovChanged||assessChanged||gateChanged||platChanged||presetPicked, profPath||'', mdlChanged); }
        else { toast('Profile saved \\u2713',true); }
        close();
      })
      .catch(function(j){ toast((j&&j.error)?('Not saved: '+j.error):'Save failed \\u2014 bridge offline?',false); });
  }
  function modalHead(){ return '<div class="pf-head"><div><div class="pf-title">Scan profile'+(isNew&&mode==='edit'?' \\u2014 new':'')+'</div><div class="pf-path">'+esc(profPath)+'</div></div><button class="pf-x" title="Close">'+window.RL_ICO.close+'</button></div>'; }
  // Load the 3 predefined rl-protect profiles for the create-mode picker; re-paint when they arrive.
  // On failure (bridge can't locate them / offline) presetsFetched still latches true so the modal
  // falls back to the plain "Create profile" (blank) button instead of spinning forever.
  function fetchPresets(){ if(presetsLoading||presetsFetched)return; presetsLoading=true;
    fetch(BASE+'/profile-presets',{cache:'no-store',headers:window.RL_HDR(false)})
      .then(function(r){return r.ok?r.json():Promise.reject();})
      .then(function(d){ PRESETS=(d&&d.presets)||[]; presetsFetched=true; presetsLoading=false; if(back&&mode==='create')paintModal(); })
      .catch(function(){ PRESETS=[]; presetsFetched=true; presetsLoading=false; if(back&&mode==='create')paintModal(); });
  }
  function usePreset(id){
    var sel=null; for(var i=0;i<PRESETS.length;i++){ if(PRESETS[i].id===id){ sel=PRESETS[i]; break; } }
    if(!sel)return;
    prof=JSON.parse(JSON.stringify(sel.profile)); presetPicked=true; flattenAcc(); flattenOv(); flattenEnv();
    // A brand-new preset profile has no prior baseline; its overrides/model become the new baseline.
    origOvSig=ovSig(getPath(prof,'configuration.policy.overrides')); origModel=getPath(prof,'configuration.policy.modeling')||'';
    origAssessSig=assessSig(getPath(prof,'configuration.policy.assessments'));
    origGateSig=gateSig(getPath(prof,'configuration.policy'));
    origPlatSig=platSig(getPath(prof,'configuration'));
    mode='edit'; activeTab='target'; paintModal();
    toast('Started from '+sel.name+' \\u2014 review, then Create profile',true);
  }
  function paintModal(){ if(!back)return;
    if(mode==='create'){
      if(!presetsFetched){                       // lazy-load the presets, show a placeholder meanwhile
        back.innerHTML='<div class="pf-modal pf-modal-create">'+modalHead()
          +'<div class="pf-body"><div class="pf-empty"><div class="pf-empty-t">No custom scan profile yet</div>'
          +'<div class="pf-empty-d">Loading presets\\u2026</div></div></div></div>';
        fetchPresets(); return;
      }
      var cards=PRESETS.map(function(p){
        return '<button type="button" class="pf-preset" data-preset-id="'+esc(p.id)+'">'
          +'<span class="pf-preset-name">'+esc(p.name)+(p.id==='hardened'?'<span class="pf-preset-badge">rl-protect default</span>':'')+'</span>'
          +'<span class="pf-preset-info">'+esc(p.info||'')+'</span></button>';
      }).join('');
      var lead=PRESETS.length
        ? 'Start from one of rl-protect\\u2019s predefined profiles, then fine-tune. It\\u2019s saved to <code>'+esc(profPath)+'</code> and a re-scan applies it.'
        : 'Create one to fine-tune the policy for this project. It starts from the <b>Hardened</b> baseline and is saved to <code>'+esc(profPath)+'</code>.';
      back.innerHTML='<div class="pf-modal pf-modal-create">'+modalHead()
        +'<div class="pf-body"><div class="pf-empty">'
          +'<div class="pf-empty-t">No custom scan profile yet</div>'
          +'<div class="pf-empty-d">'+lead+'</div>'
          +(PRESETS.length?('<div class="pf-presets">'+cards+'</div>'):'')
          +'<button type="button" class="pf-create">'+(PRESETS.length?'Start from a blank profile':'Create profile')+'</button>'
        +'</div></div></div>';
    } else if(mode==='chat'){
      back.innerHTML='<div class="pf-modal">'+modalHead()
        +'<div class="pf-body pf-chatbody">'
          +'<div class="pf-cintro">Describe the scan policy you want \\u2014 the AI makes the change (validated) and reloads the editor. If a change fails validation, nothing is written.</div>'
          +'<div class="rl-chat-log"></div>'
          +'<div class="rl-chat-quick">'+PF_QUICK.map(function(q){return '<button type="button" class="rl-chip">'+esc(q)+'</button>';}).join('')+'</div>'
          +'<div class="rl-chat-input"><textarea class="rl-chat-ta" rows="1" placeholder="Ask the AI to configure the scan\\u2026"></textarea><button type="button" class="rl-chat-send" aria-label="Send">'+window.RL_ICO.send+'</button></div>'
        +'</div>'
        +'<div class="pf-foot"><button type="button" class="pf-chatback">\\u2190 Back to editor</button></div></div>';
      renderChat();
    } else {
      back.innerHTML='<div class="pf-modal">'+modalHead()+'<div class="pf-tabs pf-tabs-fit" role="tablist">'+tabsHTML()+'</div><div class="pf-body">'+activeHTML()+'</div><div class="pf-foot"><button type="button" class="pf-ai">'+window.RL_ICO.aistar+' Ask an AI</button><button class="pf-cancel">Cancel</button><button class="pf-save">'+(isNew?'Create profile':'Save profile')+'</button></div></div>';
      autosizeAll(); fitTabs();
    }
    observeTabs(); }
  var PF_QUICK=['Accept non-reachable vulnerabilities','Block all GPL-licensed packages','Make malware findings always fail','Require packages to be 30+ days old'];
  function hashStr(s){ var h=5381; for(var i=0;i<s.length;i++) h=((h*33)^s.charCodeAt(i))>>>0; return h.toString(36); }
  function stripFence(s){ var m=String(s).match(/```(?:json)?\\s*([\\s\\S]*?)```/i); return (m?m[1]:s).trim(); }
  function parseAnswer(answer){
    try{ var o=JSON.parse(stripFence(answer));
      if(o&&typeof o==='object'&&('summary' in o||'applied' in o)) return {summary:String(o.summary||''), applied:!!o.applied}; }
    catch(e){}
    return {summary:String(answer), applied:false};
  }
  function pushBub(role,text,how){ var log=back&&back.querySelector('.rl-chat-log'); if(!log)return null;
    var m=document.createElement('div'); m.className='rl-msg rl-msg-'+role;
    var b=document.createElement('div'); b.className='rl-bubble';
    if(how==='md'&&window.rlMdToHtml) b.innerHTML=window.rlMdToHtml(text);
    else if(how==='html') b.innerHTML=text;
    else b.textContent=text;
    m.appendChild(b); log.appendChild(m); log.scrollTop=log.scrollHeight; return b; }
  function waitBub(s){ return pushBub('ai', window.rlWaitingHTML?window.rlWaitingHTML(s):'\\u2026', 'html'); }
  function renderChat(){ var log=back&&back.querySelector('.rl-chat-log'); if(!log)return; log.innerHTML='';
    chatMsgs.forEach(function(m){
      if(m.note) pushBub('user', m.note);
      if(m.answer){ var info=parseAnswer(m.answer);
        pushBub('ai', info.summary||'(done)', 'md');
        if(info.applied && !chatApplied[m.id]){ chatApplied[m.id]=1; reloadProfile(); }
      } else waitBub(m.progress);
    });
    var q=back.querySelector('.rl-chat-quick'); if(q) q.style.display=chatMsgs.length?'none':'';
  }
  function chatPollOnce(){ if(!back||mode!=='chat'||!chatTid)return;
    fetch(BASE+'/thread?id='+encodeURIComponent(chatTid),{cache:'no-store',headers:window.RL_HDR(false)})
      .then(function(r){return r.ok?r.json():Promise.reject();})
      .then(function(d){ var msgs=d.messages||[];
        // First load: mark already-applied answers as seen so reopening the chat does
        // not re-fire reloadProfile()/the toast for past changes.
        if(!chatPrimed){ chatPrimed=true; msgs.forEach(function(m){ if(m.answer&&parseAnswer(m.answer).applied) chatApplied[m.id]=1; }); }
        var sig=msgs.map(function(m){return m.id+':'+(m.answer?1:0)+':'+(m.progress||'');}).join('|');
        if(sig!==chatSig){ chatSig=sig; chatMsgs=msgs; renderChat(); } }).catch(function(){});
  }
  function chatStartPoll(){ if(!chatTid) chatTid='pf-'+hashStr(profPath||'profile'); chatSig=''; chatPollOnce(); if(!chatPoll) chatPoll=setInterval(chatPollOnce,1200); }
  function chatStopPoll(){ if(chatPoll){ clearInterval(chatPoll); chatPoll=null; } }
  // Fold the live form state (assessment edits already in prof; acceptance/override
  // rows only in accRows/ovRows until grouped) into a clone, so the AI builds on the
  // user's UNSAVED draft rather than what's on disk. Same fold the Save path runs,
  // minus the POST -- mutating prof here matches save(), and reloadProfile() re-derives
  // accRows/ovRows from disk afterwards.
  function profileSnapshot(){ groupAcc(); groupOv(); cleanupGov(); cleanupAssess();
    return JSON.parse(JSON.stringify(prof)); }
  function chatSend(text){ text=(text||'').trim(); if(!text||!back)return;
    if(!chatTid) chatTid='pf-'+hashStr(profPath||'profile');
    pushBub('user',text); var w=waitBub('');
    var q=back.querySelector('.rl-chat-quick'); if(q) q.style.display='none';
    fetch(BASE+'/action',{method:'POST',headers:window.RL_HDR(true),
      body:JSON.stringify({action:'ask',kind:'profile',target:'profile',label:'Scan profile',note:text,thread:chatTid,
        profile:profileSnapshot(),path:profPath||undefined})})
      .then(function(r){return r.ok?r.json():Promise.reject();})
      .then(function(){ chatStartPoll(); })
      .catch(function(){ if(w) w.textContent='Could not reach the bridge \\u2014 is it running?'; });
  }
  function reloadProfile(){
    // Refresh the profile in the background and STAY in the chat -- it's a conversation,
    // the user may want several changes. The editor reflects them on 'Back to editor'.
    var q=(profPath?('?path='+encodeURIComponent(profPath)):'');
    fetch(BASE+'/profile'+q,{cache:'no-store',headers:window.RL_HDR(false)}).then(function(r){return r.json();}).then(function(d){
      if(!d.ok)return;
      prof=d.profile; flattenAcc(); flattenOv(); flattenEnv();
      origOvSig=ovSig(getPath(prof,'configuration.policy.overrides'));  // AI-saved profile is the new baseline
      origAssessSig=assessSig(getPath(prof,'configuration.policy.assessments'));
      origGateSig=gateSig(getPath(prof,'configuration.policy'));
      origPlatSig=platSig(getPath(prof,'configuration'));
      origModel=getPath(prof,'configuration.policy.modeling')||'';
      toast('Profile updated by AI',true);
    }).catch(function(){});
  }
  function open(){
    var q=(window.RL_PROFILE_PATH?('?path='+encodeURIComponent(window.RL_PROFILE_PATH)):'');
    (APP_PROFILE
      ? appProfile('rl-report-profile-load')
      : fetch(BASE+'/profile'+q,{cache:'no-store',headers:window.RL_HDR(false)}).then(function(r){return r.json();})).then(function(d){
      if(!d.ok){ toast(d.error||'Could not load profile',false); return; }
      prof=d.profile; profPath=d.path; isNew=!d.exists; mode=isNew?'create':'edit'; activeTab='target'; flattenAcc(); flattenOv(); flattenEnv();
      origOvSig=ovSig(getPath(prof,'configuration.policy.overrides'));  // baseline for the save-time re-scan diff
      origAssessSig=assessSig(getPath(prof,'configuration.policy.assessments'));
      origGateSig=gateSig(getPath(prof,'configuration.policy'));
      origPlatSig=platSig(getPath(prof,'configuration'));
      origModel=getPath(prof,'configuration.policy.modeling')||'';       // baseline for the save-time re-triage diff
      chatTid=''; chatMsgs=[]; chatSig=''; chatApplied={}; chatPrimed=false; presetPicked=false;
      back=document.createElement('div'); back.className='pf-back';
      document.body.appendChild(back);
      back.addEventListener('keydown',function(e){
        if(e.target.classList.contains('rl-chat-ta')&&e.key==='Enter'&&!e.shiftKey){ e.preventDefault(); var v=e.target.value; e.target.value=''; e.target.style.height='auto'; chatSend(v); return; }
        tabKey(e);
      });
      back.addEventListener('input',function(e){
        if(e.target.classList.contains('pf-cta')) autosize(e.target);
        if(e.target.classList.contains('rl-chat-ta')){ e.target.style.height='auto'; e.target.style.height=Math.min(e.target.scrollHeight,120)+'px'; }
        var ev=e.target.closest('[data-env-i]'); if(ev){ envRows[+ev.getAttribute('data-env-i')][ev.getAttribute('data-env-field')]=ev.value; return; }
        var ac=e.target.closest('[data-acc-i]'); if(ac){ accRows[+ac.getAttribute('data-acc-i')][ac.getAttribute('data-acc-field')]=ac.value; return; }
        var oi=e.target.closest('[data-ov-i]'); if(oi&&oi.type!=='checkbox'){ ovRows[+oi.getAttribute('data-ov-i')][oi.getAttribute('data-ov-field')]=ovValue(oi); }
      });
      back.addEventListener('change',function(e){
        var ig=e.target.closest('.pf-igntog');
        if(ig&&ig.getAttribute('data-base')===TARGET_PATH){ var ton=ig.checked;
          if(ton) setPath(prof,TARGET_PATH,lastTarget||{}); else { lastTarget=getPath(prof,TARGET_PATH)||null; deletePath(prof,TARGET_PATH); }
          var tsec=ig.closest('.pf-sec'); if(tsec){ tsec.classList.toggle('pf-secoff',!ton);
            Array.prototype.forEach.call(tsec.querySelectorAll('.pf-secbody input,.pf-secbody select'),function(s){s.disabled=!ton;}); }
          ig.closest('.pf-switch').title=targetTitle(ton); return; }
        var ev=e.target.closest('[data-env-i]'); if(ev){ envRows[+ev.getAttribute('data-env-i')][ev.getAttribute('data-env-field')]=ev.value; return; }
        if(ig){ var on=ig.checked; setPath(prof,ig.getAttribute('data-base')+'.ignored',!on);
          var sec=ig.closest('.pf-sec'); if(sec){ sec.classList.toggle('pf-secoff',!on);
            Array.prototype.forEach.call(sec.querySelectorAll('.pf-sev'),function(s){s.disabled=!on;}); }
          ig.closest('.pf-switch').title=on?'Enabled \\u2014 click to ignore':'Ignored \\u2014 click to enable'; return; }
        var el=e.target.closest('[data-path]');
        if(el){ var p=el.getAttribute('data-path');
          if(el.classList.contains('pf-sev')){ if(el.value==='default') deletePath(prof,p); else setPath(prof,p,el.value); el.setAttribute('data-sev',el.value); return; }
          if(p.indexOf(TARGET_PATH+'.')===0){ var tv=String(el.value||'').trim(); if(tv) setPath(prof,p,tv); else deletePath(prof,p); return; }
          if(p===AI_PATH){ if(el.checked) setPath(prof,p,true); else deletePath(prof,p);
            var ais=el.closest('.pf-sec'); if(ais) ais.classList.toggle('pf-secoff',!el.checked); el.closest('.pf-switch').title=aiTitle(el.checked); return; }
          var v; if(el.type==='checkbox')v=el.checked; else if(el.type==='number'){v=parseInt(el.value,10); if(isNaN(v))v=0;} else v=el.value; setPath(prof,p,v); return; }
        var ac=e.target.closest('[data-acc-i]'); if(ac){ accRows[+ac.getAttribute('data-acc-i')][ac.getAttribute('data-acc-field')]=ac.value; return; }
        var oi=e.target.closest('[data-ov-i]'); if(oi){ var oo=ovRows[+oi.getAttribute('data-ov-i')], of=oi.getAttribute('data-ov-field'); oo[of]=ovValue(oi);
          if(oi.classList.contains('pf-sev')) oi.setAttribute('data-sev',oi.value);
          if(of==='enabled'){ var sw=oi.closest('.pf-switch'); if(sw) sw.title=oi.checked?'Enabled \\u2014 click to disable':'Disabled \\u2014 click to enable';
            var tr=oi.closest('tr'), bl=tr&&tr.querySelector('.pf-sev[data-ov-field="blocker"]'); if(bl) bl.disabled=!oi.checked; } return; }
      });
      back.addEventListener('click',function(e){
        if(e.target===back||e.target.closest('.pf-x')||e.target.closest('.pf-cancel')){ close(); return; }
        if(moreMenu&&!e.target.closest('.rl-menu')&&!e.target.closest('.pf-tab-more')) closeMoreMenu();
        var mt=e.target.closest('.pf-tab-more'); if(mt){ if(moreMenu) closeMoreMenu(); else openMoreMenu(mt); return; }
        var pp=e.target.closest('.pf-preset'); if(pp){ usePreset(pp.getAttribute('data-preset-id')); return; }
        if(e.target.closest('.pf-create')){ mode='edit'; paintModal(); return; }
        if(e.target.closest('.pf-ai')){ mode='chat'; paintModal(); chatStartPoll(); var t=back.querySelector('.rl-chat-ta'); if(t)setTimeout(function(){t.focus();},20); return; }
        if(e.target.closest('.pf-chatback')){ chatStopPoll(); mode='edit'; paintModal(); return; }
        if(e.target.closest('.rl-chat-send')){ var ta=back.querySelector('.rl-chat-ta'); if(ta){ var v=ta.value; ta.value=''; ta.style.height='auto'; chatSend(v); } return; }
        var ch=e.target.closest('.rl-chip'); if(ch){ chatSend(ch.textContent); return; }
        if(e.target.closest('.pf-save')){ save(); return; }
        var tb=e.target.closest('[data-tab]'); if(tb){ var picked=!!tb.closest('.rl-menu'); activeTab=tb.getAttribute('data-tab'); rerender(); if(picked){ var cur=back.querySelector('.pf-tabs .pf-tab.active:not([hidden])'); if(cur)cur.focus(); } return; }
        var tg=e.target.closest('td.pf-togc'); if(tg){ var rw=tg.parentElement, det=rw.nextElementSibling; if(det&&det.classList.contains('pf-det')){ det.hidden=!det.hidden; rw.classList.toggle('open',!det.hidden); if(!det.hidden) Array.prototype.forEach.call(det.querySelectorAll('.pf-cta'),autosize); } return; }
        var tm=e.target.closest('[data-tm]'); if(tm){ var tk=tm.getAttribute('data-tm');
          for(var ti=0;ti<TM_PRESETS.length;ti++){ if(TM_PRESETS[ti].key===tk){ setPath(prof,'configuration.policy.modeling',TM_PRESETS[ti].text); break; } }
          rerender(); return; }
        var b=e.target.closest('[data-act]'); if(!b)return;
        var act=b.getAttribute('data-act'), gc='configuration.policy.governance.community.';
        if(act==='gov-add'){ var gl=gc+b.getAttribute('data-list'); if(!Array.isArray(getPath(prof,gl))) setPath(prof,gl,[]); getPath(prof,gl).push({pattern:'',audit:{author:'',timestamp:nowISO(),reason:''}}); rerender(); openLastRow(); }
        else if(act==='gov-rm'){ getPath(prof,gc+b.getAttribute('data-list')).splice(+b.getAttribute('data-i'),1); rerender(); }
        else if(act==='acc-add'){ accRows.push({cat:'vulnerabilities',enabled:true,statement:'',author:'',reason:'',timestamp:''}); rerender(); openLastRow(); }
        else if(act==='acc-rm'){ accRows.splice(+b.getAttribute('data-i'),1); rerender(); }
        else if(act==='ov-add'){ ovRows.push({id:'',blocker:'fail',enabled:true,reason:'',author:'',timestamp:'',apply_to:['any']}); rerender(); openLastRow(); }
        else if(act==='ov-rm'){ ovRows.splice(+b.getAttribute('data-i'),1); rerender(); }
        else if(act==='env-add'){ envRows.push({name:'',value:'',raw:null}); rerender(); var names=back.querySelectorAll('[data-env-field="name"]'); if(names.length) names[names.length-1].focus(); }
        else if(act==='env-rm'){ envRows.splice(+b.getAttribute('data-i'),1); rerender(); }
        else if(act==='tm-clear'){ setPath(prof,'configuration.policy.modeling',''); rerender(); }
      });
      paintModal();
    }).catch(function(){ toast('Bridge offline \\u2014 start it to edit the profile',false); });
  }
  var gear=document.getElementById('rl-gear');
  if(gear) gear.addEventListener('click',open);
  window.addEventListener('resize',closeMoreMenu);
})();
"""


# Page scroll-lock: while any full-viewport modal is live, freeze the page behind it so wheel/
# touch scroll can't chain through the backdrop. A single MutationObserver watches for the known
# overlay elements (backdrops appended to the DOM, or toggled via a class) and adds/removes the
# rl-scroll-lock class on <html> (CSS above sets overflow:hidden). Centralised so it also covers
# modals added later — add the overlay's selector to SEL. rAF-debounced to stay cheap under the
# frequent class churn from drag/plan interactions.
_SCROLL_LOCK_JS = """
(function(){
  var SEL='.pf-back, .rl-amodal-bk, .dt-modal.open, .rl-chat-backdrop, .rl-bar.rl-bar-max';
  var pending=false;
  function apply(){ pending=false;
    document.documentElement.classList.toggle('rl-scroll-lock', !!document.querySelector(SEL)); }
  function sync(){ if(pending)return; pending=true; requestAnimationFrame(apply); }
  new MutationObserver(sync).observe(document.documentElement,
    {childList:true,subtree:true,attributes:true,attributeFilter:['class','style','hidden']});
  sync();
})();
"""


# Scroll preservation across reloads. The report is a long page with heavy inline charts, so the
# browser's default deferred scroll-restoration on reload lands late -- and the user's first click
# (expanding a CVE row) triggers the reflow that makes that pending restore fire, snapping the page
# ("the report jumped somewhere"). We take over: switch restoration to manual, save the position on
# unload, and restore it ourselves after layout settles -- so there is no pending browser scroll to
# fire on the first interaction, and the reader keeps their place.
_SCROLL_KEEP_JS = """
(function(){
  try{ if('scrollRestoration' in history) history.scrollRestoration='manual'; }catch(e){}
  var KEY='rl_scroll_'+location.pathname;
  window.addEventListener('beforeunload',function(){
    try{ sessionStorage.setItem(KEY, String(window.pageYOffset||0)); }catch(e){} });
  window.addEventListener('load',function(){
    var sv; try{ if(sessionStorage.getItem('rl_plan')) return;   // planning mode owns its own scroll
                 sv=sessionStorage.getItem(KEY); }catch(e){ sv=null; }
    if(sv==null) return;
    var y=parseInt(sv,10)||0;
    // wait two frames so the inline SVG charts have laid out before we pin the position
    requestAnimationFrame(function(){ requestAnimationFrame(function(){ window.scrollTo(0,y); }); });
  });
})();
"""


def _bridge_token(plan_dir):
    """Read (or mint) the per-session bridge capability token from
    {plan_dir}/bridge-token (i.e. .rl-protect/plan/bridge-token, beside the plan) and embed
    it in the report. The bridge requires this token on every mutating/data endpoint, so a
    cross-origin/CSRF page (which can't read the report HTML) can't forge requests.
    Mint-if-absent and shared-on-disk so it matches the bridge regardless of which side starts
    first (the bridge reads the same file). Mirrors bridge.py's `bridge_token()`/`token_path()`
    — kept here to avoid coupling the generator to the server."""
    p = Path(plan_dir) / "bridge-token"
    if p.exists():
        try:
            tok = p.read_text(encoding="utf-8").strip()
            if tok:
                return tok
        except OSError:
            pass
    tok = secrets.token_urlsafe(32)
    try:
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(tok, encoding="utf-8")
        try:
            os.chmod(p, 0o600)
        except OSError:
            pass
    except OSError:
        pass
    return tok


# Above this many packages, a non-Chromium browser (Firefox / Safari) shows a one-time dismissible
# notice that large reports render best in a Chromium engine — their per-interaction restyle/reflow
# cost on a huge DOM is much higher than Blink's (Chrome/Edge cache and incrementalise it far better).
# Chromium browsers never see the notice; small reports never trigger it.
# Virtualized findings viewer ("Deck"). Only the on-screen handful of package cards live in the DOM;
# the rest stay as inert <template>s. A model (records built from those templates -- or from the live
# cards when the report is small enough not to virtualize) is the single source of truth the filter,
# navigator and planning features read, so nothing depends on every card being live. Runs before _JS so
# window.RL_DECK is ready by the time the filter first applies. ES5 to match _BRIDGE_JS's style.
_VIRT_JS = r"""
(function(){
  // Per-mount init registry: any setup that attaches listeners/state to a card's internals registers a
  // callback here so it re-runs for every card the virtualizer mounts. In a small (non-virtualized)
  // report the same callbacks also run once over the live DOM, so behaviour is identical either way.
  window.RL_CARD_INITS = window.RL_CARD_INITS || [];
  window.RL_cardInit = function(el){ if(!el) return;
    for(var i=0;i<window.RL_CARD_INITS.length;i++){ try{ window.RL_CARD_INITS[i](el); }catch(e){} } };
  window.RL_flash = function(el){ if(!el||!el.classList) return;
    el.classList.remove('rl-flash'); void el.offsetWidth; el.classList.add('rl-flash'); };

  var VIRT = !!window.RL_VIRT;
  var recs=[], byKey={}, byPurl={}, byAnchor={};
  var vport=null, topSp=null, botSp=null;
  var active=[], offs=[0], total=0;
  var slots=[];                       // mounted windowed cards: {i, el}, kept ascending by i
  var planRec=null, planEl=null;      // planning mode mounts exactly one card
  var OVER=1200, raf=0;               // overscan px above+below the viewport
  var GAP=14;                         // .pkg-card margin-bottom -- offsetHeight excludes it, so a card's
                                      // real vertical footprint is offsetHeight+GAP. Must match the CSS;
                                      // omitting it makes the page height "breathe" as cards mount/unmount
                                      // and corrupts jump offsets + scroll compensation.
  var pinRec=null, pinFrames=0;       // after a jump, re-snap the target to the top for a burst of frames
                                      // so NOTHING (measurement compensation, a late reflow, a stray native
                                      // anchor scroll) can drift it off. Released the instant the user acts.

  function key(p,m){ return p+'|'+(m||''); }
  function baseP(p){ return (p||'').split('?')[0]; }
  // Encoding-insensitive base purl: strip the ?qualifier AND decode %-escapes, so a scoped-npm
  // purl matches whether written encoded (pkg:npm/%40babel/core@1) or decoded (pkg:npm/@babel/core@1).
  // The cards store the raw (encoded) purl; a chat/codefix rl-pkg: link may carry either form. Mirrors
  // RL_purlDisp's decode -- which normalizes for DISPLAY only; this normalizes the MATCH key too.
  function normP(p){ var b=baseP(p||''); try{ return decodeURIComponent(b); }catch(e){ return b.replace(/%40/gi,'@'); } }

  function recFromTpl(t){ var d=t.dataset;
    return { purl:d.purl||'', manifest:d.manifest||'', status:d.status||'pass',
             cat:d.assessment||'', issue:d.issue||'0', act:d.act||'', upgrade:d.upgrade||'',
             upgradeDef:d.upgrade||'', danger:'0', h:(parseInt(d.h,10)||300),
             anchors:d.anchors||'', tpl:t, el:null, vsel:null, hidden:false }; }
  function recFromCard(c){ var st=(c.className.match(/pkg-card-(reject|warn|pass)/)||[])[1]||'pass';
    return { purl:c.getAttribute('data-purl')||'', manifest:c.getAttribute('data-manifest')||'',
             status:st, cat:c.getAttribute('data-assessment')||'', issue:c.getAttribute('data-issue')||'0',
             act:c.getAttribute('data-rl-act')||'',
             upgrade:c.getAttribute('data-rl-upgrade')||'', upgradeDef:c.getAttribute('data-rl-upgrade-default')||'',
             danger:c.getAttribute('data-rl-upgrade-danger')==='1'?'1':'0', h:0,
             anchors:'', tpl:null, el:c, vsel:null, hidden:false }; }

  function indexRecs(){ var i,r,a,k;
    for(i=0;i<recs.length;i++){ r=recs[i];
      byKey[key(r.purl,r.manifest)]=r; if(!(r.purl in byPurl)) byPurl[r.purl]=r;
      if(r.anchors){ a=r.anchors.split(' '); for(k=0;k<a.length;k++){ if(a[k]) byAnchor[a[k]]=r; } } } }
  function recompute(){ offs=new Array(active.length+1); offs[0]=0;
    for(var i=0;i<active.length;i++){ offs[i+1]=offs[i]+(active[i].h||300); } total=offs[active.length]; }
  function vTop(){ return vport.getBoundingClientRect().top + window.pageYOffset; }
  function schedule(){ if(raf) return; raf=requestAnimationFrame(function(){ raf=0; windowize(); }); }
  function clone(rec){ return rec.tpl.content.firstElementChild.cloneNode(true); }
  function afterMount(rec, el){ rec.el=el;
    if(window.RL_cardInit) window.RL_cardInit(el);
    if(rec.vsel && window.RL_vselApply){ try{ window.RL_vselApply(el, rec.vsel); }catch(e){} } }

  function windowize(){
    if(!VIRT || planRec || !vport) return;
    var i,s;
    if(!active.length){
      for(i=slots.length-1;i>=0;i--){ if(slots[i].el.parentNode) slots[i].el.parentNode.removeChild(slots[i].el); }
      slots=[]; topSp.style.height='0px'; botSp.style.height='0px'; return; }
    var vy=vTop(), vh=window.innerHeight;
    // Clamp the scroll input against the CURRENT document height. When a filter (or any change above
    // the deck) shrinks the page, the browser clamps pageYOffset to (scrollHeight-vh) -- but Firefox
    // applies that clamp asynchronously and fires NO scroll event, so a windowize that runs before it
    // reads a stale, too-large pageYOffset and computes an empty range (blank deck until the user
    // nudges). Clamping here computes the range at the position the browser is ABOUT to settle on,
    // deterministically -- no timers, and it protects every call site, not just the filter. vTop()
    // just forced a reflow (getBoundingClientRect), so scrollHeight is fresh once the spacers below
    // are current; setVisible runs a second pass so the shrunk botSp is reflected on the first repaint.
    var maxScroll=Math.max(0, document.documentElement.scrollHeight - vh);
    var sc=Math.min(window.pageYOffset, maxScroll);
    var lo=sc-vy-OVER, hi=sc+vh-vy+OVER;
    // Initialize to an EMPTY range, not the full range. When the viewport doesn't intersect the deck
    // (e.g. scrolled up to the dashboard/charts above it, or below it in the footer) neither loop
    // breaks, so these initializers stand: first>last mounts nothing. The old first=0/last=N-1
    // initializers meant a non-intersecting viewport mounted ALL cards -- with per-card layer
    // promotion that is thousands of GPU layers -> a raster/eviction storm that made any nearby
    // interaction (the charts) choppy. Both loops still break to the correct values when the deck IS
    // on screen; offs has N+1 entries so offs[first]/offs[last+1] stay in-bounds at the extremes.
    var first=active.length, last=-1;
    for(i=0;i<active.length;i++){ if(offs[i+1]>lo){ first=i; break; } }
    for(i=active.length-1;i>=0;i--){ if(offs[i]<hi){ last=i; break; } }
    for(i=slots.length-1;i>=0;i--){ s=slots[i];
      if(s.i<first||s.i>last){ if(s.el.parentNode) s.el.parentNode.removeChild(s.el);
        if(active[s.i]) active[s.i].el=null; slots.splice(i,1); } }
    var have={}; for(i=0;i<slots.length;i++) have[slots[i].i]=1;
    var comp=0, dirty=false, mounted=[];
    // Pass 1 -- insert + init every missing card, NO layout reads. Reading offsetHeight interleaved
    // with insertBefore (as before) forced one synchronous reflow per card per rAF batch; deferring
    // all measurements to pass 2 lets the browser lay out once for the whole batch.
    for(i=first;i<=last;i++){ if(have[i]) continue;
      var rec=active[i], el=clone(rec), ref=botSp;
      for(s=0;s<slots.length;s++){ if(slots[s].i>i){ ref=slots[s].el; break; } }
      vport.insertBefore(el, ref); slots.push({i:i,el:el}); slots.sort(function(a,b){return a.i-b.i;});
      afterMount(rec, el); mounted.push({i:i,rec:rec,el:el}); }
    // Pass 2 -- measure all at once (one reflow), reconcile height estimates + scroll compensation.
    for(var m=0;m<mounted.length;m++){ var mo=mounted[m], mh=mo.el.offsetHeight; if(mh>0) mh+=GAP;
      if(mh>GAP && Math.abs(mh-mo.rec.h)>1){ if((vy+offs[mo.i])<sc) comp+=(mh-mo.rec.h); mo.rec.h=mh; dirty=true; } }
    if(dirty) recompute();
    topSp.style.height=(offs[first]||0)+'px';
    botSp.style.height=Math.max(0,total-offs[last+1])+'px';
    if(comp && !pinRec) window.scrollBy(0,comp);   // an above-viewport card grew -> keep the content steady
  }                                                // (suppressed during a jump-pin, which re-snaps instead)
  function pinTick(){ if(!pinRec) return;
    if(pinRec.el) pinRec.el.scrollIntoView({block:'start'});   // hold the jumped-to card at the top
    if(--pinFrames>0) requestAnimationFrame(pinTick); else pinRec=null; }

  window.RL_DECK = {
    isVirt: VIRT,
    records: function(){ return recs; },
    find: function(purl, man){
      var r=byKey[key(purl,man)]; if(r) return r;
      r=byPurl[purl]; if(r) return r;
      var n=normP(purl), i; for(i=0;i<recs.length;i++){ if(normP(recs[i].purl)===n) return recs[i]; } return null; },
    findByAnchor: function(id){ return byAnchor[id]||null; },
    setVisible: function(pred){
      var vis=0, i, r, ok;
      for(i=0;i<recs.length;i++){ r=recs[i]; ok=!!pred(r); r.hidden=!ok;
        if(!VIRT && r.el) r.el.hidden=!ok; if(ok) vis++; }
      if(VIRT){
        // Flush every mounted slot BEFORE `active` is rebuilt. Slots index INTO `active` ({i,el});
        // once `active` becomes the filtered subset those indices point at different records, and
        // windowize's index-based unmount/mount would leave the pre-filter cards on screen (wrong
        // cards) and leak their detached nodes. Clear them here while the current `active` still
        // matches the mounted DOM -- the same flush scrollToRec already does before a jump.
        for(i=slots.length-1;i>=0;i--){ if(slots[i].el.parentNode) slots[i].el.parentNode.removeChild(slots[i].el);
          if(active[slots[i].i]) active[slots[i].i].el=null; }
        slots=[];
        active=[]; for(i=0;i<recs.length;i++){ if(!recs[i].hidden) active.push(recs[i]); }
        // Two synchronous passes: the first sets the (now-shrunk) bottom spacer, so the second reads
        // the correct document height and its scroll clamp bites -- mounting the right cards. Both run
        // in this task, so the browser paints only the final state (no blank flash). A trailing rAF is
        // a cheap belt for any layout the browser defers past this task; no magic-number timer.
        recompute(); windowize(); windowize();
        requestAnimationFrame(function(){ windowize(); }); }
      return vis; },
    scrollToRec: function(rec, flash){
      if(!rec) return;
      // An out-of-band jump (chat rl-pkg: link, nav) while planning mode is active would otherwise
      // mount idx..idx+3 cards into the vport alongside the single planning card and re-inflate the
      // spacers, breaking planning's one-card invariant. Leave planning first so the jump lands in the
      // normal windowed view (planningEnd clears planRec + re-windowizes before we mount the target).
      if(planRec && window.rlExitPlanning) window.rlExitPlanning();
      if(!VIRT){ if(rec.el){ rec.el.scrollIntoView({behavior:'smooth',block:'start'}); if(flash) window.RL_flash(rec.el); } return; }
      var idx=active.indexOf(rec); if(idx<0) return;
      // Off-screen card heights are estimates, so the cumulative offset to a far card drifts. Scrolling to
      // the estimated pixel (especially a smooth scroll, which lets concurrent measurement shift offsets
      // mid-animation) lands on a neighbour. Instead: explicitly mount the target (+ a few neighbours) at
      // its estimated offset via the top spacer, jump to it, then snap to the REAL mounted element -- exact
      // regardless of drift, because the target card itself is a real node even if the spacer above it is
      // estimated. windowize then reconciles overscan on the next frame.
      var i;
      for(i=slots.length-1;i>=0;i--){ if(slots[i].el.parentNode) slots[i].el.parentNode.removeChild(slots[i].el); if(active[slots[i].i]) active[slots[i].i].el=null; }
      slots=[];
      var last=Math.min(active.length-1, idx+3);
      topSp.style.height=(offs[idx]||0)+'px';
      for(i=idx;i<=last;i++){ var el=clone(active[i]); vport.insertBefore(el, botSp); slots.push({i:i,el:el}); afterMount(active[i], el); }
      botSp.style.height=Math.max(0,total-offs[last+1])+'px';
      window.scrollTo(0, Math.max(0, vTop()+(offs[idx]||0)-16));
      if(rec.el){ rec.el.scrollIntoView({block:'start'}); if(flash) window.RL_flash(rec.el); }
      // Then pin it to the top for ~24 frames. windowize won't compensate while pinned; each frame re-snaps
      // the real element, so measurement drift, late reflow, or a native anchor scroll all get overridden --
      // the card ends exactly at the top regardless of estimate accuracy. Any user input releases the pin.
      pinRec=rec; pinFrames=24; requestAnimationFrame(pinTick); },
    planningMount: function(rec){
      if(!VIRT) return rec.el;
      var i;
      if(planEl&&planEl.parentNode) planEl.parentNode.removeChild(planEl);
      if(planRec) planRec.el=null;
      planRec=rec;
      for(i=slots.length-1;i>=0;i--){ if(slots[i].el.parentNode) slots[i].el.parentNode.removeChild(slots[i].el);
        if(active[slots[i].i]) active[slots[i].i].el=null; }
      slots=[]; if(topSp) topSp.style.height='0px'; if(botSp) botSp.style.height='0px';
      var el=clone(rec); vport.insertBefore(el, botSp); planEl=el; afterMount(rec, el); return el; },
    planningEnd: function(){
      if(!VIRT){ planRec=null; return; }
      if(planEl&&planEl.parentNode) planEl.parentNode.removeChild(planEl);
      if(planRec) planRec.el=null; planEl=null; planRec=null; recompute(); windowize(); },
    noteVsel: function(card, ver, status, upgrade, danger){
      var r=byKey[key(card.getAttribute('data-purl')||'', card.getAttribute('data-manifest')||'')];
      if(!r) return; r.vsel=ver||null; if(status) r.status=status;
      r.upgrade=upgrade||''; r.danger=danger?'1':'0'; },
    relayout: function(){ if(VIRT){ recompute(); windowize(); } }
  };

  function build(){
    var pkgs=document.getElementById('rl-pkgs'); if(!pkgs) return;
    var i;
    if(VIRT){
      vport=document.getElementById('rl-vport');
      if(vport){
        topSp=document.createElement('div'); topSp.className='rl-vspace'; topSp.setAttribute('aria-hidden','true');
        botSp=document.createElement('div'); botSp.className='rl-vspace'; botSp.setAttribute('aria-hidden','true');
        vport.appendChild(topSp); vport.appendChild(botSp); }
      var ts=pkgs.querySelectorAll('template.rl-card-tpl');
      for(i=0;i<ts.length;i++) recs.push(recFromTpl(ts[i]));
    } else {
      var cs=pkgs.querySelectorAll('.pkg-card[data-purl]');
      for(i=0;i<cs.length;i++) recs.push(recFromCard(cs[i]));
    }
    indexRecs(); active=recs.slice();
    if(VIRT && vport){
      recompute();
      try{ windowize(); }
      catch(e){   // never leave the findings blank -- fall back to mounting every card
        for(i=0;i<recs.length;i++){ if(!recs[i].el){ var el=clone(recs[i]); vport.insertBefore(el, botSp); afterMount(recs[i], el); } } }
      window.addEventListener('scroll', schedule, {passive:true});
      window.addEventListener('resize', schedule, {passive:true});
      // Class-level belt: ANY change to the document's height -- a filter collapsing the tables above
      // the deck, planning mode toggling sections, a version-switch panel growing a card -- can move
      // the deck and trigger a scroll clamp the window 'scroll' listener never hears. A ResizeObserver
      // on <body> fires AFTER layout settles (so geometry is final by definition) and re-windows via
      // the same rAF-throttled schedule(). Feature-guarded; the per-feature calls above are the
      // fallback on engines without ResizeObserver.
      if(window.ResizeObserver){
        try{ new ResizeObserver(function(){ schedule(); }).observe(document.body); }catch(e){} }
      // Any genuine user input releases a jump-pin immediately, so the pin never fights the user.
      ['wheel','touchstart','keydown','mousedown'].forEach(function(ev){
        window.addEventListener(ev, function(){ pinRec=null; }, {passive:true}); });
    }
  }
  build();
})();
"""


_LARGE_REPORT_PKGS = 800

# Above this many rendered package cards, the report virtualizes the findings section: cards are emitted
# as inert <template> nodes (excluded from the render tree, so no restyle/reflow cost) and only the
# on-screen handful is mounted into #rl-vport by the windowing core (_VIRT_JS). This keeps the live DOM
# tiny regardless of package count -- the real fix for the per-interaction lag the browser notice warns
# about. Below the threshold, cards are baked live as before (zero change, works without JS).
_VIRT_PKGS = 400


def _card_height_est(pkg):
    """Rough rendered-pixel seed for a package card, so the virtualizer's scrollbar and jump offsets are
    close before it has measured the card for real. The rendered height is the header + version row + SAFE
    grid (the base) plus one row per finding in the CVE table; candidate version preview panels are hidden
    (0 rendered height) so they don't count. The windowing core measures real offsetHeight on mount and
    corrects this seed, so a close approximation suffices -- but a low bias makes far-jump offsets drift, so
    the base reflects a real clean card (~360px), not a floor."""
    findings = pkg.get("findings") or []
    return 360 + 50 * len(findings)


# ReversingLabs "RL" corporate mark (from the portal UI asset library), embedded as a
# self-contained data-URI favicon so the report needs no external file — it works offline
# and over file://. The visible clipPath in the source SVG exactly bounds the two glyph
# paths, so dropping it changes nothing. Rendered as the white RL mark on the RL brand red
# (#f6143f — the exact red of the product's shipped favicon.png) for a high-contrast tab icon.
_FAVICON_SVG = (
    '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 98 98">'
    '<rect width="98" height="98" fill="#f6143f"/>'
    '<path fill="#fff" d="M56.3984 67.8699L56.3984 30.665L63.4178 30.665L63.4178 61.9625'
    'L79.1939 61.9625L79.1939 67.8699L56.3984 67.8699Z"/>'
    '<path fill="#fff" d="M20.2617 67.8697L29.0417 52.6958C26.9835 51.9208 25.2388 50.4879 '
    '24.0785 48.6196C22.9181 46.7513 22.4071 44.5522 22.6247 42.3637L22.6247 42.0626C22.6247 '
    '32.2401 30.0379 30.4795 39.0032 30.4795C42.7561 30.4795 46.1152 30.4795 49.4048 30.7112'
    'L49.4048 67.9392L42.5939 67.9392L42.5939 54.2016L39.1422 54.2016C37.9839 54.2016 36.8255 '
    '54.2016 35.8989 54.2016L27.6749 67.9855L20.2617 67.8697ZM29.5282 42.3869C29.5282 47.2055 '
    '32.3776 48.5722 38.7946 48.5722C40.0919 48.5722 41.3429 48.5722 42.6402 48.5722L42.6402 '
    '36.3637C33.5359 36.3637 29.5282 36.3637 29.5282 42.1552V42.3869Z"/>'
    '</svg>'
)


def _favicon_link():
    """A self-contained SVG data-URI <link> for the RL logo favicon (no external file)."""
    return (f'<link rel="icon" type="image/svg+xml" '
            f'href="data:image/svg+xml,{quote(_FAVICON_SVG)}">\n')


def _html_page(title, body, profile_path="", bridge_port=_BRIDGE_PORT, bridge_token="", pkg_count=0, virt=False):
    return (
        f'<!DOCTYPE html>\n<html lang="en" data-theme="light">\n<head>\n'
        f'<meta charset="utf-8">\n'
        # Set the theme on <html> synchronously, before the body renders, so the first paint is already
        # the right theme. Without this the page paints with the hardcoded data-theme="light" default
        # and the bottom-of-page _JS flips it to dark on load -- one visible light frame (a blink).
        # Mirrors _JS's sessionStorage+OS logic exactly, so it is idempotent with the later applyTheme.
        '<script>(function(){try{'
        'var t=sessionStorage.getItem("theme")||(matchMedia("(prefers-color-scheme:dark)").matches?"dark":"light");'
        'var h=document.documentElement;h.dataset.theme=t;h.style.colorScheme=t;'
        '}catch(e){}})();</script>\n'
        # Project-scoped storage-key namer. Every bridge report is served from the same loopback
        # origin (default port 7357, reused once a project's bridge idles out) and file:// reports all
        # share one origin, so bare localStorage keys leak plan/chat state between projects. Suffixing
        # with document.title (the project name, like the browser-notice key does) keeps each separate.
        '<script>window.RL_SK=function(k){return k+":"+(document.title||"");};</script>\n'
        f'<meta name="viewport" content="width=device-width,initial-scale=1">\n'
        f'{_favicon_link()}'
        f'<title>{_esc(title)}</title>\n'
        f'<style>\n{_THEME_TOKENS}{_CSS}{_BRIDGE_CSS}{_PROFILE_CSS}</style>\n</head>\n<body>\n'
        f'<svg width="0" height="0" aria-hidden="true" style="position:absolute"><defs>'
        f'<linearGradient id="rl-ai-grad" x1="0" y1="0" x2="1" y2="1">'
        f'<stop offset="0" stop-color="#a855f7"/><stop offset="1" stop-color="#3b82f6"/>'
        f'</linearGradient></defs></svg>\n'
        f'<div class="top-ctrls">'
        f'<span class="rl-bridge-chip rl-bridge-off" id="rl-bridge-chip" title="Claude bridge: offline">'
        f'<button type="button" class="rl-bridge-plus" id="rl-bridge-plus" title="New AI chat" aria-label="New chat">{_ICONS["plus"]}</button>'
        f'<span class="rl-bridge-label">Claude</span><span class="rl-bridge-dot"></span>'
        f'<button type="button" class="rl-bridge-hist" id="rl-bridge-hist" title="Chat history — reopen a past conversation" aria-label="Chat history">{_ICONS["history"]}</button>'
        f'</span>'
        f'<button type="button" class="rl-refresh" id="rl-refresh" title="Report updated — click to refresh" aria-label="Refresh report">{_ICONS["refresh"]}<span>Refresh</span></button>'
        f'<button type="button" class="theme-toggle rl-exit-plan" id="rl-exit-plan" title="Exit planning mode" aria-label="Exit planning mode">{_ICONS["close"]}</button>'
        f'<button type="button" class="theme-toggle" id="rl-gear" title="Edit scan profile" aria-label="Edit scan profile">{_ICONS["gear"]}</button>'
        f'<button class="theme-toggle" onclick="toggleTheme()" id="themeBtn" aria-label="Toggle theme">{_ICONS["moon"]}</button>'
        f'</div>\n'
        # Non-Chromium large-report performance notice — hidden until the JS below decides to show it.
        f'<div class="rl-browser-notice" id="rl-browser-notice" role="status" hidden>'
        f'<span class="rl-bn-ico">{_ICONS["info"]}</span>'
        f'<span class="rl-bn-txt">This report has <b>{pkg_count:,}</b> packages and renders best in a '
        f'<b>Chromium-based browser</b> (Chrome, Edge). Firefox and Safari may feel sluggish when opening '
        f'menus, dragging, or hovering on a report this large.</span>'
        f'<button type="button" class="rl-bn-x" aria-label="Dismiss">{_ICONS["close"]}</button>'
        f'</div>\n'
        f'<div class="lc-tip" id="lc-tip"></div>\n'
        f'<div class="report">\n{body}\n</div>\n'
        # Planning-mode navigator (shown only under body.rl-planning): big prev/next circles
        # flanking the focused card + a progress pill.
        f'<div id="rl-plan-ui">'
        f'<button type="button" class="rl-plan-nav rl-plan-prev" id="rl-plan-prev" aria-label="Previous package">{_ICONS["chevL"]}</button>'
        f'<button type="button" class="rl-plan-nav rl-plan-next" id="rl-plan-next" aria-label="Next package">{_ICONS["chevR"]}</button>'
        f'<div class="rl-plan-progress" id="rl-plan-progress" aria-live="polite"></div>'
        f'</div>\n'
        f'{_DT_MODAL}\n'
        f'<script>\nwindow.RL_BRIDGE_PORT={bridge_port};\nwindow.RL_BRIDGE_TOKEN={json.dumps(bridge_token or "")};\n'
        f'window.RL_PROFILE_PATH={json.dumps(profile_path or "")};\nwindow.RL_ICO={json.dumps(_ICONS)};\n'
        f'window.RL_TARGET_CHOICES={json.dumps(_target_choices())};\n'
        # Headers for every bridge call: the capability token (+ JSON content-type for writes).
        # /ping is exempt (public liveness probe, kept a simple request for autodetect).
        f'window.RL_HDR=function(json){{var h=json?{{"Content-Type":"application/json"}}:{{}};'
        f'if(window.RL_BRIDGE_TOKEN)h["X-RL-Bridge-Token"]=window.RL_BRIDGE_TOKEN;return h;}};\n'
        # One clipboard-copy path for every call site (chat, kebabs, hashes, code): async clipboard
        # with a hidden-textarea execCommand fallback for non-secure/`file://` contexts, then the
        # optional onOk (toast). Previously only one site had the fallback; the rest silently failed.
        r'window.RL_clip=function(text,onOk){var ok=function(){if(typeof onOk==="function")onOk();};'
        r'function fb(){try{var ta=document.createElement("textarea");ta.value=text;ta.style.position="fixed";ta.style.top="-9999px";document.body.appendChild(ta);ta.select();document.execCommand("copy");document.body.removeChild(ta);ok();}catch(e){}}'
        r'if(navigator.clipboard&&navigator.clipboard.writeText){navigator.clipboard.writeText(text).then(ok,fb);}else{fb();}};'
        '\n'
        # Display-only purl decoder: percent-decode the base (so an npm scope %40hookform renders as
        # @hookform) while leaving the ?artifact= qualifier and the underlying data/copy value RAW --
        # rl-protect always gets the canonical percent-encoded purl. Use for any user-facing purl text.
        r'window.RL_purlDisp=function(p){if(!p)return "";var i=p.indexOf("?");var b=i<0?p:p.slice(0,i);var q=i<0?"":p.slice(i);try{b=decodeURIComponent(b);}catch(e){b=b.replace(/%40/gi,"@");}return b+q;};'
        '\n'
        f'window.RL_PKG_COUNT={pkg_count};window.RL_LARGE_PKGS={_LARGE_REPORT_PKGS};'
        f'window.RL_VIRT={"true" if virt else "false"};\n'
        # Large-report notice for non-Chromium engines. Chromium is detected by userAgentData (present
        # only on Blink) with a window.chrome + UA fallback for older Chromium. Firefox/Safari lack both
        # -> they see the notice once (dismissal remembered in localStorage) when the report is large.
        r'(function(){var n=document.getElementById("rl-browser-notice");if(!n)return;'
        # Dismissal is per-report: the key includes the document title (which carries the project name),
        # so dismissing one project's notice does not suppress another's — even when both are served on
        # the same 127.0.0.1 port (localStorage is per-origin, so a bare key would leak across reports).
        r'var K="rl_browser_notice:"+document.title;'
        r'var big=(window.RL_PKG_COUNT||0)>(window.RL_LARGE_PKGS||800);'
        r'var isChromium=!!(navigator.userAgentData)||(!!window.chrome&&/\bChrome\//.test(navigator.userAgent));'
        r'var seen=false;try{seen=localStorage.getItem(K)==="1";}catch(e){}'
        r'if(big&&!isChromium&&!seen){n.hidden=false;}'
        r'var x=n.querySelector(".rl-bn-x");if(x)x.addEventListener("click",function(){n.hidden=true;try{localStorage.setItem(K,"1");}catch(e){}});})();'
        '\n'
        f'{_VIRT_JS}{_JS}{_DT_CORE_JS}{_DT_MODAL_JS}{_BRIDGE_JS}{_PROFILE_JS}{_SCROLL_LOCK_JS}{_SCROLL_KEEP_JS}</script>\n'
        # The icon sprite goes last, after every render call (body + chrome above) has registered its
        # paths via _svg(); <use> refs earlier in the document resolve to it by id regardless of order.
        f'{_sprite_defs()}\n'
        f'</body>\n</html>'
    )

# ---------------------------------------------------------------------------
# Data helpers
# ---------------------------------------------------------------------------

_PLAN_ROOT = None


def _plan_location_root(plan_path):
    """<project> for a plan file under <project>/.rl-protect/..., else None."""
    p = Path(plan_path).resolve()
    for anc in p.parents:
        if anc.name == ".rl-protect":
            return anc.parent
    return None


def _resolve_project_root(report, manifests):
    """Snippet/label root: the plan file's location, then the recorded project, then the manifest parent."""
    if _PLAN_ROOT is not None:
        return _PLAN_ROOT
    _proj = report.get("project") or ""
    if _proj and _proj != "Unknown":
        return Path(_proj)
    _mf = manifests[0].get("file", "") if manifests else ""
    _mp = Path(_mf).parent if _mf and _mf not in ("unknown", ".") else None
    return _mp if _mp and str(_mp) not in ("", ".") else None


def _load(path):
    if not path.exists():
        print(f"Error: plan file not found: {path}", file=sys.stderr)
        sys.exit(2)
    if path.suffix == ".db":
        import subprocess
        plan_py = Path(__file__).parent / "plan.py"
        r = subprocess.run(
            [sys.executable, str(plan_py), "export", "--plan", str(path)],
            capture_output=True, text=True, encoding="utf-8",
        )
        if r.returncode != 0:
            print(f"Error: plan export failed: {r.stderr}", file=sys.stderr)
            sys.exit(2)
        return json.loads(r.stdout)
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        print(f"Error: invalid JSON: {exc}", file=sys.stderr)
        sys.exit(2)


# ---------------------------------------------------------------------------
# Policy callout acceptance
#
# For each failing policy violation code, acc_data is sourced in two ways:
#
# NON-CVE CODES  (secrets, hardening, etc. — SQ3[0-3]xxx / TH codes)
#   Look up accepted NOT_CVE plan findings where f["id"] == code and
#   remediation.status == "accepted_risk".  Triager Step 7 writes these.
#
# SQ31xxx CODES  (vulnerabilities — folded into CVE findings, never NOT_CVE)
#   Synthesised at render time: find CVE findings matching the code's
#   _VULN_CODE_CHECKS predicate; if none are active (non-FP, non-NA,
#   non-accepted_risk, non-resolved) and at least one is accepted_risk,
#   borrow that finding's remediation dict as acc_data.
#
# RENDERING  (_policy_callout)
#   acc_data present  → ACCEPTED badge (rtag-acc, purple) + safe-ov ⓘ icon
#                        showing statement, summary, and audit trail
#   acc_data absent   → status badge (FAIL/WARN/PASS) from effective status
#                        effective = ov.to_status if scanner override else raw
#                        ov_data ⓘ icon shown when a scanner override exists
# ---------------------------------------------------------------------------


def _vuln_code_resolution(matched):
    """Provenance for a vulnerability-policy code (SQ31xxx) whose matching CVEs were ALL cleared by
    triage but NONE risk-accepted. The row renders a green PASS badge (triage overrode the scanner
    FAIL) + a provenance ⓘ; this returns {summary} naming WHY, so the row KEEPS its provenance
    (symmetric with the ACCEPTED path and the CVE table) instead of a stale scanner FAIL."""
    reasons: list = []
    for f in matched:
        verdict = (f.get("triage") or {}).get("verdict")
        if _is_component_fixed(f):
            r = "component patched"
        elif (f.get("remediation") or {}).get("status") == "resolved":
            r = "fixed"
        elif verdict == "FALSE_POSITIVE":
            r = "false positive"
        elif verdict == "NOT_CVE":
            r = "not a CVE"
        else:
            r = "not reachable"
        if r not in reasons:
            reasons.append(r)
    n = len(matched)
    return {"summary": f"{n} matching CVE{'s' if n != 1 else ''} cleared by triage ({', '.join(reasons)})."}


def _policy_finding_resolution(f):
    """Provenance for a NON-vuln policy finding cleared by triage but not risk-accepted (FALSE_POSITIVE
    -> dismissed, or remediation resolved -> fixed). Same green-PASS + ⓘ treatment as
    _vuln_code_resolution, so an ordinary policy code (SQ14xxx etc.) never lingers as a stale FAIL/WARN
    after the SAFE card already went green. Returns {summary}."""
    verdict = (f.get("triage") or {}).get("verdict")
    rem     = f.get("remediation") or {}
    if verdict == "FALSE_POSITIVE":
        reason = "dismissed as false positive"
    elif rem.get("status") == "resolved":
        reason = "fixed"
    else:
        reason = "cleared by triage"
    note = (f.get("triage") or {}).get("notes") or rem.get("summary") or ""
    return {"summary": f"Resolved by triage ({reason})." + (f" {note}" if note else "")}


def _vuln_code_row(code, pkg, vuln_scan):
    """(effective, acc_data, res_data) for a vulnerability policy code (SQ31xxx). These codes carry no
    collected finding, so their severity is derived to MATCH the SAFE Vulnerabilities card EXACTLY:
    the catalogue tier (`_VULN_CODE_STATUSES`) **capped at the category scan status** via `_less_severe`
    — so a lenient profile that gates a CVE *below* its catalogue tier is honoured and the row can never
    read more severe than the card (the D1 bug: `max(tier, gate)` was unbounded above) — WHILE a matching
    CVE is still active. Once the matching CVEs are all handled the check clears (ACCEPTED, or
    resolved-by-triage PASS + ⓘ). `vuln_scan` is the vulnerabilities category scan status. Shared by the
    FAIL pass and the risk-aware pass so the two paths can't drift (D2)."""
    pred    = _VULN_CODE_CHECKS[code]
    matched = [f for f in pkg.get("findings", []) if f.get("type") == "vulnerability" and pred(f)]
    tier    = _VULN_CODE_STATUSES.get(code, "warning")
    if matched and _has_active_vuln_for(matched, pred):
        return _less_severe(vuln_scan, tier), None, None
    if matched:                                  # all matching CVEs handled -> the check is cleared
        acc = next((f.get("remediation") for f in matched
                    if (f.get("remediation") or {}).get("status") == "accepted_risk"), None)
        return "pass", acc, (None if acc else _vuln_code_resolution(matched))
    return "pass", None, None                    # no CVE matches this check -> genuinely passing


def _load_policy_violations(plan):
    """Load failing policy violations from plan packages, keyed by purl.

    Each entry is a tuple: (code, description, count, ov_data, effective, acc_data, res_data)
      ov_data  — profile-level override dict, or None
      acc_data — acceptance remediation dict (ACCEPTED badge), or None
      res_data — {summary} when the finding was cleared by TRIAGE but not risk-accepted
                 (FALSE_POSITIVE / resolved / all matching CVEs not-reachable): renders a green PASS
                 badge + provenance ⓘ instead of a stale FAIL/WARN, else None
    """
    result = {}
    for pkg in plan.get("analysis", {}).get("packages", []):
        purl       = pkg.get("purl", "")
        violations = pkg.get("policy_violations") or {}
        # The vulnerabilities category scan status caps every SQ31xxx row (see _vuln_code_row) so a
        # vuln policy row can never read more severe than the Vulnerabilities SAFE card. "fail" (no
        # cap) when the package has no vulnerabilities card to match.
        vuln_scan  = _effective_category_status(pkg, "vulnerabilities", "scan") or "fail"

        # Index the non-CVE plan findings by code, so a policy row can consult the finding that backs
        # it: risk-accepted -> ACCEPTED; FALSE_POSITIVE / resolved -> resolved-by-triage (PASS + ⓘ).
        findings_by_code: "dict[str, dict]" = {}
        for f in pkg.get("findings", []):
            if f.get("type") in ("vulnerability", "threats", "malware"):
                continue
            findings_by_code.setdefault(f.get("id"), f)

        failing = []
        # First pass — scanner FAIL codes.
        for code, v in violations.items():
            raw      = v.get("status", "pass")
            ov       = v.get("override")
            effective = (ov.get("to_status") or raw) if ov else raw
            if effective != "fail":
                continue
            ov_data  = {**ov, "from_status": raw} if ov else None
            acc_data = res_data = None
            if code in _VULN_CODE_CHECKS:
                # SQ31xxx vuln codes fold into CVE findings (no NOT_CVE row). Derive severity +
                # clearance from the matching CVEs, capped at the card — the SAME shared helper the
                # risk-aware pass uses, so a fail-gate vuln code can't disagree with the card either.
                effective, acc_data, res_data = _vuln_code_row(code, pkg, vuln_scan)
            else:
                # Ordinary policy code: consult its backing NOT_CVE finding. Accepted -> ACCEPTED;
                # cleared by triage (FALSE_POSITIVE / resolved) -> resolved-by-triage. (audit fix: the
                # old lookup only honored acceptance keyed on verdict==NOT_CVE and never consulted
                # FALSE_POSITIVE / resolved, so such a code still printed a stale FAIL while the
                # sibling SAFE card went green.)
                bf = findings_by_code.get(code)
                if bf is not None:
                    if (bf.get("remediation") or {}).get("status") == "accepted_risk":
                        acc_data = bf.get("remediation")
                    elif not _policy_active_for(bf, "fixed"):
                        res_data = _policy_finding_resolution(bf)
            failing.append((code, v.get("description", ""), v.get("violations", 0), ov_data, effective, acc_data, res_data))

        # Second pass — surface the policy findings the FAIL loop above does not cover: gate-warning
        # violations and gate-passing checks that still carry a catalogue risk tier ("suppressed
        # risks"). Row severity = worst of the catalogue tier (unless the category was downgraded)
        # and the post-override gate; a finding ranking pass is skipped.
        gate_codes = {t[0] for t in failing}
        for f in pkg.get("findings", []):
            if f.get("type") in ("vulnerability", "threats", "malware"):
                continue
            code = f.get("id")
            if code in gate_codes:
                continue
            rank = _finding_eff_rank(f, violations, _cat_floor_tier(pkg, f.get("type")))
            if rank == 0:
                continue
            effective = "fail" if rank >= 2 else "warning"
            ov       = violations.get(code, {}).get("override")
            ov_data  = {**ov, "from_status": violations.get(code, {}).get("status", "pass")} if ov else None
            rem      = f.get("remediation") or {}
            acc_data = res_data = None
            if rem.get("status") == "accepted_risk":
                acc_data = rem
            elif not _policy_active_for(f, "fixed"):   # FALSE_POSITIVE or resolved -> resolved-by-triage
                res_data = _policy_finding_resolution(f)
            v        = violations.get(code, {})
            failing.append((code, f.get("label", ""), v.get("violations", 0), ov_data, effective, acc_data, res_data))

        # Third pass — the remaining policy checks the two passes above did not surface, so the full
        # auditable posture is available. Row severity is RISK-AWARE, matching the SAFE cards:
        #   * A vuln code (SQ31xxx) goes through `_vuln_code_row` (the same helper the FAIL pass uses):
        #     its catalogue tier CAPPED at the vulnerabilities card's scan status while a matching CVE
        #     is active, else cleared. This is why SQ31105 "high severity vulnerabilities" reads WARN
        #     (matching the amber card) not a bare gate PASS — and, via the cap, never reads MORE severe
        #     than the card under a lenient profile.
        #   * A non-vuln code reaching here is a gate pass: informational, or an accepted finding
        #     whose tier no longer floors it (a downgraded category) - it keeps its acceptance mark.
        seen = {t[0] for t in failing}
        for code, v in violations.items():
            if code in seen:
                continue
            raw      = v.get("status", "pass")
            ov       = v.get("override")
            gate     = (ov.get("to_status") or raw) if ov else raw
            ov_data  = {**ov, "from_status": raw} if ov else None
            if code in _VULN_CODE_CHECKS:
                effective, acc_data, res_data = _vuln_code_row(code, pkg, vuln_scan)
            else:
                bf = findings_by_code.get(code)
                acc = (bf.get("remediation") or {}) if bf is not None else {}
                effective, acc_data, res_data = gate, (acc if acc.get("status") == "accepted_risk" else None), None
            failing.append((code, v.get("description", ""), v.get("violations", 0), ov_data, effective, acc_data, res_data))

        if failing:
            result[purl] = failing
    return result


def _cve_active(f, lens):
    """Whether a vulnerability finding is still an OPEN risk under `lens` — the single predicate
    every CVE count/chip/label/tile shares so they can never disagree on dismissed, not-reachable,
    or closed CVEs (the class of bug where a severity tile counted a FALSE_POSITIVE the chips
    dropped). Caller filters by type == "vulnerability".
      triaged — drops FALSE_POSITIVE / NOT_CVE verdicts, rl-protect's TRIAGED clearance flag,
                and not-reachable findings (reachability == not_affected).
      fixed   — additionally drops closed findings (remediation accepted_risk / resolved).
    Mirrors _vuln_active_for; not meant for the raw 'scan' view (it always applies triage
    outcomes). Transitive-source deferral (host defers to an accepted source) is layered on by
    the individual callers that have the source map."""
    if (f.get("triage") or {}).get("verdict") in ("FALSE_POSITIVE", "NOT_CVE"):
        return False
    if "TRIAGED" in ((f.get("assessment") or {}).get("exploit") or []):
        return False
    if ((f.get("assessment") or {}).get("reachability") or {}).get("state") == "not_affected":
        return False
    if lens == "fixed" and (f.get("remediation") or {}).get("status") in ("accepted_risk", "resolved"):
        return False
    return True


def _finding_activity_score(f):
    """Lower = more active. Used to pick the 'worst' representative when the
    same CVE appears in multiple packages with different triage/remediation state."""
    triage = f.get("triage") or {}
    rem    = f.get("remediation") or {}
    reach  = ((f.get("assessment") or {}).get("reachability") or {}).get("state")
    score  = 0
    if triage.get("verdict") == "FALSE_POSITIVE":                       score += 100
    if "TRIAGED" in ((f.get("assessment") or {}).get("exploit") or []): score += 100
    # accepted_risk and resolved are BOTH closed -> deprioritise equally, so a live/exploitable
    # instance of the same CVE (score 0) wins the dedup over a closed copy. Mirrors _cve_active,
    # which drops both. Omitting accepted_risk let an accepted copy tie at 0 and win on iteration
    # order, so _collect_stats counted the CVE as accepted -> Exploitable/severity tiles undercounted.
    if rem.get("status") in ("resolved", "accepted_risk"):              score += 10
    if reach == "not_affected":                                         score += 1
    return score


def _dedup_cve_findings(packages):
    """Walk all findings; dedup vulnerability findings by CVE id (worst-state wins).
    Non-vulnerability findings (threats, malware) pass through unchanged."""
    cve_winner = {}
    others = []
    for pkg in packages:
        for f in pkg.get("findings", []):
            cve_id = f.get("id") if f.get("type") == "vulnerability" else None
            if cve_id:
                existing = cve_winner.get(cve_id)
                if existing is None or _finding_activity_score(f) < _finding_activity_score(existing):
                    cve_winner[cve_id] = f
            else:
                others.append(f)
    return list(cve_winner.values()) + others


# ---------------------------------------------------------------------------
# Dashboard stats
#
# FINDINGS TILE   stats["total"]
#   Deduped CVEs (one per CVE id, worst state wins) plus the *real* non-CVE findings:
#   malware/threats always, and policy findings only when they carry a warning/fail
#   risk_tier. Informational pass-tier policy checks are tracked in the plan but
#   excluded here so they do not drown the headline count.
#
# SEVERITY TILES, TRIAGE AND REMEDIATION BREAKDOWN
#   stats["critical/high/medium/low"], stats["confirmed/exploitable/…"],
#   stats["remediated/accepted/blocked/pending"]
#   Vulnerability findings only (type == "vulnerability").
#   Closed findings skip the active counters: accepted_risk → stats["accepted"],
#   resolved → stats["remediated"]. Neither inflates severity, exploitability,
#   confirmed, or pending — a fixed/accepted CVE is no longer an active risk.
#   reject_pkgs uses effective_status (not raw recommendation) so accepted/fixed
#   packages do not inflate the MEDIUM risk threshold.
#
# OVERALL RISK  (_overall_risk)
#   HIGH   → exploitable CVEs (active), malware packages, OR gov-blocked packages
#   MEDIUM → critical/high CVSS active CVEs, OR effective REJECT packages
#   LOW    → confirmed active findings (no critical/high, no rejections)
#   CLEAR  → no active confirmed findings, no rejections
# ---------------------------------------------------------------------------


def _develop_only(pkg):
    return pkg.get("scenarios") == ["develop"]


def _develop_only_deferral(rem):
    return rem.get("status") == "skipped" and rem.get("deferred") == "develop_only"


def _gov_blocking(pkg):
    """True if the package has a governance block that has NOT been accepted. A governance
    acceptance (`acceptance` overlay on the entry, like a CVE acceptance) closes the block:
    it no longer forces REJECT / HIGH risk, though it still renders (as ACCEPTED) in the callout."""
    return any(g.get("status") == "blocked" and not g.get("acceptance")
               for g in (pkg.get("governance") or []))


def _gov_accepted(pkg):
    """True if the package has a governance block WE accepted (blocked + acceptance overlay).
    The scanner's own recommendation still carries that gate as REJECT/WARN, so once accepted the
    badge must not trust the scanner recommendation — it derives from the residual SAFE risk instead."""
    return any(g.get("status") == "blocked" and g.get("acceptance")
               for g in (pkg.get("governance") or []))


def _collect_stats(packages):
    stats = {
        "packages": len(packages),
        "total": 0,
        "critical": 0, "high": 0, "medium": 0, "low": 0,
        "confirmed": 0, "confirmed_active": 0, "false_positive": 0, "not_cve": 0,
        "remediated": 0, "accepted": 0, "blocked": 0, "pending": 0,
        "malware_pkgs": 0, "exploitable": 0, "gov_pkgs": 0, "reject_pkgs": 0,
        "not_reachable": 0,
    }
    # Per-package counters (don't dedup by CVE)
    for pkg in packages:
        if _gov_blocking(pkg):
            stats["gov_pkgs"] += 1
        if _pkg_badge(pkg) == "REJECT":
            stats["reject_pkgs"] += 1
        if any(f.get("type") in ("threats", "malware") for f in pkg.get("findings", [])):
            stats["malware_pkgs"] += 1
    # Per-finding counters (vulnerability findings only, deduped by CVE id)
    for f in _dedup_cve_findings(packages):
        if f.get("type") != "vulnerability":
            # Count malware/threats always, and policy findings only when they carry a
            # warning/fail risk tier. Informational pass-tier checks are tracked in the
            # plan but excluded from the headline Findings count so they don't drown it.
            tier = (f.get("assessment") or {}).get("risk_tier")
            if f.get("type") in ("threats", "malware") or tier in ("warning", "fail"):
                stats["total"] += 1
            continue
        stats["total"] += 1
        triage     = f.get("triage") or {}
        verdict    = triage.get("verdict")
        rem        = f.get("remediation") or {}
        rem_status = rem.get("status")
        if "TRIAGED" in ((f.get("assessment") or {}).get("exploit") or []):
            continue
        # Closed findings (risk accepted or fixed) count in their own bucket and never
        # inflate the active severity / exploitability / confirmed counts.
        if rem_status == "accepted_risk":
            stats["accepted"] += 1
            continue
        if rem_status == "resolved":
            stats["remediated"] += 1
            continue
        if _is_component_fixed(f):
            # component_fixed is closed exactly like a resolved finding: the CVE row renders FIXED
            # (not "NOT REACHABLE") and the badge treats it as closed. Route it to the same bucket
            # and stop, so it never inflates the active confirmed / pending / not_reachable counts
            # (which would contradict the FIXED row and the APPROVE badge).
            stats["remediated"] += 1
            continue
        # Severity histogram counts only findings still active (the shared _cve_active rule):
        # a FALSE_POSITIVE or not-reachable CVE is not a live risk and must not inflate the tiles
        # or, via _overall_risk, the hero — matching the chips/label. (accepted_risk/resolved were
        # already routed to their own buckets above.) The categorisation counters below
        # (exploitable / not_reachable / confirmed / false_positive / …) are triage-outcome
        # breakdowns and deliberately keep counting those states.
        if _cve_active(f, "fixed"):
            score = _effective_cvss(f)
            sev   = cvss_severity(score)
            if sev == "crit":   stats["critical"] += 1
            elif sev == "high": stats["high"]   += 1
            elif sev == "med":  stats["medium"] += 1
            elif sev == "low":  stats["low"]    += 1
            # confirmed_active: confirmed verdicts that are still a LIVE risk (active under the
            # 'fixed' lens — reachable, not closed/accepted). Drives the hero's LOW tier so a
            # not-reachable / closed confirmed finding no longer pushes LOW (raw `confirmed` below
            # stays the full triage-outcome breakdown for the "Confirmed: N" line). A project whose
            # only findings are not-reachable then reads CLEAR, matching the APPROVE package badges.
            if verdict in ("CONFIRMED", "UPGRADED", "FIX_REVISED", "DOWNGRADED"):
                stats["confirmed_active"] += 1
        reach = ((f.get("assessment") or {}).get("reachability") or {}).get("state")
        if reach == "exploitable" and verdict != "FALSE_POSITIVE":
            stats["exploitable"] += 1
        if reach == "not_affected" and verdict != "FALSE_POSITIVE":
            stats["not_reachable"] += 1
        if verdict in ("CONFIRMED", "UPGRADED", "FIX_REVISED", "DOWNGRADED"):
            stats["confirmed"] += 1
        elif verdict == "FALSE_POSITIVE":
            stats["false_positive"] += 1
        elif verdict == "NOT_CVE":
            stats["not_cve"] += 1
        if rem_status == "blocked":
            stats["blocked"] += 1
        elif verdict not in ("FALSE_POSITIVE", "NOT_CVE") and reach != "not_affected":
            stats["pending"] += 1
    return stats


def _overall_risk(stats):
    if stats["exploitable"] > 0 or stats["malware_pkgs"] > 0 or stats["gov_pkgs"] > 0:
        return (_ICONS["blocked"], "HIGH", "high")
    if stats["critical"] > 0 or stats["high"] > 0 or stats["reject_pkgs"] > 0:
        return (_ICONS["warn"], "MEDIUM", "medium")
    if stats["confirmed_active"] > 0:
        return (_sev_dot("med"), "LOW", "low")
    return (_ICONS["resolved"], "CLEAR", "clear")


def _pkg_assessment_label(pkg, cve_source_finding=None):
    """(icon_html, text_label) for a package's headline assessment. Text is glyph-free
    so it can key _assessment_category() and ride into the kebab's data-label; the icon
    renders only where the label is displayed."""
    findings = pkg.get("findings", [])
    if _gov_blocking(pkg):
        return (_ICONS["block"], "Governance block")
    if any(f.get("type") in ("threats", "malware") for f in findings):
        return (_ICONS["malware"], "Malware")
    # Policy vs vulnerabilities on ONE effective-severity scale (defect-A fix, 2026-07-22).
    policy_violations = pkg.get("policy_violations") or {}
    pol_rank = 0
    for f in findings:
        if f.get("type") == "vulnerability":
            continue
        if not _policy_active_for(f, "fixed"):
            continue
        pol_rank = max(pol_rank, _finding_eff_rank(f, policy_violations, _cat_floor_tier(pkg, f.get("type"))))
        if pol_rank >= 2:
            break
    best_score = None
    for f in findings:
        if f.get("type") != "vulnerability":
            continue
        if not _cve_active(f, "fixed"):
            continue
        if f.get("transitive_sources") and cve_source_finding:
            src_f = cve_source_finding.get(f.get("id"))
            if src_f and (src_f.get("remediation") or {}).get("status") == "accepted_risk":
                continue
        score = _effective_cvss(f)
        if score is not None and (best_score is None or score > best_score):
            best_score = score
    # No displayable active CVE (all triaged out, deferred to an accepted source, or scoreless)
    # means the vulnerabilities side cannot headline regardless of the raw gate.
    vuln_rank = 0
    if best_score is not None:
        vuln_rank = _STATUS_RANK.get(_effective_category_status(pkg, "vulnerabilities", "fixed") or "pass", 0)
    if best_score is not None and vuln_rank > pol_rank:
        return (_sev_dot(cvss_severity(best_score)), "Vulnerabilities")
    if pol_rank >= 2: return (_ICONS["blocked"], "Policy violation")
    if pol_rank == 1: return (_ICONS["warn"], "Policy violation")
    if best_score is not None:
        return (_sev_dot(cvss_severity(best_score)), "Vulnerabilities")
    if pkg.get("removed"):    return (_ICONS["blocked"], "Package removed")
    if pkg.get("quarantined"): return (_ICONS["blocked"], "Package quarantined")
    if _unproven_held(pkg):   return (_ICONS["warn"], "Vulnerabilities")
    return ("", "—")


# ---------------------------------------------------------------------------
# Display logic — package status badge, CVE risk tag, ⓘ tooltip, FIXED/APPROVE badge
#
# Rules are evaluated top-down; first match wins.
#
# PACKAGE STATUS BADGE  (_pkg_status, FIXED/APPROVE shortcut in _pkg_card / _summary_table)
#   1. Any governance[].status == "blocked"          → ❌ REJECT   (always wins;
#        e.g. the freshness gate "version published N days ago" — unrelated to findings)
#   2. All active findings closed, no gov block       → _resolved_pkg_badge():
#        residual SAFE risk == fail                    → ❌ REJECT
#        residual SAFE risk == warning                 → ⚠️ WARN
#        else all closed via resolved                  → ✅ FIXED
#        else (some accepted_risk)                     → ✅ APPROVE
#   3. base = effective_status mapped: REJECT/WARN/APPROVE
#   4. Reconcile base with residual SAFE risk (_safe_residual_status, fixed lens):
#        residual == fail                              → ❌ REJECT
#        residual == warning and base == APPROVE       → ⚠️ WARN
#   So the badge never reads better than the package's SAFE cards.
#
#   effective_status (computed in plan.py) is the scanner recommendation adjusted by
#   triage; resolved/accepted CVEs are closed and no longer escalate it. Malware drives
#   REJECT via the scanner; governance (incl. freshness) drives REJECT in rule 1.
#   _safe_residual_status = worst recomputed tier across the SAFE categories.
#
# PACKAGE ⓘ TOOLTIP  (at most one, first match wins)
#   1. WARN, originally REJECT, n_downgraded > 0
#        → "N findings downgraded by triage (original scanner rating: REJECTED)"
#   2. WARN, originally REJECT, n_notreach > 0
#        → "original scanner rating: REJECTED — N findings not reachable in project source"
#        (fires when effective_status overrides REJECT via not_affected reachability
#        without an explicit DOWNGRADED verdict)
#   3. WARN, originally APPROVE, n_notreach > 0
#        → "original scanner rating: APPROVED — N findings not reachable in project source"
#        (package was APPROVE but a profile safe-assessment override pushed it to WARN;
#        different from rule 2 — the scanner itself never said REJECT)
#   4. APPROVE, originally REJECT, accepted findings present
#        → "original scanner rating: REJECTED — N critical CVEs · N high CVEs ·
#           N policy violations risk accepted"  (only non-zero parts shown)
#   5. REJECT (first match, no earlier tooltip set)
#        governance blocked  → "Governance: <reason>"
#        otherwise           → "malware detected · N critical CVEs · N high CVEs ·
#                               N policy violations"  (only non-zero parts shown)
#   6. Any status (not FIXED), n_resolved > 0
#        → "N findings remediated"
#
# CVE RISK TAG  (_effective_risk)
#   1. remediation.status == "resolved"              → FIXED         (green)
#   2. remediation.status == "accepted_risk"         → ACCEPTED      (purple)
#   3. triage.verdict == "FALSE_POSITIVE"            → FALSE POSITIVE (grey)
#   4. verdict in CONFIRMED/UPGRADED/FIX_REVISED:
#        reachability == "exploitable"               → EXPLOITABLE   (red)
#        reachability == "not_affected"              → NOT REACHABLE  (grey)
#        reachability unknown                        → ?             (orange)
#   5. triage.verdict == "DOWNGRADED"                → DOWNGRADED    (grey)
#   6. Otherwise                                     → verdict or —
#
# FIXED/APPROVE BADGE  (_all_findings_resolved gate → _resolved_pkg_badge)
#   Active findings are those not FALSE_POSITIVE and not TRIAGED.
#   A finding is "closed" when remediation.status is "resolved" or "accepted_risk".
#   When all active findings are closed (and no gov block), _resolved_pkg_badge first
#   reconciles with the residual SAFE risk (_safe_residual_status): a leftover SAFE
#   warning/fail that is not tracked as a finding keeps the package at WARN/REJECT;
#   otherwise the badge is FIXED (all resolved) or APPROVE (any accepted_risk).
#   - FALSE_POSITIVE findings are excluded (never real issues).
#   - Malware findings (type "threats"/"malware") are included; CONFIRMED_MALWARE verdict
#     does not exclude them — the remediator must still downgrade/remove the package.
#   - Governance blocks are checked separately and prevent FIXED/APPROVE regardless.
#
# OVERALL RISK HERO  (_overall_risk)
#   HIGH   → exploitable CVEs, malware packages, OR governance-blocked packages
#   MEDIUM → critical/high CVSS findings, OR any rejected packages (covers policy-
#            violation rejections like secrets that have no CVE findings)
#   LOW    → ACTIVE confirmed findings only (reachable + unclosed; no critical/high
#            CVSS, no rejections). Not-reachable / closed confirmeds do NOT count.
#   CLEAR  → no active confirmed findings and no rejected packages — so a project whose
#            only findings are not-reachable reads CLEAR, matching its APPROVE badges
#
# MALWARE — additional display influences beyond the badge
#   - malware_pkgs > 0 → overall risk = HIGH in dashboard (same weight as exploitable/gov)
#   - Malware findings sort the package to the top (above governance, above CVE score)
#   - Any finding type "threats"/"malware" → ☠️ package card icon
#   - Assessment label: "☠️ Malware" (governance block takes priority)
#   - Malware callout rendered from classifications[]; dimmed + strikethrough when
#     all malware findings are remediated (.malware-resolved)
#   - MALWARE exploit flag on a CVE → "☠️ malware" signal tag in the CVE row
#
# VERDICTS — NOT_CVE vs CONFIRMED_MALWARE
#   NOT_CVE         set by assessor for policy/hardening findings (SQ/TH codes).
#                   Excluded from pending count and exit-code unresolved check.
#   CONFIRMED_MALWARE set by investigator after completing malware exposure analysis.
#                   Included in pending count and exit code — remediator still acts.
# ---------------------------------------------------------------------------


def _pkg_status(pkg):
    """Glyph-free status token: REJECT / WARN / APPROVE. The icon is added at render
    time by _status_badge — keep this a plain key so callers can compare it."""
    if _gov_blocking(pkg):
        return "REJECT"
    if _gov_accepted(pkg):
        # The scanner's REJECT/WARN recommendation was (at least in part) the governance gate we've
        # accepted — so don't trust it. Start from APPROVE and let the residual SAFE risk (which
        # reflects findings across all six categories, CVEs included) decide the badge; a package
        # whose *only* block was an accepted freshness gate then reads APPROVE, not a stale REJECT.
        base = "APPROVE"
    else:
        status = pkg.get("effective_status") or pkg.get("recommendation", "APPROVE")
        base = status if status in ("REJECT", "WARN") else "APPROVE"
    return _reconcile_with_residual(pkg, base)


def _pkg_worst_status(pkg):
    sa = pkg.get("safe_assessment") or {}
    statuses = []
    for d in sa.values():
        if not isinstance(d, dict):
            continue
        raw = d.get("status", "pass")
        ov  = d.get("override")
        statuses.append((ov.get("to_status") or raw) if ov else raw)
    if "fail" in statuses:
        return "fail"
    if "warning" in statuses:
        return "warning"
    return "pass"


def _is_component_fixed(f):
    """CVE cleared because the affected component resolves only at fixed versions
    (not_affected / vulnerable_code_not_present) — the vulnerable version isn't in the build,
    so the risk is genuinely resolved. Rendered as FIXED and treated as closed for the badge,
    unlike the present-but-unreachable not_affected reasons (which stay soft residuals)."""
    r = (f.get("assessment") or {}).get("reachability") or {}
    return r.get("state") == "not_affected" and r.get("justification") == "vulnerable_code_not_present"


# not_affected justifications too WEAK to clear the package (kept in sync with plan.py's
# _UNPROVEN_REACH_JUSTIFICATIONS): opengrep taint is intraprocedural, so a "no tainted dataflow to
# the sink" result cannot prove non-reachability. Such a finding does NOT close the badge; it holds
# the package at a soft WARN residual with an amber (never red) vulnerabilities SAFE card.
_UNPROVEN_REACH_JUSTIFICATIONS = frozenset({"no_tainted_dataflow_to_sink"})


def _is_unproven_reachability(f):
    """A not_affected verdict resting on an UNPROVEN reason (opengrep found no tainted dataflow, but
    the analysis is intraprocedural — absence of a hit is not proof). Plan.py holds such a package at
    WARN; here it contributes at most a *warning* to the vulnerabilities SAFE card (so the card reads
    amber, matching the WARN badge — never red/REJECT) and its ⓘ explains it is unproven, not clear.
    It is still dropped by `_cve_active`, so it does not inflate the severity tiles or the hero."""
    r = (f.get("assessment") or {}).get("reachability") or {}
    return r.get("state") == "not_affected" and r.get("justification") in _UNPROVEN_REACH_JUSTIFICATIONS


def _effective_risk(f):
    rem = f.get("remediation") or {}
    if rem.get("status") == "resolved":
        return "FIXED"
    if rem.get("status") == "accepted_risk":
        return "ACCEPTED"
    # the vulnerable version isn't in the build (component_fixed) -> the fix is present -> FIXED,
    # not the misleading "NOT REACHABLE" (nothing is merely unreachable; it's genuinely resolved).
    if _is_component_fixed(f):
        return "FIXED"
    verdict = (f.get("triage") or {}).get("verdict", "")
    reach   = ((f.get("assessment") or {}).get("reachability") or {}).get("state")
    if verdict == "FALSE_POSITIVE":
        return "FALSE POSITIVE"
    if verdict == "NOT_CVE":
        return "NOT A CVE"      # friendly label, not the raw underscored token
    if verdict in ("CONFIRMED", "UPGRADED", "FIX_REVISED"):
        if reach == "exploitable":  return "EXPLOITABLE"
        if reach == "not_affected": return "NOT REACHABLE"
        return "?"  # reachability not yet determined
    if verdict == "DOWNGRADED":
        return "DOWNGRADED"
    return verdict or "—"


def _rtag_cls(risk_label):
    m = {"EXPLOITABLE": "exp", "CONFIRMED": "con", "DOWNGRADED": "dwn",
         "NOT REACHABLE": "nr", "UPGRADED": "con", "FIX_REVISED": "con",
         "FIXED": "fix", "FALSE POSITIVE": "nr", "NOT A CVE": "nr", "ACCEPTED": "acc"}
    return m.get(risk_label, "con")


# Order risk labels by how much residual risk they signal, so a CVE rolled up from MULTIPLE source
# packages surfaces its WORST source in via-rows (and package assessment), not whichever direct
# finding happened to be seen last. Higher = more alarming.
_RISK_ORDER = {
    "EXPLOITABLE": 5, "CONFIRMED": 4, "UPGRADED": 4, "FIX_REVISED": 4,
    "?": 3, "DOWNGRADED": 2, "NOT REACHABLE": 1, "FALSE POSITIVE": 1,
    "NOT A CVE": 0, "FIXED": 0, "ACCEPTED": 0, "—": 0,
}


def _risk_rank(f) -> int:
    return _RISK_ORDER.get(_effective_risk(f), 3)


def _all_findings_resolved(findings):
    active = [
        f for f in findings
        if (f.get("triage") or {}).get("verdict") != "FALSE_POSITIVE"
        and "TRIAGED" not in ((f.get("assessment") or {}).get("exploit") or [])
    ]
    # "Closed" mirrors plan.py's _compute_pkg_effective_status: remediation resolved/accepted OR
    # component_fixed (the vulnerable version isn't in the build — a genuine resolution). Without the
    # component_fixed arm the badge shortcut is skipped for a component-fixed-only package, so it
    # falls to the effective_status path and reads APPROVE while its CVE row reads FIXED.
    return bool(active) and all(
        (f.get("remediation") or {}).get("status") in ("resolved", "accepted_risk")
        or _is_component_fixed(f)
        for f in active
    )


def _fixed_or_approve_status(findings):
    """Badge for a package whose active findings are all closed. Callers must have
    already confirmed _all_findings_resolved() and no governance block:
    ✅ FIXED when every active finding is resolved or component_fixed (the fix is present),
    ✅ APPROVE when any was accepted_risk."""
    active = [
        f for f in findings
        if (f.get("triage") or {}).get("verdict") != "FALSE_POSITIVE"
        and "TRIAGED" not in ((f.get("assessment") or {}).get("exploit") or [])
    ]
    return "FIXED" if all(
        (f.get("remediation") or {}).get("status") == "resolved" or _is_component_fixed(f)
        for f in active
    ) else "APPROVE"


def _signals(exploit_flags):
    return [SIGNAL_LABELS[f] for f in exploit_flags if f in SIGNAL_LABELS]


def _pkg_sort_key(pkg):
    has_malware  = any(f.get("type") in ("threats", "malware") for f in pkg.get("findings", []))
    has_gov      = _gov_blocking(pkg)
    status_rank  = {"REJECT": 0, "WARN": 1, "APPROVE": 2}.get(_pkg_status(pkg), 2)
    active_vulns = [
        f for f in pkg.get("findings", [])
        if f.get("type") == "vulnerability"
        and (f.get("triage") or {}).get("verdict") != "FALSE_POSITIVE"
        and "TRIAGED" not in ((f.get("assessment") or {}).get("exploit") or [])
    ]
    best_score   = max(
        ((_effective_cvss(f) or 0) for f in active_vulns),
        default=0,
    )
    return (not has_malware, not has_gov, status_rank, -best_score)


# ---------------------------------------------------------------------------
# Safe assessment recompute
#
# A SAFE card is recomputed at render time from the findings themselves — the scan only
# seeds the baseline; the scanner has no concept of our acceptances, so re-scanning can
# never reflect them. Every policy check is a finding carrying its catalogue risk_tier
# (assessment.status, snapshotted at create time); accepting/fixing one updates the card.
#
# STATUS  (_effective_category_status(pkg, cat, lens))
#   - vulnerabilities: worst tier among active CVE findings (_VULN_CODE_CHECKS).
#   - other categories: worst *effective severity* among active findings, where
#       effective severity = worst(risk_tier, post-override gate).
#     The post-override gate is resolved from policy_violations[code].override.to_status
#     (finding.assessment.status holds the raw pre-override gate). A profile gate override
#     that escalates a code to 'fail' (e.g. PASS→FAIL) is reflected in the card even when
#     the catalogue tier is only 'warning'. The card improves only when handling
#     (FALSE_POSITIVE / acceptance / resolution) removes the worst active contributor.
#   _pkg_card() also escalates the rendered card entry's status when the gate-aware
#   baseline is worse than the scanner's rollup — so the rendered card class is 'fail'
#   even when the scanner's safe_assessment status is only 'warning'.
#
# ⓘ OVERRIDE  (_safe_category_override) — provenance: it flags that our rendered card diverges
#   from the raw scanner (what Spectra Assure Community would show) and explains how. It reasons
#   ONLY over findings the report actually SHOWS — rl-protect's own pre-attributed roll-ups (the
#   `TRIAGED` exploit flag, hidden from the CVE table, e.g. a brotli/certifi CVE rolled onto a
#   host) are excluded, so the ⓘ never explains a finding that isn't on the card. Two shapes:
#   • Card IMPROVED (residual tier better than scan) → one representative mode, priority order:
#       accepted_risk → "accepted" (statement+audit) · resolved/component_fixed → "fixed" ·
#       not_affected → "not_reachable" · FALSE_POSITIVE → "dismissed". The representative CVE is
#       the most-severe by _vuln_code_rank, so it matches the card's headline label.
#   • SAME-TIER delta (we handled findings but an unhandled one still holds the tier) → mode
#       "diverged": an AGGREGATE of what we handled (N accepted / resolved in-build / not-reachable
#       / dismissed) plus the still-active driver named — never a resolution headline like "Fixed",
#       which would wrongly claim the card cleared while it is still amber/red.
#   _pkg_card() injects it when it improves the gate-aware scan status OR is a same-tier delta; it
#   is NOT gated on a tier improvement. Suppressed (None) only when nothing among the SHOWN
#   findings was handled and the tier didn't improve — i.e. no visible delta to explain.
#
# LABEL  (_safe_residual_label) — recomputed whenever a finding in the category was
#   handled, so the card no longer names a finding that is gone. Some risks remain →
#   "<count> <catalogue assessment label>", where the representative is:
#     non-vuln: worst remaining effective severity, then most-urgent catalogue priority
#       (quality.priority, lower = more urgent), then violation count.
#     vulnerabilities (_vuln_residual_label): worst SQ31xxx sub-check still matched by an
#       active CVE (mandate/exploited/malware/critical → high → medium → low), counted over
#       that bucket.
#   all risks handled → the standard "No <category> issues" wording (_SAFE_CLEAN_LABEL) so
#     the card reads like a naturally-clean one (the ⓘ above still explains why).
#   nothing handled → keep the scanner's original label. For CVEs, "handled" includes a
#     not-affected reachability verdict, not only acceptance/resolution.
#
# risk_tier/priority/label are read from the catalogue at render time (_CODE_RISK_LABEL,
# _CODE_PRIORITY) for codes not snapshotted on the finding — derived display values, so
# render-time lookup is fine and lets it work on an existing plan without re-creating.
# ---------------------------------------------------------------------------

_DATA_DIR = Path(__file__).parent.parent / "data" / "rl-scanner-metadata"


def _f_cvss(f) -> float:
    return ((f.get("assessment") or {}).get("cvss") or {}).get("score", 0)


def _f_exploit(f) -> list:
    return (f.get("assessment") or {}).get("exploit") or []


# Vulnerability label (from vulnerabilities.json) → predicate(finding) → bool
_VULN_LABEL_PREDICATES: dict = {
    "patch mandated vulnerabilities":     lambda f: "MANDATE" in _f_exploit(f),
    "actively exploited vulnerabilities": lambda f: "EXISTS"  in _f_exploit(f),
    "malware exploited vulnerabilities":  lambda f: "MALWARE" in _f_exploit(f),
    "critical severity vulnerabilities":  lambda f: _f_cvss(f) >= 9.0,
    "high severity vulnerabilities":      lambda f: 7.0 <= _f_cvss(f) < 9.0,
    "medium severity vulnerabilities":    lambda f: 4.0 <= _f_cvss(f) < 7.0,
    "low severity vulnerabilities":       lambda f: 0.0 < _f_cvss(f) < 4.0,
}


def _load_vuln_code_map() -> "tuple[dict, dict]":
    """Load SQ31xxx check predicates and assessment statuses from vulnerabilities.json."""
    checks: dict   = {}
    statuses: dict = {}
    try:
        vuln_path = _DATA_DIR / "vulnerabilities.json"
        with vuln_path.open(encoding="utf-8") as f:
            vuln_data = json.load(f)
        for code, entry in vuln_data.items():
            status = (entry.get("assessment") or {}).get("status", "warning")
            locs   = (entry.get("assessment") or {}).get("localization") or []
            label  = next((l.get("label", "") for l in locs if l.get("language") == "en-US"), "")
            pred   = _VULN_LABEL_PREDICATES.get(label)
            if pred:
                checks[code]   = pred
                statuses[code] = status
    except Exception:
        pass
    return checks, statuses


_VULN_CODE_CHECKS, _VULN_CODE_STATUSES = _load_vuln_code_map()


def _load_code_risk_label() -> dict:
    """Map policy code -> its short catalogue assessment label (en-US), e.g. SQ14106 ->
    'reduced effectiveness mitigations'. Used to recompute a SAFE-card label from the
    findings that remain active after acceptance/fixing."""
    result = {}
    try:
        for path in _DATA_DIR.glob("*.json"):
            if path.stem == "catalogue":
                continue
            with path.open(encoding="utf-8") as f:
                for code, entry in json.load(f).items():
                    locs  = (entry.get("assessment") or {}).get("localization") or []
                    label = next((loc.get("label", "") for loc in locs if loc.get("language") == "en-US"), "")
                    if label:
                        result[code] = label
    except Exception:
        pass
    return result


_CODE_RISK_LABEL: dict = _load_code_risk_label()


def _load_code_priority() -> dict:
    """Map policy code -> catalogue quality.priority (lower number = more urgent).
    Used to rank same-tier findings when picking a category's representative."""
    result = {}
    try:
        for path in _DATA_DIR.glob("*.json"):
            if path.stem == "catalogue":
                continue
            with path.open(encoding="utf-8") as f:
                for code, entry in json.load(f).items():
                    prio = (entry.get("quality") or {}).get("priority")
                    if prio is not None:
                        result[code] = prio
    except Exception:
        pass
    return result


_CODE_PRIORITY: dict = _load_code_priority()


def _has_active_vuln_for(findings, predicate) -> bool:
    """Return True if any still-OPEN CVE finding passes predicate. Uses the canonical _cve_active
    ('fixed' lens) so it agrees with the chips/tiles/labels/badge — it previously inlined a divergent
    copy that missed not_affected/component_fixed and TRIAGED (and tested a dead NOT_APPLICABLE
    verdict), so a policy code whose CVEs were cleared as not-reachable/component-fixed still counted
    them as active."""
    for f in findings:
        if f.get("type") == "vulnerability" and _cve_active(f, "fixed") and predicate(f):
            return True
    return False


_STATUS_RANK = {"pass": 0, "warning": 1, "fail": 2}


# SQ31xxx vuln sub-checks ordered worst-first (fail before warning, then catalogue
# priority). Used to pick the representative residual CVE label and the acceptance that
# drove a card improvement — both must reflect the most-severe CVE, not finding list order.
_VULN_CODE_ORDER: list = sorted(
    _VULN_CODE_CHECKS,
    key=lambda c: (-_STATUS_RANK.get(_VULN_CODE_STATUSES.get(c, "warning"), 0),
                   _CODE_PRIORITY.get(c, 99)),
)


def _vuln_code_rank(f) -> int:
    """Index of the most-severe SQ31xxx sub-check this CVE matches (lower = worse);
    len(order) when it matches none."""
    for i, code in enumerate(_VULN_CODE_ORDER):
        if _VULN_CODE_CHECKS[code](f):
            return i
    return len(_VULN_CODE_ORDER)


def _finding_eff_rank(f, policy_violations, floor_tier=True):
    """Effective severity rank for a non-CVE finding: worst of its catalogue risk tier
    and its post-override gate. The gate is resolved from policy_violations (which carries
    the profile override); a profile gate override that escalates a code to 'fail' is
    honored even when the catalogue tier is only 'warning'.

    `floor_tier=False` drops the inherent catalogue tier and ranks by the post-override gate
    alone — used when the *category* assessment was explicitly downgraded (its own override),
    so the inherent per-code tier no longer floors the card above that decision."""
    a    = f.get("assessment") or {}
    pv   = (policy_violations or {}).get(f.get("id") or "", {})
    ov   = pv.get("override")
    gate = (ov.get("to_status") if ov else None) or pv.get("status") or a.get("status") or "pass"
    gate_rank = _STATUS_RANK.get(gate, 0)
    if not floor_tier:
        return gate_rank
    return max(_STATUS_RANK.get(a.get("risk_tier"), 0), gate_rank)


def _less_severe(a, b):
    """Return the lower-severity of two SAFE statuses (pass < warning < fail).
    A lens narrows the finding set, so it may only improve, never worsen, the scan status."""
    ra = _STATUS_RANK.get(a, 0)
    rb = _STATUS_RANK.get(b, 0)
    return a if ra <= rb else b


def _vuln_active_for(findings, predicate, lens):
    """Does any CVE finding still count against a vulnerabilities sub-check under `lens`?
    Active-ness is the shared `_cve_active` rule (same one the chips/stats/label use, so the
    SAFE vulnerabilities card can never disagree with them); `predicate` then selects the
    SQ31xxx sub-check bucket."""
    for f in findings:
        if f.get("type") != "vulnerability":
            continue
        if not _cve_active(f, lens):
            continue
        if predicate(f):
            return True
    return False


def _cat_floor_tier(pkg, cat):
    sa = (pkg.get("safe_assessment") or {}).get(cat) or {}
    to = (sa.get("override") or {}).get("to_status")
    return not to or _STATUS_RANK.get(to, 0) >= _STATUS_RANK.get(sa.get("status"), 0)


def _unproven_open(f, lens):
    if not _is_unproven_reachability(f) or "TRIAGED" in ((f.get("assessment") or {}).get("exploit") or []):
        return False
    if (f.get("triage") or {}).get("verdict") in ("FALSE_POSITIVE", "NOT_CVE"):
        return False
    return lens != "fixed" or (f.get("remediation") or {}).get("status") not in ("accepted_risk", "resolved")


def _unproven_held(pkg):
    vulns = [f for f in pkg.get("findings", []) if f.get("type") == "vulnerability"]
    if any(_cve_active(f, "fixed") for f in vulns):
        return []
    held = [f for f in vulns if _unproven_open(f, "fixed")]
    held.sort(key=lambda f: (-(_effective_cvss(f) or 0),
                             bool(f.get("transitive_sources"))))
    return held


def _effective_category_status(pkg, cat, lens):
    """Per-category SAFE status under one of three lenses, mirroring the SAFE cards.
      scan    — scanner status, honoring scanner overrides and post-override policy gates.
      triaged — vulnerabilities recomputed dropping not-reachable / FP / NOT_CVE CVEs
                (acceptance & remediation NOT applied); other categories == scan.
      fixed   — acceptance + remediation applied (accepted_risk / resolved close out).
    Returns 'fail' | 'warning' | 'pass' | None (None = category absent). A lens may only
    improve the scan baseline, never worsen it."""
    sa = (pkg.get("safe_assessment") or {}).get(cat)
    if not sa:
        return None
    raw = sa.get("status")
    ov  = sa.get("override")
    scan_status = (ov.get("to_status") or raw) if ov else raw

    findings = pkg.get("findings", [])
    if cat == "vulnerabilities":
        if lens == "scan":
            return scan_status
        vuln_findings = [f for f in findings if f.get("type") == "vulnerability"]
        if not vuln_findings:
            return scan_status  # nothing to recompute from; scanner state stands
        active_statuses: set = set()
        for code, predicate in _VULN_CODE_CHECKS.items():
            if _vuln_active_for(vuln_findings, predicate, lens):
                active_statuses.add(_VULN_CODE_STATUSES.get(code, "warning"))
        # Unproven-reachability residual: a no-tainted-dataflow finding is dropped by _cve_active
        # above (so it never adds its own severity code — a critical CVE can't force this card to
        # fail/red), but opengrep could not PROVE it unreachable, so the card must not read fully
        # clear either. Contribute exactly a warning: the card renders amber, matching the WARN
        # badge plan.py holds, and never escalates to REJECT. (Only a live lens, not the raw scan.)
        if any(_unproven_open(f, lens) for f in vuln_findings):
            active_statuses.add("warning")
        recomputed = "fail" if "fail" in active_statuses else "warning" if "warning" in active_statuses else "pass"
        return _less_severe(scan_status, recomputed)

    # Non-vulnerability categories: recompute from this category's policy findings.
    # Each finding's effective severity = worst(risk_tier, post-override gate) so a
    # profile gate override that escalates a code to 'fail' is reflected in the card.
    # We only lower the card when handling (FALSE_POSITIVE / acceptance / resolution)
    # actually removes the worst active contributor.
    cat_findings      = [f for f in findings if f.get("type") == cat]
    policy_violations = pkg.get("policy_violations") or {}
    if not cat_findings:
        return scan_status  # nothing to recompute from; scanner state stands

    # Gate-aware baseline: worst of the scanner's category rollup and the worst
    # post-override gate across this category's findings. When the category assessment was
    # explicitly downgraded (its own override — e.g. the user disabled the policy and the
    # scanner emitted assessment.override.to_status), that decision is authoritative: the
    # inherent per-code risk_tier no longer floors the card above it (a real per-code gate
    # fail still does). `scan_status` already reflects the override.
    floor_tier    = _cat_floor_tier(pkg, cat)
    all_eff_rank  = max((_finding_eff_rank(f, policy_violations, floor_tier) for f in cat_findings), default=0)
    gate_baseline = {0: "pass", 1: "warning", 2: "fail"}[
        max(_STATUS_RANK.get(scan_status, 0), all_eff_rank)
    ]
    if lens == "scan":
        return gate_baseline

    active_eff_rank = max(
        (_finding_eff_rank(f, policy_violations, floor_tier) for f in cat_findings if _policy_active_for(f, lens)),
        default=0,
    )
    if active_eff_rank >= all_eff_rank:
        return gate_baseline  # nothing handled away — gate-aware state stands
    residual = {0: "pass", 1: "warning", 2: "fail"}[active_eff_rank]
    return _less_severe(gate_baseline, residual)


def _policy_active_for(f, lens):
    """Whether a non-CVE finding still contributes its risk tier under `lens`.
    NOT_CVE (the assessor's acknowledgement that it is not a CVE) keeps it active —
    only FALSE_POSITIVE removes it at triage; acceptance/resolution removes it at fixed."""
    if (f.get("triage") or {}).get("verdict") == "FALSE_POSITIVE":
        return False
    if lens == "fixed" and (f.get("remediation") or {}).get("status") in ("accepted_risk", "resolved"):
        return False
    return True


def _safe_residual_status(pkg):
    """Worst SAFE-assessment category status under the 'fixed' lens (acceptance +
    remediation applied). Surfaces residual warnings/fails — e.g. secrets or hardening —
    that are not represented as findings and so are invisible to _all_findings_resolved."""
    worst = "pass"
    for cat in (pkg.get("safe_assessment") or {}):
        s = _effective_category_status(pkg, cat, "fixed")
        if s == "fail":
            return "fail"
        if s == "warning":
            worst = "warning"
    return worst


def _reconcile_with_residual(pkg, base):
    """Reconcile a base status token (REJECT / WARN / APPROVE / FIXED) with the package's residual
    SAFE-assessment risk, so a package badge never reads better than its SAFE cards: a leftover
    fail-tier card forces REJECT, and a warning-tier card holds an otherwise-clean badge at (at
    least) WARN — it never de-escalates a REJECT/WARN base. The single reconciliation shared by both
    badge paths — `_pkg_status` (scanner-recommendation path) and `_resolved_pkg_badge`
    (all-findings-closed path) — so they can't drift apart."""
    residual = _safe_residual_status(pkg)
    if residual == "fail":
        return "REJECT"
    if residual == "warning" and base in ("APPROVE", "FIXED"):
        return "WARN"
    return base


# Human-readable "why this CVE isn't a live risk" for the SAFE-card ⓘ, keyed by reachability
# justification. component_fixed (vulnerable_code_not_present) is handled separately as a genuine
# fix; these are the present-but-unreachable reasons that clear a card as a soft residual.
_REACH_REASON_LABEL = {
    "vulnerable_code_not_in_execute_path":               "the vulnerable code is never called",
    "no_tainted_dataflow_to_sink":                       "no attacker-controlled input reaches it",
    "inline_mitigations_already_exist":                  "an inline sanitizer already mitigates it",
    "vulnerable_code_cannot_be_controlled_by_adversary": "the input is operator-controlled per the threat model",
    "component_not_present":                             "the package is not imported in project source",
    "vulnerable_code_not_present":                       "the fixed version is already in the build",
}


def _safe_category_override(pkg, cat):
    """Synthesise a SAFE-card override (the ⓘ) that explains how this card diverges from the
    raw scanner's own assessment — i.e. what Spectra Assure Community would show for the same
    package. Reasons ONLY over findings the report SHOWS: rl-protect's pre-attributed roll-ups
    (the `TRIAGED` exploit flag, hidden from the CVE table — e.g. a brotli CVE rolled onto
    urllib3) are excluded so the ⓘ never explains a finding that isn't on the card. When the
    card's tier IMPROVED it returns a single representative resolution mode (accepted / fixed /
    not_reachable / dismissed); when it's a SAME-TIER delta (we handled findings but an unhandled
    one still holds the tier) it returns mode "diverged" — an aggregate of what we handled plus
    the still-active driver named, never a "Fixed" headline on a still-active card. Returns None
    when nothing among the shown findings was handled and the tier did not improve."""
    if not (pkg.get("safe_assessment") or {}).get(cat):
        return None
    scan     = _effective_category_status(pkg, cat, "scan")
    residual = _effective_category_status(pkg, cat, "fixed")
    improved = _STATUS_RANK.get(residual, 0) < _STATUS_RANK.get(scan, 0)
    # Reason only over findings the report actually SHOWS. The CVE table hides rl-protect's own
    # pre-attributed roll-ups (the `TRIAGED` exploit flag) — e.g. a brotli CVE rolled onto urllib3,
    # or a certifi CVE rolled onto a host — so the ⓘ must hide them too; otherwise it explains a
    # finding that isn't on the card (the confusing "Fixed: CVE-2025-6176 brotli…" on a urllib3
    # card). FALSE_POSITIVE stays: a FP-cleared card legitimately shows a "dismissed" ⓘ.
    def _shown(f):
        return "TRIAGED" not in ((f.get("assessment") or {}).get("exploit") or [])
    if cat == "vulnerabilities":
        cat_findings = [f for f in pkg.get("findings", [])
                        if f.get("type") == "vulnerability" and _shown(f)]
    else:
        cat_findings = [f for f in pkg.get("findings", []) if f.get("type") == cat]

    # Does our rendered view diverge from the raw scanner because we handled a finding?
    # Reachability (not_affected) is always *our* determination (rl-protect never emits it),
    # as are acceptance / resolution / false-positive — so any of these means the card no
    # longer matches a fresh community scan and the delta must be surfaced.
    def _diverges(f):
        if ((f.get("remediation") or {}).get("status")) in ("accepted_risk", "resolved"):
            return True
        if ((f.get("assessment") or {}).get("reachability") or {}).get("state") == "not_affected":
            return True
        if (f.get("triage") or {}).get("verdict") == "FALSE_POSITIVE":
            return True
        return False

    if not improved and not any(_diverges(f) for f in cat_findings):
        return None

    def _reach(f):
        return (f.get("assessment") or {}).get("reachability") or {}

    # UNPROVEN-reachability residual holds the card at amber (warning). opengrep found no dataflow to
    # the sink but its taint analysis is intraprocedural, so this is NOT a clearance — never print a
    # "Not reachable"/"Fixed" cleared headline for it. Surface it as "differs from raw scan" with an
    # honest explanation: it is the thing the user must review. Fire ONLY when the unproven residual
    # is the SOLE driver of the amber card — if a genuinely-active (reachable, unclosed) finding holds
    # the card, the normal "diverged" logic below names THAT instead.
    if cat == "vulnerabilities" and residual == "warning":
        held = _unproven_held(pkg)
        if held:
            u      = held[0]
            cid    = u.get("id", "")
            detail = (_reach(u).get("detail") or "").strip()
            summary = (f"{cid} is held at warning as UNPROVEN: opengrep found no attacker-controlled "
                       "dataflow to the sink, but taint analysis is intraprocedural, so a cross-function "
                       "flow would be invisible — not proven unreachable. Review manually.")
            if detail:
                summary += f" ({detail})"
            return {"mode": "diverged", "to_status": residual, "summary": summary}

    # SAME-TIER delta: we changed findings vs the raw scan, but the card's status tier did NOT
    # improve because an unhandled finding still holds it. Do NOT reuse a single-finding
    # resolution headline ("Fixed"/"Not reachable") here — picking one representative would
    # (a) claim the risk cleared while the card is still active, and (b) can surface an
    # unrelated transitive roll-up (e.g. a brotli CVE rolled onto urllib3) instead of the CVE
    # actually holding the tier. Instead: summarise what we handled AND name the still-active
    # finding that keeps the card at its tier, so the ⓘ matches the headline the user sees.
    if not improved:
        acc = [f for f in cat_findings if (f.get("remediation") or {}).get("status") == "accepted_risk"]
        res = [f for f in cat_findings if (f.get("remediation") or {}).get("status") == "resolved"]
        na  = [f for f in cat_findings if _reach(f).get("state") == "not_affected"]
        cfx = [f for f in na if _is_component_fixed(f)]
        nre = [f for f in na if not _is_component_fixed(f)]
        fp  = [f for f in cat_findings if (f.get("triage") or {}).get("verdict") == "FALSE_POSITIVE"]
        bits = []
        if acc:          bits.append(f"{len(acc)} accepted")
        if res or cfx:   bits.append(f"{len(res) + len(cfx)} resolved in-build")
        if nre:          bits.append(f"{len(nre)} not-reachable")
        if fp:           bits.append(f"{len(fp)} dismissed")
        handled = {id(f) for f in acc + res + na + fp}
        active  = [f for f in cat_findings if id(f) not in handled]
        if cat == "vulnerabilities":
            active.sort(key=_vuln_code_rank)
        active_id = (active[0].get("id") or active[0].get("label", "")) if active else ""
        tier_word = {"fail": "failing", "warning": "at warning"}.get(residual, residual)
        summary = "Adjusted from the raw scan — " + ", ".join(bits) + "."
        if active_id:
            summary += f" Card stays {tier_word} because {active_id} is still active."
        return {"mode": "diverged", "to_status": residual, "summary": summary}

    # An improvement can come from acceptance (risk accepted) or a fix (resolved).
    # Label the ⓘ accordingly — don't claim "accepted" when the risk was actually fixed.
    # Pick the acceptance that drove the tier drop: for CVEs that is the most-severe
    # accepted finding (not list order), so the rationale matches the card's headline
    # (e.g. a severe-exploited CVE accepted as non-reachable, not an incidental medium one).
    accepted = [f for f in cat_findings if (f.get("remediation") or {}).get("status") == "accepted_risk"]
    if cat == "vulnerabilities":
        accepted.sort(key=_vuln_code_rank)
    accepted_rem = accepted[0].get("remediation") if accepted else None
    if accepted_rem:
        acceptance = accepted_rem.get("acceptance") or {}
        return {
            "mode":      "accepted",
            "to_status": residual,
            "statement": acceptance.get("statement", ""),
            "summary":   accepted_rem.get("summary", ""),
            "audit":     acceptance.get("audit") or {},
        }
    resolved_rem = next(
        (f.get("remediation") for f in cat_findings
         if (f.get("remediation") or {}).get("status") == "resolved"), None)
    if resolved_rem:
        return {"mode": "fixed", "to_status": residual, "summary": resolved_rem.get("summary", "")}

    # No accept/resolve drove the improvement — it's reachability-based. Explain *why* (previously
    # this fell through to a bare, empty "Fixed"). Separate a genuine resolution (component_fixed:
    # the vulnerable version isn't in the build) from a soft residual (code present but unreachable).
    na = [f for f in cat_findings if _reach(f).get("state") == "not_affected"]
    if cat == "vulnerabilities":
        na.sort(key=_vuln_code_rank)
    comp_fixed = [f for f in na if _is_component_fixed(f)]
    if comp_fixed:
        detail = _reach(comp_fixed[0]).get("detail") or ""
        cid    = comp_fixed[0].get("id", "")
        return {"mode": "fixed", "to_status": residual,
                "summary": f"{cid}: {detail}" if detail else f"{cid}: the fixed version is already in the build"}
    if na:
        r      = _reach(na[0])
        lbl    = _REACH_REASON_LABEL.get(r.get("justification") or "", "not reachable in project source")
        detail = r.get("detail") or ""
        return {"mode": "not_reachable", "to_status": residual,
                "summary": f"{na[0].get('id', '')}: {lbl}" + (f" — {detail}" if detail else "")}

    # A verdict-driven dismissal (FALSE_POSITIVE) also clears a card — explain it honestly rather than
    # mislabelling a dismissal as a fix (the previous fallthrough rendered a bare, empty "Fixed").
    fp = [f for f in cat_findings if (f.get("triage") or {}).get("verdict") == "FALSE_POSITIVE"]
    if cat == "vulnerabilities":
        fp.sort(key=_vuln_code_rank)
    if fp:
        note = (fp[0].get("triage") or {}).get("notes") or ""
        return {"mode": "dismissed", "to_status": residual,
                "summary": f"{fp[0].get('id', '')}: dismissed as not applicable" + (f" — {note}" if note else "")}

    # Nothing among the SHOWN findings explains the change (e.g. the only improvement came from a
    # hidden TRIAGED roll-up) — from the user's visible perspective there is no delta, so no ⓘ.
    return None


# Standard "no issues" wording per SAFE category — used when every risk in the category
# has been accepted/fixed so the card reads like a naturally-clean one (the ⓘ explains why).
_SAFE_CLEAN_LABEL = {
    "licenses":        "No license compliance issues",
    "secrets":         "No sensitive information found",
    "vulnerabilities": "No known vulnerabilities detected",
    "hardening":       "No application hardening issues",
    "tampering":       "No evidence of software tampering",
    "malware":         "No evidence of malware inclusion",
    "repository":      "No repository issues detected",
}


def _vuln_residual_label(pkg):
    """Recompute the vulnerabilities SAFE-card label from the CVEs still active after
    triage/acceptance/fixing, so the card stops naming a CVE that was handled (e.g. a
    severe-exploited CVE that was risk-accepted) and instead describes the residual risk.
    Mirrors _vuln_active_for's 'fixed' lens. Returns None to keep the scanner's label when
    nothing was handled; the clean label when nothing active remains."""
    vulns = [f for f in pkg.get("findings", []) if f.get("type") == "vulnerability"]
    if not vulns:
        return None

    # Reuse the SHARED active predicate so this label can't diverge from the chips / status / ⓘ.
    # The old local copy dropped FALSE_POSITIVE/NOT_CVE, not_affected and accepted/resolved but
    # MISSED rl-protect's TRIAGED roll-ups (hidden from the CVE table) -- so a green card could be
    # labelled "1 critical vulnerability" for a CVE with no visible row. _cve_active's 'fixed' lens
    # = triage outcomes (incl. TRIAGED) + closed (accepted_risk/resolved), exactly what we need.
    def _active(f):
        return _cve_active(f, "fixed")

    if all(_active(f) for f in vulns):
        return None  # nothing handled — keep the scanner's original label
    active = [f for f in vulns if _active(f)]
    if not active:
        unproven = [f for f in vulns if _unproven_open(f, "fixed")]
        if unproven:
            n = len(unproven)
            return f"{n} {'vulnerability' if n == 1 else 'vulnerabilities'} not proven unreachable"
        return _SAFE_CLEAN_LABEL["vulnerabilities"]
    # Representative = the most-severe SQ31xxx sub-check still matched by an active CVE;
    # count the active CVEs in that bucket → "<count> <catalogue label>" (scanner-style).
    for code in _VULN_CODE_ORDER:
        matched = [f for f in active if _VULN_CODE_CHECKS[code](f)]
        if matched:
            label = _CODE_RISK_LABEL.get(code, "")
            return f"{len(matched)} {label}" if label else None
    return None


def _safe_residual_label(pkg, cat):
    """Recompute a SAFE-card label from the findings that remain active after
    acceptance/fixing — so the card no longer references a finding that was handled.
    Returns None to keep the scanner's original label when nothing in this category was
    handled. Vulnerabilities recompute from residual CVEs (_vuln_residual_label)."""
    if cat == "vulnerabilities":
        return _vuln_residual_label(pkg)
    cat_findings = [f for f in pkg.get("findings", []) if f.get("type") == cat]
    handled = [f for f in cat_findings if not _policy_active_for(f, "fixed")]
    if not handled:
        return None  # nothing changed — the scanner's label stands
    return _safe_findings_label(pkg, cat)


def _safe_findings_label(pkg, cat):
    cat_findings = [f for f in pkg.get("findings", []) if f.get("type") == cat]
    viols  = pkg.get("policy_violations") or {}
    floor  = _cat_floor_tier(pkg, cat)
    active = [
        f for f in cat_findings
        if _policy_active_for(f, "fixed")
        and _finding_eff_rank(f, viols, floor) > 0
    ]
    if active:
        # representative = worst remaining effective severity (worst of tier and gate), then
        # most urgent priority (catalogue quality.priority, lower = more urgent), then
        # highest violation count
        def _key(f):
            code = f["id"]
            return (_finding_eff_rank(f, viols, floor),
                    -_CODE_PRIORITY.get(code, 99),
                    viols.get(code, {}).get("violations", 0))
        rep       = max(active, key=_key)
        rep_label = _CODE_RISK_LABEL.get(rep["id"]) or rep.get("label", "")
        n         = viols.get(rep["id"], {}).get("violations", 0)
        if rep_label:
            return f"{n} {rep_label}" if n else rep_label
        return None
    # all warning/fail findings in this category were handled → green card with the
    # scanner's standard "no issues" wording. The ⓘ override (injected separately by
    # _safe_category_override) is what explains *why* there are no remaining risks.
    return _SAFE_CLEAN_LABEL.get(cat)


def _resolved_pkg_badge(pkg):
    """Status badge for a package whose active findings are all closed (FIXED / APPROVE), reconciled
    via the shared helper with any residual SAFE-assessment warnings/fails not tracked as findings —
    a leftover SAFE warning keeps the package at WARN rather than letting the all-findings-closed
    shortcut report FIXED/APPROVE."""
    return _reconcile_with_residual(pkg, _fixed_or_approve_status(pkg.get("findings", [])))


def _pkg_badge(pkg):
    """The package status token as actually displayed on the row/card: the resolved-badge
    shortcut (all active findings closed, no gov block) takes over from _pkg_status. Factored so
    the badge logic lives in one place — the render sites AND the dashboard's reject_pkgs tile read
    it, so a package that shows ❌ REJECT from residual SAFE risk is also counted as rejected
    (previously the tile keyed off the raw effective_status and missed it)."""
    if not _gov_blocking(pkg) and _all_findings_resolved(pkg.get("findings", [])):
        return _resolved_pkg_badge(pkg)
    return _pkg_status(pkg)


# ---------------------------------------------------------------------------
# SAFE Assessment panel
# ---------------------------------------------------------------------------

_SAFE_GROUPS = [
    ("Compliance", ["licenses",      "secrets"]),
    ("Security",   ["vulnerabilities","hardening"]),
    ("Threats",    ["tampering",     "malware"]),
]

_SAFE_CAT_LABEL = {
    "licenses":       "Licenses",
    "secrets":        "Secrets",
    "vulnerabilities":"Vulnerabilities",
    "hardening":      "Hardening",
    "tampering":      "Tampering",
    "malware":        "Malware",
    "repository":     "Repository",
}

def _mi(path):
    # Shares the icon sprite (see _svg): the SAFE-card status icon renders ~6-7x per package, so
    # dedup the path via <use>. fill=currentColor on the host flows into the referenced symbol.
    return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="22" height="22" '
            f'fill="currentColor"><use href="#{_sym_id(path)}"/></svg>')

_SAFE_ICON = {
    "pass":    _mi("M12 2C6.48 2 2 6.48 2 12s4.48 10 10 10 10-4.48 10-10S17.52 2 12 2zm-2 15-5-5 1.41-1.41L10 14.17l7.59-7.59L19 8l-9 9z"),
    "warning": _mi("M1 21h22L12 2 1 21zm12-3h-2v-2h2v2zm0-4h-2v-4h2v4z"),
    "fail":    _mi("M12 2C6.48 2 2 6.48 2 12s4.48 10 10 10 10-4.48 10-10S17.52 2 12 2zm1 15h-2v-2h2v2zm0-4h-2V7h2v6z"),
    "neutral": (
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="22" height="22" fill="currentColor">'
        '<path d="M11.99 2C6.47 2 2 6.48 2 12s4.47 10 9.99 10C17.52 22 22 17.52 22 12S17.52 2 11.99 2zM12 20c-4.42 0-8-3.58-8-8s3.58-8 8-8 8 3.58 8 8-3.58 8-8 8z"/>'
        '<path d="M12.5 7H11v6l5.25 3.15.75-1.23-4.5-2.67z"/>'
        '</svg>'
    ),
}


# Assessment categories the scan profile turned OFF (configuration.policy.assessments.<cat>.ignored).
# A disabled category is never scanned, so its SAFE card must read "disabled" (neutral/grey) instead
# of a misleading clean/green one. Set once per report by render_report(); empty when no profile /
# nothing disabled. Module-level (like the other render-time lookups) to avoid threading it through
# _pkg_card -> _safe_assessment_html -> _safe_assessment_panel -> _safe_card.
_DISABLED_ASSESS: set = set()
# (manifest_id, short_purl) -> provenance level (direct/transitive/lock/unknown). Populated once per
# build in render_report so _kebab can gate Fix/Upgrade on transitive packages without threading the
# level through every per-package render function. Empty level => fail-open (no gating).
_ACT_LEVELS: dict = {}
# The scan's artifact target, for the per-card off-target note. Per build, like
# _ACT_LEVELS: rebuilt on every render so a second report in the same process
# (tests, the card-only path) can never inherit a previous plan's target.
_SCAN_TARGET: dict = {}
# Whether the current build emits interactive affordances (kebab action menus, header Ask/Tree buttons,
# the drag surface, CVE-table checkboxes/bulk toolbar). The full report sets it True; the card-only
# `render_package_card` mode sets it False so the card shows its data with no report-level controls.
_INTERACTIVE: bool = True
_SAFE_DISABLED_LABEL = "Assessment disabled by the profile"
# Material Icons "cancel" (filled circle with an X) — signals the category was turned off.
_SAFE_DISABLED_ICON = _mi("M12 2C6.47 2 2 6.47 2 12s4.47 10 10 10 10-4.47 10-10S17.53 2 12 2zm5 "
                          "13.59L15.59 17 12 13.41 8.41 17 7 15.59 10.59 12 7 8.41 8.41 7 12 10.59 "
                          "15.59 7 17 8.41 13.41 12 17 15.59z")


def _disabled_assess_cats(plan) -> set:
    """The SAFE-assessment categories the recorded scan profile disabled (assessments.<cat>.ignored)."""
    prof = (plan.get("analysis") or {}).get("profile") or {}
    assessments = ((((prof.get("content") or {}).get("configuration") or {})
                    .get("policy") or {}).get("assessments") or {})
    return {cat for cat, cfg in assessments.items()
            if isinstance(cfg, dict) and cfg.get("ignored") and cat in _SAFE_CAT_LABEL}


def _safe_status(raw_status, label):
    """Map raw status to display status — unavailable repo reports get neutral."""
    if "unavailable" in (label or "").lower():
        return "neutral"
    return raw_status


def _safe_card_revert(ov, raw):
    """Revert type for a SAFE-card override ⓘ -- the change behind the info icon that
    "Revert changes" would undo, given the card's pre-override `raw` status. 'accept' (a
    risk-acceptance overlay) and 'suppress' (a disabled-policy downgrade that improved the
    card) are revertible; a 'fixed' override or a gate *escalation* (worsening) is not --
    return "" so no Revert item is offered. The scanner's disabled-policy override carries
    only `to_status`, so we compare it against `raw` rather than a `from_status`."""
    if not ov:
        return ""
    mode = ov.get("mode")
    if mode == "accepted":
        return "accept"
    if mode in ("fixed", "not_reachable", "dismissed", "diverged"):
        return ""   # a fix / not-reachable / dismissed / diverged note is not a change we can "revert"
    to = ov.get("to_status")
    if to and _STATUS_RANK.get(to, 0) < _STATUS_RANK.get(raw, 0):
        return "suppress"  # disabled-policy downgrade (improvement) -> revert removes the override + re-scans
    return ""              # gate escalation (worsening) -- not a change we own


def _safe_card(cat, data, purl="", manifest_id="", full=False):
    """One SAFE-assessment card. `full=True` renders the full-width variant (the Repository card),
    which is otherwise identical — same status/override-tag/kebab wiring, so it must not be a copy."""
    if cat in _DISABLED_ASSESS:
        # The profile turned this whole category off (assessments.<cat>.ignored) -> it was never
        # scanned. Show a neutral "disabled" card (grey, the repository-pending look) rather than a
        # misleading clean/green one, so the user sees exactly what the profile skipped. No actions.
        cat_label = _SAFE_CAT_LABEL.get(cat, cat)
        return (
            f'<div class="safe-card{" safe-card-full" if full else ""} neutral safe-card-disabled">'
            f'<div class="safe-icon-box neutral">{_SAFE_DISABLED_ICON}</div>'
            f'<div class="safe-cat-body">'
            f'<div class="safe-cat-name">{_esc(cat_label)}</div>'
            f'<div class="safe-cat-label">{_esc(_SAFE_DISABLED_LABEL)}</div>'
            f'</div>'
            f'<div class="safe-card-actions"></div>'
            f'</div>'
        )
    raw    = data.get("status", "pass")
    ov     = data.get("override")
    status = _safe_status((ov.get("to_status") or raw) if ov else raw, data.get("label", ""))
    label  = data.get("label", "")
    icon   = _SAFE_ICON.get(status, _ICONS["check"])
    ov_tag = ""
    if ov:
        ov_data = {**ov, "from_status": raw}
        ov_tag  = f'<span class="safe-ov" data-override="{_esc(json.dumps(ov_data))}">{_ICONS["info"]}</span>'
    cat_label = _SAFE_CAT_LABEL.get(cat, cat)
    # A repository card that scanned "unavailable, check later" (e.g. a just-published version the
    # backend hasn't ingested yet) offers "Fetch again" — re-scan just this purl and merge.
    repo_unavailable = (cat == "repository" and "unavailable" in (label or "").lower())
    menu = _kebab("safe", purl, manifest_id, cat, cat_label, status,
                  reverted=_safe_card_revert(ov, raw), refetch=repo_unavailable)
    return (
        f'<div class="safe-card{" safe-card-full" if full else ""} {status}">'
        f'<div class="safe-icon-box {status}">{icon}</div>'
        f'<div class="safe-cat-body">'
        f'<div class="safe-cat-name">{_esc(cat_label)}{ov_tag}</div>'
        f'<div class="safe-cat-label">{_esc(label)}</div>'
        f'</div>'
        f'<div class="safe-card-actions">{menu}</div>'
        f'</div>'
    )


_SA_RANK = {"pass": 0, "warning": 1, "fail": 2}


def _safe_assessment_html(pkg, purl="", manifest_id=""):
    """Render the SAFE-assessment cards for a package OR an alternate-version card, recomputing each
    category from ITS findings (effective status via override, ⓘ provenance, residual label) before
    rendering -- so a triaged candidate's cards reflect our verdicts, not the raw scanner assessment
    (otherwise a candidate we cleared to not_affected still shows "1 severe vulnerability exploited").
    Shared by the live card and the preview panel so both compute the SAFE cards identically."""
    def _sa_effective(entry):
        raw = entry.get("status", "pass")
        ov  = entry.get("override")
        return (ov.get("to_status") or raw) if ov else raw

    safe_assessment = dict(pkg.get("safe_assessment") or {})
    for cat in list(safe_assessment):
        entry = safe_assessment.get(cat)
        if not entry:
            continue
        raw_rank = _SA_RANK.get(_sa_effective(entry), 0)
        # Escalate when a profile gate override is worse than the scanner rollup (PASS->FAIL), with an
        # ⓘ naming the driving override; leave entry["status"] as the raw so the tooltip stays honest.
        gate_scan = _effective_category_status(pkg, cat, "scan")
        if gate_scan and _SA_RANK.get(gate_scan, 0) > _SA_RANK.get(_sa_effective(entry), 0):
            from_status = _sa_effective(entry)
            pv_map   = pkg.get("policy_violations") or {}
            cat_fs   = [f for f in pkg.get("findings", []) if f.get("type") == cat]
            drv_ov   = next(
                (pv_map[f["id"]]["override"] for f in cat_fs
                 if (pv_map.get(f.get("id"), {}).get("override") or {}).get("to_status") == gate_scan),
                None,
            )
            if drv_ov:
                entry = {**entry, "override": {
                    "from_status": from_status,
                    "to_status":   gate_scan,
                    **({"audit": drv_ov["audit"]} if drv_ov.get("audit") else {}),
                }}
            else:
                rank    = _SA_RANK.get(gate_scan, 0)
                floor   = _cat_floor_tier(pkg, cat)
                drivers = [f for f in cat_fs if f.get("id") and _policy_active_for(f, "fixed")
                           and _finding_eff_rank(f, pv_map, floor) == rank]
                tiered  = sorted({f["id"] for f in drivers
                                  if floor and _STATUS_RANK.get((f.get("assessment") or {}).get("risk_tier"), 0) == rank})
                gated   = sorted({f["id"] for f in drivers} - set(tiered))
                by      = " and ".join(([f"the catalogue risk tier of {', '.join(tiered)}"] if tiered else [])
                                       + ([f"the policy gate of {', '.join(gated)}"] if gated else []))
                entry = {**entry, "override": {
                    "mode": "diverged", "from_status": from_status, "to_status": gate_scan,
                    "summary": f"Held at {gate_scan} by {by}; the scan profile rates the category {from_status}.",
                }}
        # Our handling (triage/accept) improves or annotates the tier -- attach the provenance ⓘ.
        ov = _safe_category_override(pkg, cat)
        if ov:
            cur_eff = _sa_effective(entry)
            ov_rank, eff_rank = _SA_RANK.get(ov["to_status"], 0), _SA_RANK.get(cur_eff, 0)
            if ov_rank < eff_rank or (ov_rank == eff_rank and not entry.get("override")):
                entry = {**entry, "override": ov}
        rl = _safe_residual_label(pkg, cat)
        if rl is None and _SA_RANK.get(_sa_effective(entry), 0) != raw_rank:
            rl = _safe_findings_label(pkg, cat)
        if rl is not None:
            entry = {**entry, "label": rl}
        safe_assessment[cat] = entry
    return _safe_assessment_panel(safe_assessment, purl, manifest_id)


def _safe_assessment_panel(safe_assessment, purl="", manifest_id=""):
    if not safe_assessment and not _DISABLED_ASSESS:
        return ""

    repo_data = safe_assessment.get("repository")
    grid_html = ""
    # A disabled category must show even when the scanner emitted no card for it (it wasn't scanned).
    has_standard = any(
        safe_assessment.get(cat) or cat in _DISABLED_ASSESS
        for _, cats in _SAFE_GROUPS for cat in cats
    )

    if has_standard:
        cols = ""
        for group, cats in _SAFE_GROUPS:
            cards = "".join(
                _safe_card(cat, safe_assessment.get(cat) or {}, purl, manifest_id)
                for cat in cats if (safe_assessment.get(cat) or cat in _DISABLED_ASSESS)
            )
            if cards:
                cols += (
                    f'<div class="safe-col">'
                    f'<div class="safe-col-header">{_esc(group)}</div>'
                    f'{cards}</div>'
                )
        grid_html = f'<div class="safe-grid">{cols}</div>'

    # Repository is just the full-width variant of a SAFE card — same wiring, so share _safe_card.
    repo_html = ""
    if repo_data and not has_standard:
        repo_html = _safe_card("repository", repo_data, purl, manifest_id, full=True)

    if not grid_html and not repo_html:
        return ""

    return (
        f'<div class="safe-section">'
        f'<div class="safe-title">SAFE Assessment</div>'
        f'{grid_html}{repo_html}'
        f'</div>'
    )


# ---------------------------------------------------------------------------
# Section builders
# ---------------------------------------------------------------------------

def _pkg_judgments(packages, triage_scope=None):
    """One judgement per package that needs one - {pkg, judged, triaged, closed, blocked} - the
    single loop behind the pipeline strip's counts AND the Blocked packages table, so the number
    and the list it links to can never disagree. A user asking to triage/remediate the report
    thinks in **packages**, not individual CVE rows. A package 'needs judgment' when it has any
    finding that needs a real risk decision — a CVE (triager) or a malware/threats finding
    (investigator). Such a package is:
      - triaged  when NO such finding still owes a verdict (a rollup host whose same-CVE non-host
        source finding is in the plan inherits the source's judgment - plan.py's _finding_owes_verdict),
      - closed   when EVERY one is no longer open work — a CVE that is not an active risk under
        _cve_active's 'fixed' lens (FALSE_POSITIVE / NOT_CVE, not reachable, accepted, resolved), a
        malware/threats finding with a FALSE_POSITIVE verdict, or ANY recorded remediation outcome
        (blocked and skipped included: the stage measures the remediator's answers; the risk itself
        stays on the row's badge, the summary card's Blocked count and the exit code), and
      - blocked  when ANY of those findings carries a blocked outcome (the done chip names the count).
    Derived from the findings' verdicts, NOT the mere presence of `report.triaged_at` (the assessor
    stamps that when it auto-marks policy findings NOT_CVE, which is not a CVE triage). Shared by the
    pipeline strip and the chart Stage dropdowns so they never disagree (a stage the bar shows Pending
    must not be selectable)."""
    max_priority = _scope_max_priority(triage_scope)
    def _verdict(f):    return (f.get("triage") or {}).get("verdict")
    def _rem_status(f): return (f.get("remediation") or {}).get("status")
    def _above(f):
        if max_priority is None or f.get("type") != "vulnerability" or _verdict(f):
            return False
        return (f.get("priority") if isinstance(f.get("priority"), int) else 9) > max_priority
    source_findings = {(str(pkg.get("purl") or "").split("?")[0], f.get("id"))
                       for pkg in packages for f in pkg.get("findings", [])
                       if not ((f.get("assessment") or {}).get("transitive_sources") or []) and not _above(f)}
    def _owes(f):
        if _verdict(f):
            return False
        sources = (f.get("assessment") or {}).get("transitive_sources") or []
        return not any((str(s).split("?")[0], f.get("id")) in source_findings for s in sources)
    def _closed(f):
        if _rem_status(f):
            return True
        if f.get("type") == "vulnerability":
            return not _cve_active(f, "fixed")
        return _verdict(f) == "FALSE_POSITIVE"
    def _actionable(f):
        # rl-protect pre-attributed this CVE to a dependency NOT in the scan (the TRIAGED exploit
        # flag) — the triager never gives it a verdict by design, so it is not pending triage WORK.
        # Excluding it lets a package (and the stage) actually reach 'done' instead of stalling on a
        # finding no one will ever triage.
        return "TRIAGED" not in ((f.get("assessment") or {}).get("exploit") or [])

    judgments = []
    for pkg in packages:
        judged = [f for f in pkg.get("findings", [])
                  if f.get("type") in ("vulnerability", "threats", "malware") and _actionable(f)]
        if not judged:
            continue
        scoped = [f for f in judged if not _above(f)]
        judgments.append({
            "pkg": pkg,
            "judged": judged,
            "scoped": bool(scoped),
            "triaged": not any(_owes(f) for f in scoped),
            "closed": all(_closed(f) for f in judged),
            "blocked": [f for f in judged if _rem_status(f) == "blocked"],
        })
    return judgments


def _scope_max_priority(triage_scope):
    value = triage_scope.get("max_priority") if isinstance(triage_scope, dict) else None
    if not isinstance(value, int) or isinstance(value, bool) or value >= 3:
        return None
    return value


def _scope_label(triage_scope):
    if _scope_max_priority(triage_scope) is None:
        return ""
    return str(triage_scope.get("label") or "")


def _pkg_judgment_counts(packages, triage_scope=None):
    judgments = _pkg_judgments(packages, triage_scope)
    return (len(judgments),
            sum(1 for j in judgments if j["scoped"] and j["triaged"]),
            sum(1 for j in judgments if j["closed"]),
            sum(1 for j in judgments if j["blocked"]),
            sum(1 for j in judgments if j["scoped"]))


def _record_moment(record):
    moment = _parse_iso(str(record.get("remediated_at") or ""))
    return moment.timestamp() if moment else float("-inf")


def _blocked_section(packages, linked_purls):
    held = [j for j in _pkg_judgments(packages) if j["blocked"]]
    if not held:
        return ""
    rows = []
    for j in held:
        purl = j["pkg"].get("purl", "")
        blocked = sorted(j["blocked"], key=lambda f: -(_effective_cvss(f) or 0))
        records = sorted((f.get("remediation") or {} for f in blocked), key=_record_moment)
        targeted = [r for r in records if r.get("action") not in (None, "", "none")]
        record = (targeted or records)[-1]
        ids = [str(f.get("id")) for f in blocked if f.get("id")]
        shown = ", ".join(_esc(i) for i in ids[:3])
        if len(ids) > 3:
            shown += f' <span class="impl-change">+{len(ids) - 3} more</span>'
        entry = {"purl": purl, "status": "not_applied", "old_version": _purl_name_version(purl)[1],
                 "new_version": record.get("new_version"), "action": record.get("action")}
        rows.append([_impl_package_cell(entry, linked_purls), _impl_upgrade_cell(entry),
                     _esc(record.get("blocker") or ""), shown])
    lead = (f"{_impl_plural(len(held), 'package')} {'carries' if len(held) == 1 else 'carry'} "
            "a blocked outcome the remediator could not resolve.")
    return ('<h2 id="blocked">Blocked packages</h2>'
            f"<p>{lead}</p>"
            + _dt_table(["Package", "Upgrade", "What the remediator recorded", "Blocked findings"], rows,
                        cls="pkg-table impl-table"))


def _stage_flags(packages, triage_scope=None):
    """(has_triage, has_remediate) for the chart Stage dropdowns — a stage is selectable only when
    the pipeline bar isn't showing it Pending (i.e. it's in-progress or done). Mirrors
    _pipeline_meta's done/in-progress logic exactly: a stage is available iff there are no packages
    to judge (trivially done) or real progress exists (a fully-triaged / fully-closed package)."""
    pkg_total, pkg_triaged, pkg_closed, _pkg_blocked, triage_total = _pkg_judgment_counts(packages, triage_scope)
    has_triage    = triage_total == 0 or pkg_triaged > 0
    has_remediate = pkg_total == 0 or pkg_closed > 0
    return has_triage, has_remediate


def _pipeline_meta(plan):
    analysis  = plan.get("analysis", {})
    report    = analysis.get("report", {})
    manifests = report.get("manifests", [])
    assessed_at   = manifests[0].get("assessed_at") if manifests else None
    triaged_at    = report.get("triaged_at")
    remediated_at = report.get("remediated_at")

    # Stage completeness is counted over the PACKAGES that need a real risk decision (a package with
    # any CVE / malware finding), NOT the mere presence of `triaged_at` — see _pkg_judgment_counts.
    triage_scope = analysis.get("triage_scope")
    pkg_total, pkg_triaged, pkg_closed, pkg_blocked, triage_total = _pkg_judgment_counts(analysis.get("packages", []), triage_scope)
    level_note = _scope_label(triage_scope)
    # "Investigate malware" is offered only when the project actually has malware/threats findings
    # (the investigator's scope). Without it a malware package stalls forever: only the investigator
    # can verdict SQ/TH findings, so Triaged never advances from triage/remediate alone.
    has_malware = any(
        f.get("type") in ("threats", "malware")
        for pkg in analysis.get("packages", [])
        for f in (pkg.get("findings", []) or [])
    )

    # `key` gives each stage a stable hook so the ribbon's /stages poll can rewrite the Triaged /
    # Remediated value in place while a run-stage agent commits verdicts (id="stage-val-{key}").
    def _stage(label, key, *, done, ts, cur=0, total=0, blocked=0, note=""):
        vid = f' id="stage-val-{key}"'
        tail = f' · {_esc(note)}' if note else ""
        if done:
            rel      = relative_date(ts) if ts else ""
            rel_html = f'<span class="stage-rel">({_esc(rel)})</span>' if rel else ""
            val = f'{_ICONS["check"]} {_esc(_fmt_ts(ts))}' if ts else f'{_ICONS["check"]} Complete'
            if blocked:
                val += f' · <a href="#blocked">{blocked} blocked</a>'
            return (f'<div class="stage" data-stage="{key}"><span class="stage-label">{label}</span>'
                    f'<span class="stage-val"{vid}>{val}{tail}</span>{rel_html}</div>')
        if cur:   # in progress — some but not all done
            return (f'<div class="stage" data-stage="{key}"><span class="stage-label">{label}</span>'
                    f'<span class="stage-val stage-progress"{vid}>{_ICONS["pending"]} {cur}/{total} done{tail}</span></div>')
        return (f'<div class="stage" data-stage="{key}"><span class="stage-label">{label}</span>'
                f'<span class="stage-val"{vid}>{_ICONS["pending"]} Pending{tail}</span></div>')

    sep = '<span class="stage-sep">|</span>'
    stages = sep.join([
        _stage("Assessed",   "assessed", done=bool(assessed_at), ts=assessed_at),   # binary: the scan ran or not
        _stage("Triaged",    "triaged", done=(triage_total == 0 or pkg_triaged == triage_total),
               ts=triaged_at, cur=pkg_triaged, total=triage_total, note=level_note),
        _stage("Remediated", "remediated", done=(pkg_total == 0 or pkg_closed == pkg_total),
               ts=remediated_at, cur=pkg_closed, total=pkg_total, blocked=pkg_blocked),
    ])

    def _pl_item(step, label, icon):
        return (f'<button type="button" class="pl-step" role="menuitem" '
                f'data-step="{_esc(step)}" data-label="{_esc(label)}">{icon}<span>{_esc(label)}</span></button>')

    # Far-right kebab: launch a single pipeline step through its AI agent (online -> bridge; offline ->
    # clipboard prompt). The watch-loop session maps the step to the corresponding agent / script.
    kebab = (
        '<div class="pl-actions">'
        '<button type="button" class="pl-kebab" aria-haspopup="menu" '
        f'aria-label="Run a pipeline step with AI">{_ICONS["kebab"]}</button>'
        '<div class="pl-menu" role="menu" hidden>'
        '<div class="pl-menu-head">Run a step with AI</div>'
        + _pl_item("assess",     "Run re-assessment",         _ICONS["refresh"])
        + _pl_item("explore",    "Find upgrade versions",     _ICONS["find"])
        + _pl_item("upgrade",    "Upgrade dependencies",      _ICONS["swap"])
        + _pl_item("triage",     "Triage important findings", _ICONS["triage"])
        + _pl_item("triage-all", "Triage every finding",      _ICONS["triage"])
        # Investigate malware verdicts the SQ/TH findings (CONFIRMED_MALWARE) so a malware package can
        # advance past Triaged; sits just before remediation and only shows when malware exists.
        + (_pl_item("investigate", "Investigate malware",     _ICONS["malware"]) if has_malware else "")
        + _pl_item("remediate",  "Run remediation",           _ICONS["fix"])
        # Non-AI actions, separated by a rule. Planning mode = focused one-package-at-a-time
        # review (deck = all issue packages); VEX download is built/served on demand.
        + '<div class="pl-sep" role="separator"></div>'
        + '<button type="button" class="pl-plan" role="menuitem">'
          '<span class="pl-emoji" aria-hidden="true">\U0001F680</span>'
          '<span>Enter planning mode</span></button>'
        + f'<button type="button" class="pl-vex" role="menuitem">{_ICONS["download"]}'
          '<span>Download VEX document</span></button>'
        + f'<button type="button" class="pl-copy" role="menuitem">{_ICONS["download"]}'
          '<span>Download SSCS report</span></button>'
        + '</div></div>'
    )

    # Live progress ribbon for a running kebab step (revealed by runStage, polled from /actions).
    # Full-width row under the chips; hidden until a step launches.
    run = (
        '<div class="pl-run" id="pl-run" hidden aria-live="polite">'
        '<div class="pl-run-main">'
        '<div class="pl-run-top">'
        '<span class="rl-spin" aria-hidden="true"></span>'
        '<span class="pl-run-title" id="pl-run-title"></span>'
        '<span class="pl-run-dot" aria-hidden="true">&middot;</span>'
        '<span class="pl-run-time" id="pl-run-time">0:00</span>'
        '</div>'
        '<div class="pl-run-phase" id="pl-run-phase"></div>'
        '</div>'
        '<button type="button" class="pl-run-stop" id="pl-run-stop" hidden '
        'title="Stop after the current package finishes">' + _ICONS["stopsq"] + 'Stop</button>'
        '</div>'
    )
    return f'<div class="pipeline-meta">{stages}{kebab}{run}</div>'


_TIP_NAME_CAP = 6   # off-target packages named in full before the tip switches to "and N more"


def _scan_info_tip(plan):
    """ⓘ describing the artifact-selection target, shown beside the package count.

    Worth surfacing at all because the target silently changes WHICH FILE every behavioral/TH finding
    describes: the same project scanned for linux/musl and for a developer's Windows box resolves
    different wheels and therefore reports different findings. Without it, a target change looks like
    the findings moved on their own. It sits next to the package count (not in the header) because it
    is provenance for the package list, not a pipeline stage. Renders nothing for an untargeted plan,
    so reports scanned without a target are unchanged."""
    analysis = plan.get("analysis", {})
    target = ((analysis.get("recipe") or {}).get("target")) or {}
    if not target.get("python"):
        return ""
    platform = f"{target.get('os', '?')}/{target.get('arch', '?')}"
    if target.get("libc"):
        platform += f"/{target['libc'].split(':', 1)[0]}"
    # State the facts only. No CLI instructions: the user asks the agent to change the target and it
    # runs the command for them, so spelling one out here is noise in a hover box.
    parts = [f"Scanned for {platform} · Python {target['python']} — findings describe the "
             f"distribution resolved for this platform."]
    # `fallback` means this machine filled in a required field the project never stated -- a weaker
    # claim than `detected`, so it must not read as a stated fact.
    if target.get("source") == "fallback":
        parts.append("The project states no platform, so this machine's was used.")
    elif target.get("evidence"):
        parts.append(f"Detected from {target['evidence']}.")
    # NAME the off-target packages rather than saying "marked on their cards": a package can miss the
    # target and still be APPROVE, and the default "All issues" filter hides approved cards entirely —
    # so pointing at the card marker sends the user looking for something that isn't on screen.
    # "assessed on a different artifact" is what we OBSERVED. The earlier wording ("no matching
    # distribution") was a claim about the registry, which the scan report cannot support: it names
    # the chosen distribution and never the candidates — and it is plainly wrong for a package that
    # ships an sdist which would build for the target.
    missed = [_purl_name_version(p.get("purl", ""))[0]
              for p in analysis.get("packages", []) if p.get("target_miss")]
    if missed:
        shown = missed if len(missed) <= _TIP_NAME_CAP else missed[:_TIP_NAME_CAP]
        more = f" and {len(missed) - len(shown)} more" if len(missed) > len(shown) else ""
        parts.append(f"{len(missed)} package{'s' if len(missed) != 1 else ''} "
                     f"{'were' if len(missed) != 1 else 'was'} assessed on a different artifact: "
                     f"{', '.join(shown)}{more}.")
    return f'<span class="warn-info scan-info" data-tip="{_esc(" ".join(parts))}">{_ICONS["info"]}</span>'


def _dashboard(packages, stats):
    icon, level, risk_cls = _overall_risk(stats)
    # Risk hero sub-line
    sub_parts = []
    if stats["gov_pkgs"]:
        sub_parts.append(f"{stats['gov_pkgs']} governance block{'s' if stats['gov_pkgs'] != 1 else ''}")
    if stats["reject_pkgs"] and not stats["gov_pkgs"] and not stats["malware_pkgs"]:
        sub_parts.append(f"{stats['reject_pkgs']} rejected package{'s' if stats['reject_pkgs'] != 1 else ''}")
    if stats["exploitable"]:
        sub_parts.append(f"{stats['exploitable']} exploitable")
    if stats["malware_pkgs"]:
        sub_parts.append(f"{stats['malware_pkgs']} malware package{'s' if stats['malware_pkgs'] != 1 else ''}")
    if stats["critical"]:
        sub_parts.append(f"{stats['critical']} critical CVE{'s' if stats['critical'] != 1 else ''}")
    if stats["high"] and not stats["exploitable"]:
        sub_parts.append(f"{stats['high']} high CVE{'s' if stats['high'] != 1 else ''}")
    if stats["pending"]:
        sub_parts.append(f"{stats['pending']} CVE{'s' if stats['pending'] != 1 else ''} pending")
    sub_text = " · ".join(sub_parts) if sub_parts else "No active findings"

    hero = (
        f'<div class="risk-hero risk-{risk_cls}">'
        f'<div class="risk-hero-icon">{icon}</div>'
        f'<div class="risk-hero-body">'
        f'<div class="risk-hero-level">{"ALL CLEAR" if risk_cls == "clear" else f"{level} RISK"}</div>'
        f'<div class="risk-hero-sub">{_esc(sub_text)}</div>'
        f'</div>'
        f'<button type="button" class="rl-risk-ask" id="rl-risk-ask" '
        f'title="Ask Claude about this project\'s overall risk">{_ICONS["aistar"]} Ask an AI</button>'
        f'</div>'
    )

    def _tile(cls, num, lbl):
        return (f'<div class="metric-tile {cls}">'
                f'<div class="metric-num">{num}</div>'
                f'<div class="metric-lbl">{lbl}</div></div>')

    tiles = (
        '<div class="metric-row">'
        + _tile("neutral", stats["packages"],  "Packages")
        + _tile("neutral", stats["total"],     "Findings")
        + _tile("mal",     stats["malware_pkgs"], "Malware pkg")
        + _tile("c",       stats["critical"],  "Critical CVEs")
        + _tile("h",       stats["high"],      "High CVEs")
        + _tile("m",       stats["medium"],    "Medium CVEs")
        + "</div>"
    )

    def _bitem(label, count, color=""):
        style = f' style="color:{color}"' if color else ""
        return (f'<div class="breakdown-item">'
                f'<span>{label}</span>'
                f'<span class="breakdown-count"{style}>{count}</span></div>')

    vuln_card = (
        '<div class="breakdown-card">'
        '<div class="breakdown-title">Vulnerability triage</div>'
        + _bitem("Confirmed",      stats["confirmed"])
        + _bitem("False positives", stats["false_positive"])
        + _bitem("Exploitable",    stats["exploitable"])
        + _bitem("Not reachable",  stats["not_reachable"])
        + "</div>"
    )
    rem_card = (
        '<div class="breakdown-card">'
        '<div class="breakdown-title">Vulnerability remediation</div>'
        + _bitem(f'{_ICONS["resolved"]} Resolved', stats["remediated"])
        + _bitem(f'{_ICONS["accepted"]} Accepted', stats["accepted"])
        + _bitem(f'{_ICONS["blocked"]} Blocked',   stats["blocked"])
        + _bitem(f'{_ICONS["pending"]} Pending',   stats["pending"])
        + "</div>"
    )

    return (
        f'<div class="dashboard">'
        f'{hero}{tiles}'
        f'<div class="breakdown-row">{vuln_card}{rem_card}</div>'
        f'</div>'
    )


def _is_issue(pkg):
    """Whether a package belongs under the "All issues" filter scope: it shows a REJECT or WARN badge
    (effective status is non-APPROVE). Mirrors the row/card status logic (incl. the resolved-badge
    shortcut), so a WARN package whose assessment *category* is "clean" still counts. An APPROVE
    package is *not* an issue even if it carries a license note (those surface in the License
    Compliance card and under "All packages")."""
    status = _pkg_badge(pkg)
    return "REJECT" in status or "WARN" in status


def _summary_table(packages, link=True, reverse_deps=None, linked_purls=None, cve_source_finding=None):
    reverse_deps = reverse_deps or {}
    linked_purls = linked_purls or set()
    ths = "".join(f"<th>{h}</th>" for h in ["Status", "Package", "Assessment"]) + "<th></th>"
    trs = ""
    for pkg in packages:
        purl        = pkg.get("purl", "")
        manifest_id = pkg.get("manifest_id", "")
        label       = short_purl(purl)
        status      = _pkg_badge(pkg)
        assess_icon, assessment = _pkg_assessment_label(pkg, cve_source_finding)
        has_anchor  = purl in linked_purls
        # 📦 direct (a root: nothing depends on it) vs 🔗 transitive. Only needs the root test, so
        # check reverse_deps directly -- O(1) -- instead of running the (potentially exponential)
        # _dep_paths enumeration once per package purely to pick an icon.
        icon        = _ICONS["link"] if reverse_deps.get(short_purl(purl)) else _ICONS["package"]
        pkg_cell    = (
            f'<span class="rl-iconcell">{icon} {_a(f"#{_pkg_anchor(purl, manifest_id)}", _code(label))}</span>'
            if link and has_anchor else f'<span class="rl-iconcell">{icon} {_code(label)}</span>'
        )
        cat        = _assessment_category(assessment)
        status_ord = 0 if "REJECT" in status else 1 if "WARN" in status else 2
        assess_ord = {"malware": 0, "governance": 1, "vuln": 2, "policy": 3, "registry": 4, "clean": 5}.get(cat, 5)
        trs += (
            f'<tr data-manifest="{_esc(manifest_id)}" data-purl="{_esc(purl)}" data-assessment="{cat}" '
            f'data-issue="{1 if _is_issue(pkg) else 0}">'
            f'<td data-sort="{status_ord}">{_status_badge(status)}</td>'
            f'<td>{pkg_cell}</td>'
            f'<td data-sort="{assess_ord}"><span class="rl-iconcell">{assess_icon} {assessment}</span></td>'
            f'<td class="rl-cell">{_kebab("package", purl, manifest_id, "", assessment)}</td>'
            + "</tr>"
        )
    return (
        f'<table class="pkg-table">'
        f'<thead><tr>{ths}</tr></thead>'
        f'<tbody>{trs}</tbody></table>'
    )


_AGE_GATE_REASON = re.compile(r"^\s*version published\s+\d+\s+day", re.IGNORECASE)
_PROFILE_TIERS = ("minimum", "baseline", "hardened")
_VERSION_AGE_DAYS = None


def _governance_setting(profile, key):
    try:
        return int(profile["configuration"]["policy"]["governance"]["community"][key])
    except (TypeError, KeyError, ValueError):
        return None


def _min_version_age(plan):
    """The profile's minimum version age in days: the recorded profile content when the plan carries
    it (a custom profile), else the built-in tier the recorded profile name carries, else unknown."""
    prof = (plan.get("analysis") or {}).get("profile") or {}
    days = _governance_setting(prof.get("content"), "min_version_age")
    if days is not None:
        return days
    name = str(prof.get("name") or "").lower()
    tier = next((item for item in _PROFILE_TIERS if item in name), None)
    return _governance_setting(_tier_profile(tier), "min_version_age") if tier else None


@lru_cache(maxsize=None)
def _tier_profile(tier):
    try:
        doc = json.loads((Path(__file__).resolve().parent.parent / "data" / "profiles" / f"rl-oss-{tier}.json")
                         .read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return doc.get("rl-profile") or doc


def _age_gate_block(g):
    return (g.get("status") == "blocked" and not g.get("acceptance")
            and bool(_AGE_GATE_REASON.match(str(g.get("reason") or ""))))


def _age_gated(pkg):
    """True when every unaccepted governance block on the package is the profile's minimum version
    age - the one rejection no upgrade can clear (a newer version is younger) and a rescan does."""
    blocks = [g for g in (pkg.get("governance") or []) if g.get("status") == "blocked" and not g.get("acceptance")]
    return bool(blocks) and all(_age_gate_block(g) for g in blocks)


def _age_gate_clears_on(pkg, days=None):
    """The first day a rescan clears the version-age block: the version's publish moment plus the
    profile's minimum age, rounded up to a whole day (the scanner counts whole days elapsed). None
    when no block is the version age or either fact is unknown."""
    days = _VERSION_AGE_DAYS if days is None else days
    if days is None or not any(_age_gate_block(g) for g in (pkg.get("governance") or [])):
        return None
    published = _parse_iso(pkg.get("published"))
    if published is None:
        return None
    clears = published + timedelta(days=days)
    if clears.tzinfo is not None:
        clears = clears.astimezone(timezone.utc)
    if clears != clears.replace(hour=0, minute=0, second=0, microsecond=0):
        clears += timedelta(days=1)
    return clears.date()


def _age_gate_today():
    return datetime.now(timezone.utc).date()


_CONFUSION_WARNING_PURL = re.compile(r"'(pkg:[^']+)' resolves on the public registry")
_CONFUSION_WARNING = "Declared private, found on the public registry"
_SCAN_WARNING = "The scan reported a warning"


def _warning_key(manifest_id, purl):
    return (manifest_id or "", unquote((purl or "").split("?", 1)[0]))


def _scan_warnings(packages, manifests):
    known = {_warning_key(p.get("manifest_id"), p.get("purl")) for p in packages}
    by_package, loose = {}, []
    for manifest in manifests or []:
        for text in manifest.get("warnings") or []:
            if not isinstance(text, str) or not text:
                continue
            match = _CONFUSION_WARNING_PURL.search(text)
            key = _warning_key(manifest.get("id"), match.group(1)) if match else None
            if key in known:
                by_package.setdefault(key, []).append(text)
            else:
                loose.append((manifest.get("id") or "", text))
    return by_package, loose


def _warning_item(sentence, text, purl, manifest_id):
    info = f'<span class="warn-info" data-tip="{_esc(text)}">{_ICONS["info"]}</span>'
    return (f'<span class="callout-txt">{_ICONS["warn"]} {_esc(sentence)}{info}</span>'
            f'<span class="callout-act">{_kebab("governance", purl, manifest_id, "", sentence, gate="warning")}</span>')


def _scan_warnings_callout(loose):
    if not loose:
        return ""
    items = [_warning_item(_SCAN_WARNING, text, "", manifest_id) for manifest_id, text in loose]
    return _callout("<strong>Scan warnings</strong>", items, "gov gov-warning")


def _governance_callout(pkg):
    blocked = [g for g in (pkg.get("governance") or []) if g.get("status") == "blocked"]
    warnings = pkg.get("_scan_warnings") or []
    if not blocked and not warnings:
        return ""
    purl        = pkg.get("purl", "")
    manifest_id = pkg.get("manifest_id", "")
    clears_on   = _age_gate_clears_on(pkg)
    keyed       = any(g.get("kind") for g in blocked)
    items = []
    for g in blocked:
        reason = g.get("reason", "")
        acc    = g.get("acceptance")
        entry  = (g.get("kind") or reason) if keyed else ""
        if clears_on and _age_gate_block(g):
            reason = f"{reason} · " + ("rescan now" if clears_on <= _age_gate_today() else f"clears on {clears_on.isoformat()} · rescan then")
        # an accepted governance block carries a change ⓘ -> offer "Revert changes" (clears the acceptance)
        kebab  = _kebab("governance", purl, manifest_id, entry, reason, reverted=("governance" if acc else ""))
        if acc:
            # accepted governance: render the ACCEPTED tag + the audit tooltip (mode 'accepted'),
            # mirroring how accepted CVEs/policy show. It no longer blocks (see _gov_blocking).
            ov_json = json.dumps({"mode": "accepted", "statement": acc.get("statement", ""),
                                  "summary": "", "audit": acc.get("audit") or {}})
            info = f'<span class="safe-ov" data-override="{_esc(ov_json)}">{_ICONS["info"]}</span>'
            items.append(
                f'<span class="callout-txt"><span class="rtag rtag-acc">ACCEPTED</span> '
                f'{_esc(reason)}{info}</span>'
                f'<span class="callout-act">{kebab}</span>'
            )
        else:
            items.append(
                f"<span class=\"callout-txt\">{_ICONS['block']} {_esc(reason)}</span>"
                f"<span class=\"callout-act\">{kebab}</span>"
            )
    items += [_warning_item(_CONFUSION_WARNING, text, purl, manifest_id) for text in warnings]
    # When every block is accepted the section is no longer a hard block — tone it down.
    if any(not g.get("acceptance") for g in blocked):
        cls = "gov"
    elif warnings:
        cls = "gov gov-warning"
    else:
        cls = "gov gov-accepted"
    return _callout("<strong>Governance</strong>", items, cls)


def _rca2_threat_identity(result):
    """Fold an RCA2 detection string to its threat identity — the `type.family`
    that says *what* the threat is, independent of the file type it rode in on.

    RL detection strings follow the Malware Naming Standard
    `platform[-subplatform].type.family` (e.g. `Archive-GZIP.Downloader.SupplyChain`,
    `Script-BAT.Downloader.SupplyChain`) — the platform prefix is just the carrier
    file's type, so six carriers of one supply-chain downloader are one threat, not
    six. Return `type.family` for a conforming 3-part string, else the raw string
    unchanged (its own group)."""
    parts = (result or "").split(".")
    if len(parts) == 3 and all(parts):
        return f"{parts[1]}.{parts[2]}"
    return result


def _malware_callout(pkg):
    classifications = pkg.get("classifications") or []
    malicious  = list(dict.fromkeys(c.get("result", "") for c in classifications if c.get("status") == "Malicious"))
    suspicious = list(dict.fromkeys(c.get("result", "") for c in classifications if c.get("status") == "Suspicious"))
    if not malicious and not suspicious:
        return ""
    purl        = pkg.get("purl", "")
    manifest_id = pkg.get("manifest_id", "")

    def _fold(results):
        """Group detections by threat identity, preserving first-seen order →
        [(identity, count)] so repeated carriers collapse to one row + a ×N badge."""
        counts = {}
        for r in results:
            key = _rca2_threat_identity(r)
            counts[key] = counts.get(key, 0) + 1
        return list(counts.items())

    def _mal_item(icon, name, count):
        badge = f'<span class="threat-count">×{count}</span>' if count > 1 else ""
        return (f'<span class="callout-txt">{icon} Threat detected: '
                f'<span class="threat-name">{_esc(name)}</span>{badge}</span>'
                f'<span class="callout-act">{_kebab("malware", purl, manifest_id, name, name)}</span>')

    items = (
        [_mal_item(_ICONS["stop"], n, c) for n, c in _fold(malicious)] +
        [_mal_item(_ICONS["warn"], n, c) for n, c in _fold(suspicious)]
    )
    # Diff mode: an EXISTING package that gained a threat finding wears the New chip on the
    # callout title (a wholly new package's chip rides the card head instead).
    mal_chip = ""
    if _DIFF and _diff_pkg_key(manifest_id, purl) not in _DIFF["new_pkg"]:
        for f in pkg.get("findings", []) or []:
            if (f.get("type") in ("threats", "malware")
                    and _diff_key_for(manifest_id, purl, str(f.get("id") or "")) in _DIFF["new"]):
                mal_chip = '<span class="rl-diff-new">New</span>'
                break
    return _callout("<strong>Malware</strong>" + mal_chip, items, "malware")


def _investigation_callout(f, project_root=None, purl="", label=""):
    inv = f.get("investigation") or {}
    if not inv:
        return ""
    inds = inv.get("indicators") or []
    if inds:
        chips = "".join(
            f'<span class="inv-ind">{_esc(INDICATOR_LABEL.get(i, i))}</span>'
            for i in inds
        )
        items = [f'<div class="inv-indicators">{chips}</div>']
    else:
        items = ["<strong>—</strong>"]
    exposure = inv.get("exposure", "")
    if exposure:
        items.append(_esc(exposure))
    hr = '<hr style="border:none;border-top:1px solid var(--border-faint);margin:6px 0">'

    def _display_path(p):
        pp = Path(p)
        if project_root and _within_root(pp, project_root):
            return pp.relative_to(project_root).as_posix()
        return p

    infected = inv.get("infected_files") or []
    if infected:
        def _file_row(s):
            path = _display_path(s["path"] if isinstance(s, dict) else s)
            sha  = s.get("sha256", "") if isinstance(s, dict) else ""
            if sha:
                copy_btn = (f'<button type="button" class="inv-hash-copy" data-copy="{_esc(sha)}" '
                            f'title="Copy SHA256" aria-label="Copy SHA256">{_ICONS["copy"]}</button>')
                hash_span = f'<span class="inv-file-hash">SHA256: {_esc(sha)}{copy_btn}</span>'
            else:
                hash_span = ""
            return f'<div class="inv-file-row"><span class="inv-file-path">{_esc(path)}</span>{hash_span}</div>'
        files_html = f'<div class="inv-files-list">{"".join(_file_row(s) for s in infected)}</div>'
        items.append(hr + f"{_ICONS['warn']} <strong>Infected files:</strong>" + files_html)
    else:
        items.append(hr + f"{_ICONS['resolved']} <strong>No infected files found in project tree</strong>")
    call_sites = inv.get("call_sites") or []
    if call_sites:
        # Same evidence browser as reachability: a "View evidence" button + clickable call-site
        # chips that open a modal with the source snippet at each malicious call site.
        evid = _inv_evidence_html(purl, label, inv, project_root, _SOURCE_SNIPPETS) if purl else ""
        if evid:
            eid = _evid_id()
            items.append(hr + f"{_ICONS['pin']} <strong>Call sites:</strong> "
                         + _evid_button(eid, evid, "Malware evidence") + _evid_chips(call_sites, eid, project_root))
        else:
            items.append(hr + f"{_ICONS['pin']} <strong>Call sites:</strong> "
                         + " · ".join(_code(_rel_site(s, project_root)) for s in call_sites))
    else:
        items.append(hr + f"{_ICONS['pin']} <strong>Call sites:</strong> package not imported in project source")
    return _callout("<strong>Investigation</strong>", items, "inv")


def _policy_callout(violations, purl="", manifest_id=""):
    # Diff mode: resolved policy checks re-materialize as ghost rows; a card whose policy
    # callout vanished entirely still gets a minimal table to carry them.
    policy_ghosts = _diff_ghost_policy_rows(manifest_id, purl,
                                            exclude={str(v[0]) for v in (violations or [])})
    if not violations:
        if not policy_ghosts:
            return ""
        title = (f'<span class="callout-title">{_ICONS["lock"]} Policy checks'
                 f' <span class="pol-count">&times;0</span></span>')
        thead = (f'<thead><tr class="pol-thead">'
                 f'<th colspan="3" class="pol-th-title">{title}</th>'
                 f'<th colspan="2" class="pol-th-status"></th>'
                 f'</tr></thead>')
        return (f'<div class="callout callout-policy">'
                f'<table class="policy-table">{thead}<tbody>{policy_ghosts}</tbody></table>'
                f'</div>')
    _status_badge = {
        "fail":    ("badge-fail", "FAIL"),
        "warning": ("badge-warn", "WARN"),
        "pass":    ("badge-pass", "PASS"),
    }
    # Filter bucket per row. Live violations (fail / warn) AND handled ones — risk-accepted OR
    # resolved-by-triage, each carrying an audit trail (statement/provenance ⓘ) — are shown by DEFAULT
    # (the "accepted" bucket): an audited decision is signal, not clutter. Only a genuinely-passing
    # check (never a violation) is the opt-in "pass" bucket.
    def _bucket(effective, acc_data, res_data):
        if acc_data or res_data:        return "accepted"
        return {"fail": "fail", "warning": "warn", "pass": "pass"}.get(effective, "fail")
    present: "dict[str,int]" = {}
    rows = ""
    for code, desc, count, ov_data, effective, acc_data, res_data in violations:
        _st = _bucket(effective, acc_data, res_data)
        present[_st] = present.get(_st, 0) + 1
        _diff_cls, _diff_chip = _diff_row_extra(manifest_id, purl, code)
        desc = desc or ""
        _tr = f'<tr class="pol-row{_diff_cls}" data-status="{_st}">'
        if acc_data:
            acceptance = acc_data.get("acceptance") or {}
            ov_json    = json.dumps({
                "mode":      "accepted",
                "statement": acceptance.get("statement", ""),
                "summary":   acc_data.get("summary", ""),
                "audit":     acceptance.get("audit") or {},
            })
            # Render user-accepted rows as PASS too (same cleared state as resolved-by-triage — one
            # label, not two), and mark them with a person icon so the *human decision* is still
            # distinguishable from an automated triage clearance. The ⓘ still carries the acceptance
            # statement + audit trail (who/when/why).
            acc_tag    = (f'<span class="pol-usermark" data-tip="Accepted by a user">{_ICONS["user"]}</span>'
                          f'<span class="safe-ov" data-override="{_esc(ov_json)}">{_ICONS["info"]}</span>')
            count_cell = f'{count} violation{"s" if count != 1 else ""}' if count else "—"
            rows += (
                _tr +
                f'<td><span class="policy-code">{_esc(code)}</span></td>'
                f'<td><span class="badge badge-pass">PASS</span></td>'
                f'<td style="color:var(--text)">{_esc(desc)}{_diff_chip}{acc_tag}</td>'
                f'<td>{count_cell}</td>'
                f'<td class="rl-cell">{_kebab("policy", purl, manifest_id, code, desc, effective, reverted="accept")}</td>'
                f'</tr>'
            )
        elif res_data:
            # Cleared by triage (not accepted): the triage overrode the scanner FAIL/WARN, so render a
            # green PASS badge + a provenance ⓘ ("Resolved by triage" + why) — never a stale FAIL.
            # No active violations remain -> count cell is "—".
            res_json = json.dumps({"mode": "resolved", "summary": res_data.get("summary", "")})
            res_tag  = f'<span class="safe-ov" data-override="{_esc(res_json)}">{_ICONS["info"]}</span>'
            rows += (
                _tr +
                f'<td><span class="policy-code">{_esc(code)}</span></td>'
                f'<td><span class="badge badge-pass">PASS</span></td>'
                f'<td style="color:var(--text)">{_esc(desc)}{_diff_chip}{res_tag}</td>'
                f'<td>&mdash;</td>'
                f'<td class="rl-cell">{_kebab("policy", purl, manifest_id, code, desc, effective)}</td>'
                f'</tr>'
            )
        else:
            ov_tag = (
                f'<span class="safe-ov" data-override="{_esc(json.dumps(ov_data))}">{_ICONS["info"]}</span>'
                if ov_data else ""
            )
            cls, lbl = _status_badge.get(effective, ("badge-fail", "FAIL"))
            count_cell = (
                f'{count} violation{"s" if count != 1 else ""}'
                if effective != "pass" else "—"
            )
            rows += (
                _tr +
                f'<td><span class="policy-code">{_esc(code)}</span></td>'
                f'<td><span class="badge {cls}">{lbl}</span></td>'
                f'<td style="color:var(--text)">{_esc(desc)}{_diff_chip}{ov_tag}</td>'
                f'<td>{count_cell}</td>'
                f'<td class="rl-cell">{_kebab("policy", purl, manifest_id, code, desc, effective, reverted=("suppress" if ov_data else ""))}</td>'
                f'</tr>'
            )

    # Status filter. Default = live violations (fail / warn); Pass/Accepted is opt-in so the full
    # auditable posture (incl. the CVE-related SQ31xxx checks) is available without cluttering the
    # default. Auto-reveal Pass/Accepted when it is the ONLY status present, so a fully-triaged/clean
    # package's block never silently vanishes. Only render a checkbox for a status that occurs here.
    # Default = live violations (fail / warn) + handled ones (accepted / resolved-by-triage, audit
    # trail = signal). Only genuine PASS is opt-in, so the full auditable posture is available without
    # cluttering the default. Auto-reveal Pass when it is the ONLY status present, so a fully-clean
    # package's block never silently vanishes. Only render a checkbox for a status that occurs here.
    _default_on = {"fail", "warn", "accepted"}
    only_pass   = "pass" in present and not (present.keys() & _default_on)
    _order      = [("fail", "Fail"), ("warn", "Warn"), ("accepted", "Accepted"), ("pass", "Pass")]
    boxes = ""
    for st, lbl in _order:
        if st not in present:
            continue
        on    = (st in _default_on) or (st == "pass" and only_pass)
        label = f"{lbl} <span class=\"pol-count\">(&times;{present[st]})</span>" if st in ("accepted", "pass") else lbl
        boxes += (f'<label class="pol-fl-item"><input type="checkbox" data-st="{st}"'
                  f'{" checked" if on else ""}> {label}</label>')
    # Offer the dropdown only when there is something to toggle (a Pass row to reveal, or more than one
    # status). A single-status block (e.g. all-pass, auto-revealed) needs no control.
    show_filter = len(present) > 1 or ("pass" in present and not only_pass)
    filt = (f'<details class="pol-filter"><summary class="pol-fl-btn">Status{_ICONS["chev"]}</summary>'
            f'<div class="pol-fl-menu">{boxes}</div></details>') if show_filter else ""
    total = sum(present.values())
    # Header row: the title on the left, the Status dropdown on the right SPANNING the violation-count
    # + kebab columns (colspan 2), so it sits in the callout header aligned with — and as wide as —
    # those two right-hand columns below it.
    title = (f'<span class="callout-title">{_ICONS["lock"]} Policy checks'
             f' <span class="pol-count">&times;{total}</span></span>')
    thead = (f'<thead><tr class="pol-thead">'
             f'<th colspan="3" class="pol-th-title">{title}</th>'
             f'<th colspan="2" class="pol-th-status">{filt}</th>'
             f'</tr></thead>')
    return (f'<div class="callout callout-policy">'
            f'<table class="policy-table">{thead}<tbody>{rows}{policy_ghosts}</tbody></table>'
            f'</div>')


def _vuln_chips(findings, cve_source_finding=None):
    counts = {"c": 0, "h": 0, "m": 0, "l": 0}
    labels = {"c": "C", "h": "H", "m": "M", "l": "L"}
    for f in findings:
        if f.get("type") != "vulnerability":
            continue
        # Shared active rule: drops FALSE_POSITIVE/NOT_CVE, TRIAGED, not-reachable, and (fixed
        # lens) accepted_risk/resolved — e.g. a candidate version where this CVE is fixed (FIXED).
        if not _cve_active(f, "fixed"):
            continue
        # For transitive host findings, defer to the source finding's acceptance state.
        if f.get("transitive_sources") and cve_source_finding:
            src_f = cve_source_finding.get(f.get("id"))
            if src_f and (src_f.get("remediation") or {}).get("status") == "accepted_risk":
                continue
        score = _effective_cvss(f)
        k     = cvss_cls(score)
        if k in counts:
            counts[k] += 1
    chips = "".join(
        f'<span class="vsev {k}">'
        f'<span class="vsev-tag">{labels[k]}</span>'
        f'<span class="vsev-count">{n}</span></span>'
        for k, n in counts.items() if n > 0
    )
    if not chips:
        return ""
    return (f'<div class="vuln-row">'
            f'<span class="vuln-row-label">Vulnerabilities</span>'
            f'{chips}</div>')


_SEV_LABEL = {"c": "CRITICAL", "h": "HIGH", "m": "MEDIUM", "l": "LOW"}

def _cvss_ver_str(vector, version):
    """Return display string like 'V3.1' from vector prefix or version field."""
    if vector and vector.startswith("CVSS:"):
        return "V" + vector.split("/")[0][5:]
    return f"V{version}" if version else "V3"


def _purl_name_version(purl):
    """Return (name, version) from a purl string, with the NAME percent-DECODED for display.
    purl percent-encodes component values (RFC 3986) -- an npm scope `@angular` is stored `%40angular`,
    and other chars can be encoded too -- so `unquote` (full percent-decode, not just %40) renders the
    canonical human name. This is a DISPLAY helper; the raw purl is what flows to rl-protect / data
    attributes everywhere else."""
    try:
        tail = purl.split("/", 1)[1]          # "ua-parser-js@0.7.29"
        name, ver = tail.rsplit("@", 1)
        ver = ver.split("?")[0].split("#")[0]  # strip PURL qualifiers and subpath
        return unquote(name), ver
    except Exception:
        return unquote(purl), ""


# ---------------------------------------------------------------------------
# Reachability evidence browser
# ---------------------------------------------------------------------------
# The plan records each CVE's reachability verdict (state/justification/detail)
# plus the call sites (file:line) in the user's source. The browser turns that
# into inspectable evidence: a verdict + a path strip showing where the chain
# reaches (or breaks), and the actual source snippet at each call site (read at
# report-generation time, confined to the project tree). _SOURCE_SNIPPETS gates
# the source read so a shareable export can omit user code (--no-source-snippets).
_SOURCE_SNIPPETS = True


def _within_root(path, root):
    try:
        Path(path).relative_to(root)
    except ValueError:
        return False
    return True


def _read_snippet(project_root, site, ctx=3):
    """Read +/-ctx lines around a 'file:line' call site, confined to project_root.
    Returns a list of (lineno, text, is_target) tuples, or None if unreadable."""
    if not project_root or not site or ":" not in str(site):
        return None
    path_part, _, line_part = str(site).rpartition(":")
    try:
        target = int(line_part)
        root = Path(project_root).resolve()
        fp = (root / path_part).resolve()
        if not _within_root(fp, root) or not fp.is_file():
            return None
        text = fp.read_text(encoding="utf-8", errors="replace")
        lines = [ln[:-1] if ln.endswith("\r") else ln for ln in text.split("\n")]
        if text.endswith("\n"):
            lines.pop()
    except (OSError, ValueError):
        return None
    if target < 1 or target > len(lines):
        return None
    lo, hi = max(1, target - ctx), min(len(lines), target + ctx)
    return [(n, lines[n - 1], n == target) for n in range(lo, hi + 1)]


def _rel_site(site, project_root):
    """Display form of a 'file:line' call site: the path made relative to project_root
    when it lives under it (the same normalisation Infected files get via _display_path),
    else returned unchanged. The ':line' suffix is preserved.

    Call sites are stored inconsistently — the triager records them relative
    ('index.js:3'), the investigator records them absolute
    ('C:\\proj\\index.js:3') — so the report normalises at render time. Safe because
    _read_snippet resolves either form against project_root."""
    if not project_root or not site:
        return site
    s = str(site)
    path_part, sep, line_part = s.rpartition(":")
    if not (sep and line_part.isdigit()):   # no ':line' suffix (bare path / drive-only) -> whole is path
        path_part, line_part = s, ""
    else:
        line_part = ":" + line_part
    pp = Path(path_part)
    if _within_root(pp, project_root):
        return pp.relative_to(project_root).as_posix() + line_part
    return s


def _read_line(project_root, file, lineno):
    """The single source line at file:lineno (confined to project_root), or None if unreadable."""
    if not (project_root and file and lineno):
        return None
    rows = _read_snippet(project_root, f"{file}:{lineno}", ctx=0)
    return rows[0][1] if rows else None


def _highlight_token(full_line, token):
    """Escape a source line and wrap the first occurrence of `token` (the tainted expression) in a
    highlight span. Both sides are escaped before matching, so the escaped token is a substring of
    the escaped line; falls back to the plain escaped line when the token isn't found verbatim."""
    esc_line = _esc(full_line)
    tok = _esc((token or "").strip())
    if tok and tok in esc_line:
        return esc_line.replace(tok, f'<mark class="reach-flow-hl">{tok}</mark>', 1)
    return esc_line


# Unique id per evidence block so its trigger(s) (View-evidence button + call-site chips) can find
# the inert <template> payload via document.getElementById -- decoupled from the DOM container, so the
# SAME modal works for reachability (CVE detail row) and malware (investigation callout).
_EVID_SEQ = 0


def _evid_id():
    global _EVID_SEQ
    _EVID_SEQ += 1
    return f"rlev-{_EVID_SEQ}"


def _evid_path(src_lbl, mid_lbl, end_lbl, c1_lbl, c2_lbl, broken=False, end_cls="reach-node-cve"):
    """Generic path strip: Your source -> package -> <end>, grounded in a panel with the
    relationship labels sitting ON the connector line. Shared by reachability and malware.
    `broken`: False = whole chain active; 1/True = first link (source->package) is the weak link;
    2 = package IS reached, second link (package->end) is the weak link; "patched" = component_fixed
    (dim source, break at end); "gated" = reached but trust-gated (amber gate, NOT broken); "pending"
    = undetermined/in-triage (neutral dashed, no claim); "unproven" = reached, soft dashed-amber end."""
    def node(txt, cls=""):
        # title carries the full text so a truncated (long) package name is still readable on hover
        return f'<span class="reach-node {cls}" title="{_esc(txt)}">{_esc(txt)}</span>'
    def conn(cls, label=""):
        # title carries the full label so an ellipsized (capped) label stays readable on hover
        lbl = (f'<span class="reach-conn-lbl" title="{_esc(label)}">{_esc(label)}</span>'
               if label else "")
        return f'<span class="reach-conn {cls}">{lbl}</span>'
    src, mid, end = node(src_lbl), node(mid_lbl, "reach-node-pkg"), node(end_lbl, end_cls)
    if broken == 2:
        # source reaches the package, but the package->end relationship is where it breaks
        return (f'<div class="reach-path reach-path-broken">{src}'
                f'{conn("active", c1_lbl)}{mid}{conn("broken", c2_lbl)}{end}</div>')
    if broken == "patched":
        # component_fixed: the host's import status is IRRELEVANT (the affected transitive dependency
        # simply resolves only at a patched version), so make no claim about source->package -- dim it
        # -- and break the package->end link because the vulnerable version isn't in the build.
        return (f'<div class="reach-path reach-path-broken">{src}'
                f'{conn("dim", c1_lbl)}{mid}{conn("broken", c2_lbl)}{end}</div>')
    if broken == "gated":
        # reached, but the input is trusted: the WHOLE chain is traversed (this agrees with the taint
        # flow embedded below), and the package->end link is a TRUST GATE (amber), not a break.
        return (f'<div class="reach-path reach-path-gated">{src}'
                f'{conn("active", c1_lbl)}{mid}{conn("gate", c2_lbl)}{end}</div>')
    if broken == "pending":
        # undetermined (in triage): a neutral dashed chain that claims nothing -- reachability has not
        # been established, so the graph must not light up green as if it had.
        return (f'<div class="reach-path reach-path-pending">{src}'
                f'{conn("pending", c1_lbl)}{mid}{conn("pending", c2_lbl)}{end}</div>')
    if broken == "unproven":
        # opengrep found no tainted flow, but taint is intraprocedural -> not proof. Reach the package
        # (active) and draw the package->end link as a soft dashed AMBER "unproven", not a hard break.
        return (f'<div class="reach-path reach-path-unproven">{src}'
                f'{conn("active", c1_lbl)}{mid}{conn("unproven", c2_lbl)}{end}</div>')
    if broken:
        return (f'<div class="reach-path reach-path-broken">{src}'
                f'{conn("broken", c1_lbl)}{mid}{conn("dim")}{end}</div>')
    return (f'<div class="reach-path reach-path-active">{src}'
            f'{conn("active", c1_lbl)}{mid}{conn("active", c2_lbl)}{end}</div>')


def _taint_flow_html(taint_path, project_root=None, include_source=True):
    """The opengrep dataflow, embedded as a collapsible block under the matched (sink) line. Renders
    the whole source-to-sink path as real code lines -- each the actual source line with the tainted
    token highlighted -- connected by downward flow arrows, so the untrusted value can be followed
    line by line into the call. Only SOURCE and SINK carry a role tag; the arrows themselves convey
    the intermediate hops. Falls back to the bare code fragment when the source line can't be read.
    Returns '' for fewer than 2 steps (nothing to trace)."""
    steps = [s for s in (taint_path or []) if isinstance(s, dict)]
    if len(steps) < 2:
        return ""
    role_lbl = {"source": "source", "sink": "sink"}   # intermediates: unlabelled; arrows show flow
    rows = []
    for i, s in enumerate(steps):
        role = s.get("role", "")
        lineno = s.get("line")
        label = s.get("label") or ""
        full = _read_line(project_root, s.get("file"), lineno) if include_source else None
        code_html = _highlight_token(full, label) if full is not None else _esc(label)
        if i:
            rows.append('<div class="reach-flow-arrow" aria-hidden="true"></div>')
        rows.append(f'<div class="reach-flow-step reach-flow-{_esc(role)}">'
                    f'<span class="reach-flow-role">{_esc(role_lbl.get(role, ""))}</span>'
                    f'<span class="reach-flow-gut">{_esc(str(lineno)) if lineno else ""}</span>'
                    f'<code class="reach-flow-code">{code_html}</code></div>')
    n = len(steps)
    return ('<div class="reach-flow" data-open="0">'
            '<button type="button" class="reach-flow-toggle" aria-expanded="false">'
            '<span class="reach-flow-caret"></span>'
            f'tainted input flows into this call &middot; {n} step{"s" if n != 1 else ""}</button>'
            f'<div class="reach-flow-body">{"".join(rows)}</div></div>')


def _evid_sites_html(sites, project_root, include_source, taint_path=None, fix_ctx=None):
    """The call-site browser: a section header + dropdown (when >1) and one card shown at a time.
    When `taint_path` is given, its dataflow origin is embedded on the card whose site matches the
    taint sink (or, if none matches, the first card). `fix_ctx` (set only for exploitable CVEs)
    carries the finding identity so each card can offer an AI code-hardening button."""
    # Normalise to project-relative for display; _read_snippet resolves either form (see _rel_site).
    sites = [_rel_site(s, project_root) for s in sites]
    n = len(sites)
    sink_site = ""
    if taint_path:
        sink = next((s for s in taint_path if isinstance(s, dict) and s.get("role") == "sink"), None)
        if sink:
            sink_site = _rel_site(f'{sink.get("file", "")}:{sink.get("line", "")}', project_root)
    flow_idx = sites.index(sink_site) if sink_site in sites else (0 if taint_path else -1)
    cards = "".join(_reach_card(s, project_root, include_source, i, hidden=(i != 0),
                                taint_path=(taint_path if i == flow_idx else None), fix_ctx=fix_ctx)
                    for i, s in enumerate(sites))
    if n > 1:
        opts = "".join(f'<option value="{i}">{_esc(s)}</option>' for i, s in enumerate(sites))
        bar = (f'<div class="reach-sites-bar"><div class="reach-sec-h">{n} call sites in your source</div>'
               f'<select class="reach-site-sel" aria-label="Pick a call site">{opts}</select></div>')
    else:
        bar = '<div class="reach-sec-h">1 call site in your source</div>'
    return bar + cards


def _evid_chips(call_sites, eid, project_root=None, inline=False):
    """Inline row chips for an evidence block: up to 3 clickable call sites + a "+N more" chip,
    all carrying the evidence id (data-evid) so a click opens the shared modal. Sites are shown
    project-relative (matching the modal cards) so the chip's data-site matches its card's."""
    call_sites = [_rel_site(s, project_root) for s in call_sites]
    parts = [f'<button type="button" class="cvd-site cvd-site-link" data-evid="{eid}" '
             f'data-site="{_esc(s)}">{_esc(s)}</button>' for s in call_sites[:3]]
    if len(call_sites) > 3:
        parts.append(f'<button type="button" class="cvd-site cvd-site-link cvd-site-more" '
                     f'data-evid="{eid}" data-site="">+{len(call_sites) - 3} more</button>')
    if inline:
        return f'<span class="cvd-sites cvd-sites-inline">{"".join(parts)}</span>'
    return f'<div class="cvd-sites">{"".join(parts)}</div>'


def _evid_button(eid, evid_html, title="Reachability evidence"):
    """The "View evidence" trigger + its inert <template> payload (looked up by id). `title` rides
    on the template so the modal header reflects the context (reachability vs malware)."""
    return (f'<button type="button" class="cvd-evid-btn" data-evid="{eid}">{_ICONS["pin"]}View evidence</button>'
            f'<template class="cvd-evid-data" id="{eid}" data-title="{_esc(title)}">{evid_html}</template>')


def _reach_card(site, project_root, include_source, idx=0, hidden=False, taint_path=None, fix_ctx=None):
    """One call-site card: a file:line header + the source snippet when available. The modal shows
    one card at a time (picked via the dropdown); non-selected cards carry the `hidden` attribute.
    When `taint_path` is given (this card is the taint sink), the dataflow origin is embedded as a
    collapsible row directly under the matched line -- anchored to the actual vulnerable call rather
    than shown as a separate abstract chain. When `fix_ctx` is given (exploitable CVE), the card
    offers an AI code-hardening button + an Original/Fixed toggle populated on demand."""
    flow_html = _taint_flow_html(taint_path, project_root, include_source) if taint_path else ""
    snip = _read_snippet(project_root, site) if include_source else None
    # AI-fix is only meaningful when we actually have the source to rewrite; online-only (needs the bridge).
    can_fix = bool(fix_ctx and snip)
    # The Original/Fixed toggle lives in the header (right, before the kebab), revealed once the AI
    # answer arrives. Same sliding-thumb pill as the report's Staleness/Security control (.age-seg).
    fix_tabs = (
        '<div class="reach-fix-toggle" hidden>'
        '<div class="age-seg" data-active="1" role="group" aria-label="Original / Fixed code">'
        '<span class="age-seg-thumb" aria-hidden="true"></span>'
        '<button type="button" class="age-seg-btn" data-fix-view="orig">Original</button>'
        '<button type="button" class="age-seg-btn active" data-fix-view="fixed">Fixed</button>'
        '</div></div>') if can_fix else ""
    # Actions live in a kebab at the end of the header: Copy path always; Fix with AI (online-only,
    # source present); Copy fixed code (revealed after a fix).
    fix_item = (f'<button type="button" class="reach-kebab-item reach-kfix" data-kact="fix">'
                f'{_ICONS["aistar"]}Fix with AI</button>') if can_fix else ""
    copyfix_item = (f'<button type="button" class="reach-kebab-item reach-kcopyfix" data-kact="copy-fix" hidden>'
                    f'{_ICONS["copy"]}Copy fixed code</button>') if can_fix else ""
    # Revealed once a fix exists: opens the call site's chat thread to iterate on it with feedback.
    regen_item = (f'<button type="button" class="reach-kebab-item reach-kregen" data-kact="regen" hidden>'
                  f'{_ICONS["aistar"]}Regenerate with AI</button>') if can_fix else ""
    apply_item = (f'<button type="button" class="reach-kebab-item reach-kapply" data-kact="apply" hidden>'
                  f'{_ICONS["accept"]}Apply fix</button>') if can_fix else ""
    kebab = (
        '<div class="reach-kebab-wrap">'
        f'<button type="button" class="reach-kebab" aria-label="Actions" title="Actions">{_ICONS["kebab"]}</button>'
        '<div class="reach-kebab-menu" hidden>'
        f'<button type="button" class="reach-kebab-item" data-kact="copy-path" data-copy="{_esc(site)}">{_ICONS["copy"]}Copy path</button>'
        f'{copyfix_item}{fix_item}{regen_item}{apply_item}</div></div>')
    head = (f'<div class="reach-card-head">{_ICONS["pin"]}'
            f'<span class="reach-card-loc">{_esc(site)}</span>'
            f'<div class="reach-head-right">{fix_tabs}{kebab}</div></div>')
    if not snip:
        # no baked source -> still surface the dataflow origin under a bare card
        body = '<div class="reach-nosrc">source not available at report-generation time</div>' + flow_html
    else:
        parts, injected = [], False
        for ln, text, is_t in snip:
            parts.append(
                f'<div class="reach-ln{" reach-ln-hit" if is_t else ""}">'
                f'<span class="reach-gut">{ln}</span>'
                f'<code class="reach-src">{_esc(text) or "&nbsp;"}</code></div>')
            if is_t and flow_html and not injected:   # embed the flow right under the matched line
                parts.append(flow_html)
                injected = True
        if flow_html and not injected:                 # no hit line detected -> append at the end
            parts.append(flow_html)
        body = f'<div class="reach-code reach-fix-orig">{"".join(parts)}</div>'
    # Below the header, before the code: the working spinner (status), then a collapsible AI-response
    # bar that holds the explanation (rendered Markdown) with a chevron to minimize it. The fixed
    # code lives in its own panel (the Fixed toggle view), separate from the explanation.
    fix_status = '<div class="reach-fix-status" hidden></div>' if can_fix else ""
    fix_note = (
        '<div class="reach-fix-note" hidden>'
        '<button type="button" class="reach-fix-note-toggle" aria-expanded="true">'
        f'{_ICONS["chev"]}<span class="reach-fix-note-lbl">AI response</span></button>'
        '<div class="reach-fix-note-body"><div class="reach-fix-expl"></div></div></div>') if can_fix else ""
    fix_panel = (
        '<div class="reach-fix-panel" hidden>'
        '<div class="reach-code reach-fix-fixed"></div></div>') if can_fix else ""
    hid = " hidden" if hidden else ""
    data = f' data-idx="{idx}" data-site="{_esc(site)}"'
    if fix_ctx:
        data += (f' data-cve="{_esc(fix_ctx.get("cve", ""))}" data-purl="{_esc(fix_ctx.get("purl", ""))}"'
                 f' data-manifest="{_esc(fix_ctx.get("manifest", ""))}" data-label="{_esc(fix_ctx.get("label", ""))}"')
    return f'<div class="reach-card"{data}{hid}>{head}{fix_status}{fix_note}{body}{fix_panel}</div>'


def _reach_path_html(state, pkg_name, ver, cve_id, justification=""):
    """Reachability path strip: Your source -> package -> CVE, with the weak link highlighted.
    Exploitable lights the whole chain; not_affected shows *where and why* it breaks, keyed off the
    justification (the package is only truly "not imported" for component_not_present — the other
    not_affected reasons mean it IS imported and the break is downstream)."""
    mid = f"{pkg_name} {ver}".strip()
    cve = cve_id or "CVE"
    if state == "exploitable":
        return _evid_path("Your source", mid, cve, "reachable", "affected by")
    # Undetermined (in_triage / any non-verdict state): reachability has NOT been established, so the
    # graph must not light up green as if it had -- a neutral "not yet analysed" dashed chain.
    if state != "not_affected":
        return _evid_path("Your source", mid, cve, "not analysed", "", broken="pending")
    # component absent -> the source->package link itself is broken ("not imported").
    if justification == "component_not_present":
        return _evid_path("Your source", mid, cve, "not imported", "", broken=True)
    # component_fixed is the odd one out: it does NOT assert the package is imported. The affected
    # transitive dependency resolves only at a patched version, so the vulnerability is out of the
    # build regardless of whether the host is reached -- dim source->package (no claim) and break at
    # the CVE. (Claiming "imported" here contradicted the "no call sites" body on unimported hosts.)
    if justification == "vulnerable_code_not_present":
        return _evid_path("Your source", mid, cve, "", "patched", broken="patched")
    # Reached, but the input is operator/config-controlled per the threat model: the taint DOES flow to
    # the sink (the embedded flow shows it), so the chain is REACHED with a trust GATE -- NOT a broken
    # link, which would contradict that flow. (This is the fix for "says not reachable, graph implies
    # otherwise": the code is reachable; it just isn't adversary-controllable.)
    if justification == "vulnerable_code_cannot_be_controlled_by_adversary":
        return _evid_path("Your source", mid, cve, "imported", "input trusted", broken="gated")
    # opengrep found no tainted flow -- but taint is intraprocedural, so "no hit" is UNPROVEN, not
    # proof. Draw a soft dashed-amber "unproven" link, matching the card's WARN residual (not a hard,
    # definitive break the way a graph-backed not-reachable reason gets).
    if justification == "no_tainted_dataflow_to_sink":
        return _evid_path("Your source", mid, cve, "imported", "unproven", broken="unproven")
    # Every other not_affected reason means the package IS imported (source->package active) and the
    # break at the package->CVE link is graph/evidence-backed. Keep the label short -- it sits on the
    # connector between the package and the CVE node.
    c2 = {
        "vulnerable_code_not_in_execute_path": "code not called",
        "inline_mitigations_already_exist": "sanitized",
    }.get(justification, "not reachable")
    return _evid_path("Your source", mid, cve, "imported", c2, broken=2)


def _reach_empty_html(state, justification=""):
    """Empty-state body when a finding has no recorded call sites — worded to match the verdict.
    Only a *not-reachable* verdict may claim 'the absence is the evidence'; an *exploitable* finding
    with no call sites is reachable at the import/usage level (no single vulnerable call site was
    pinned), so it must NOT render the not-reachable text (that contradicts the EXPLOITABLE pill)."""
    if state == "not_affected" and justification == "vulnerable_code_not_present":
        # component_fixed: the evidence is NOT "we found no reference in your source" (that story
        # contradicts an imported host and is the wrong reason anyway) — it's that the affected
        # component resolves only at a patched version, so no vulnerable code is in the build.
        head = "Vulnerable version not in the build"
        body = ("The affected component resolves in this project's dependency graph only at a patched "
                "version (see the detail above), so the vulnerable code is not present in the build. "
                "This holds whether or not your source reaches this package &mdash; there is simply no "
                "vulnerable version to exploit.")
    elif state == "not_affected":
        head = "No call sites"
        body = ("We searched your source tree and found no reference reaching this package. "
                "With nothing calling into it, the vulnerability has no attack surface in this "
                "project &mdash; the absence is the evidence.")
    elif state == "exploitable":
        head = "No specific call site"
        body = ("This package is reached from your source, but no single vulnerable call site was "
                "pinpointed &mdash; reachability was established at the import/usage level "
                "(see the justification above), so there is no guarded call site to exclude.")
    else:
        head = "No call sites"
        body = "No call sites have been recorded for this finding yet."
    return (f'<div class="reach-empty"><div class="reach-sec-h">{head}</div>'
            f'<p>{body}</p></div>')


def _reach_evidence_html(f, purl, project_root, include_source, manifest_id=""):
    """Full inner HTML for the reachability evidence modal, or '' when there's no verdict."""
    reach = (f.get("assessment") or {}).get("reachability") or {}
    state = reach.get("state", "")
    if not state:
        return ""
    cve_id = f.get("id") or ""
    pkg_name, ver = _purl_name_version(purl)
    detail, just = reach.get("detail", ""), reach.get("justification", "")
    sites = reach.get("call_sites") or []
    exploitable = state == "exploitable"
    # The pill must agree with the graph. Two not_affected reasons are NOT plain "not reachable":
    # trusted-input IS reached (only the input trust differs) and no-tainted-flow is UNPROVEN (opengrep
    # taint is intraprocedural, so a no-hit is not proof) -- name them honestly instead of NOT REACHABLE.
    if exploitable:
        pill_cls, pill_lbl = "bad", "EXPLOITABLE"
    elif state == "not_affected" and just == "vulnerable_code_cannot_be_controlled_by_adversary":
        pill_cls, pill_lbl = "ok", "NOT EXPLOITABLE"
    elif state == "not_affected" and just == "no_tainted_dataflow_to_sink":
        pill_cls, pill_lbl = "warn", "UNPROVEN"
    elif state == "not_affected":
        pill_cls, pill_lbl = "ok", "NOT REACHABLE"
    else:
        pill_cls, pill_lbl = "ok", state.replace("_", " ").upper()
    meta = f'<span class="reach-just">justification: {_esc(just)}</span>' if just else ""
    conf_badge = ('<span class="reach-conf-badge" title="Confirmed by opengrep taint analysis">'
                  'TAINT-CONFIRMED</span>') if reach.get("confidence") == "taint_confirmed" else ""
    head = (f'<div class="reach-vhead"><span class="reach-pill {pill_cls}">{pill_lbl}</span>{conf_badge}'
            f'<span class="reach-vsub">{_esc(cve_id)} &middot; {_esc(pkg_name)} {_esc(ver)}</span>{meta}</div>')
    detail_html = f'<div class="reach-detail">{_esc(detail)}</div>' if detail else ""
    taint_path = reach.get("taint_path") or []
    has_flow = any(isinstance(s, dict) and s.get("role") != "sink" for s in taint_path)
    # The reachability graph (Your source -> package -> CVE) is the high-level picture and is always
    # shown. When a taint trace exists it is ALSO embedded on the sink line's snippet below -- the
    # graph answers "is it reachable?", the embedded flow answers "how does tainted input get there?".
    path_html = _reach_path_html(state, pkg_name, ver, cve_id, just)
    # Offer AI code-hardening only on an exploitable finding (there's a real weakness to rewrite) —
    # not on not_affected/malware. The context lets the button build a `codefix` action per call site.
    fix_ctx = ({"cve": cve_id, "purl": purl, "manifest": manifest_id, "label": f.get("label", "")}
               if exploitable else None)
    if sites:
        body = _evid_sites_html(sites, project_root, include_source,
                                taint_path if has_flow else None, fix_ctx=fix_ctx)
    else:
        body = _reach_empty_html(state, just)
    return head + detail_html + path_html + body


def _inv_evidence_html(purl, label, inv, project_root, include_source):
    """Full inner HTML for the MALWARE evidence modal: a MALICIOUS verdict, the Your-source ->
    package -> malicious-code path, and the call-site browser. '' when no call sites. (Indicator
    chips are intentionally omitted -- they live on the Investigation card; repeating the red chips
    here clashed with the reachability look.)"""
    sites = inv.get("call_sites") or []
    if not sites:
        return ""
    pkg_name, ver = _purl_name_version(purl)
    head = (f'<div class="reach-vhead"><span class="reach-pill bad">MALICIOUS</span>'
            f'<span class="reach-vsub">{_esc(pkg_name)} {_esc(ver)}</span></div>')
    detail_html = f'<div class="reach-detail">{_esc(label)}</div>' if label else ""
    path_html = _evid_path("Your source", f"{pkg_name} {ver}".strip(), "malicious code",
                           "invokes", "executes", end_cls="reach-node-mal")
    return head + detail_html + path_html + _evid_sites_html(sites, project_root, include_source)


def _affected_components(f):
    affects = (f.get("assessment") or {}).get("affects") or []
    return [p for p in affects if isinstance(p, str) and p.startswith("pkg:")]


def _affected_label(purl):
    name, version = _purl_name_version(purl)
    return f"{name} {version}".strip()


def _affected_link(purl, linked_short):
    code = _code(_affected_label(purl))
    return _a(f"#{purl_to_anchor(purl)}", code) if short_purl(purl) in linked_short else code


_CVSS_LEVEL_PLAIN = {"H": "high", "L": "low", "N": "none"}
_CVSS_NEED_PLAIN = {"X": "not set", "L": "low", "M": "medium", "H": "high"}
_CVSS_AV_PLAIN = ("Attack from", {"N": "the network", "A": "a nearby network", "L": "the same machine", "P": "physical access"})
_CVSS_PR_PLAIN = ("Account needed", {"N": "none", "L": "a user account", "H": "an admin account"})
_CVSS_V3_PLAIN = {
    "AV": _CVSS_AV_PLAIN,
    "AC": ("Difficulty", {"L": "low", "H": "high"}),
    "PR": _CVSS_PR_PLAIN,
    "UI": ("User must act", {"N": "no", "R": "yes"}),
    "S": ("Reaches beyond", {"U": "no", "C": "yes"}),
    "C": ("Data exposed", _CVSS_LEVEL_PLAIN),
    "I": ("Data changed", _CVSS_LEVEL_PLAIN),
    "A": ("Service down", _CVSS_LEVEL_PLAIN),
    "E": ("Exploit maturity", {"X": "not set", "U": "unproven", "P": "proof of concept", "F": "working exploit", "H": "widespread"}),
    "RL": ("Fix available", {"X": "not set", "O": "official fix", "T": "temporary fix", "W": "workaround", "U": "none"}),
    "RC": ("Report confidence", {"X": "not set", "U": "unknown", "R": "reasonable", "C": "confirmed"}),
    "CR": ("Data sensitivity", _CVSS_NEED_PLAIN),
    "IR": ("Data integrity", _CVSS_NEED_PLAIN),
    "AR": ("Uptime importance", _CVSS_NEED_PLAIN),
}
_CVSS_V2_IMPACT_PLAIN = {"N": "none", "P": "partial", "C": "complete"}
_CVSS_V2_PLAIN = {
    "AV": _CVSS_AV_PLAIN,
    "AC": ("Difficulty", {"L": "low", "M": "medium", "H": "high"}),
    "Au": ("Logins needed", {"N": "none", "S": "one", "M": "more than one"}),
    "C": ("Data exposed", _CVSS_V2_IMPACT_PLAIN),
    "I": ("Data changed", _CVSS_V2_IMPACT_PLAIN),
    "A": ("Service down", _CVSS_V2_IMPACT_PLAIN),
}
_CVSS_V4_PLAIN = {
    "AV": _CVSS_AV_PLAIN,
    "AC": ("Difficulty", {"L": "low", "H": "high"}),
    "AT": ("Preconditions", {"N": "none", "P": "present"}),
    "PR": _CVSS_PR_PLAIN,
    "UI": ("User must act", {"N": "no", "P": "passively", "A": "actively"}),
    "VC": ("Data exposed", _CVSS_LEVEL_PLAIN),
    "VI": ("Data changed", _CVSS_LEVEL_PLAIN),
    "VA": ("Service down", _CVSS_LEVEL_PLAIN),
    "SC": ("Other data exposed", _CVSS_LEVEL_PLAIN),
    "SI": ("Other data changed", _CVSS_LEVEL_PLAIN),
    "SA": ("Other services down", _CVSS_LEVEL_PLAIN),
}
_CVSS_PLAIN = {"2": _CVSS_V2_PLAIN, "3.0": _CVSS_V3_PLAIN, "3.1": _CVSS_V3_PLAIN, "4.0": _CVSS_V4_PLAIN}
_ACTOR_PLAIN_REASON = {
    "anonymous_web": "Anyone on the web can reach it without signing in.",
    "authenticated_web": "Only a signed-in user can reach it.",
    "admin_web": "Only an admin can reach it.",
    "operator_cli": "Only a local user can run it.",
}


def env_cvss(vector, reach, triage):
    """The finding's CVSS environmental re-score (cvss_calc.environmental), recomputed from the
    current vector, reachability and threat model on every render so it can't go stale."""
    if cvss_calc is None:
        return None
    return cvss_calc.environmental(vector, reach, (triage or {}).get("env_metrics") or [], _THREAT_MODEL)


def _cvss_source(f):
    return (f.get("assessment") or {}).get("cvss") or {}


def _cvss_rescore(f):
    source = _cvss_source(f)
    if source.get("vector_mismatch"):
        return None
    reach = (f.get("assessment") or {}).get("reachability") or {}
    env = env_cvss(source.get("vector") or "", reach, f.get("triage"))
    shown = source.get("score")
    if not env or shown is None:
        return env
    if abs(shown - env["base_score"]) > 0.1 or env["score"] == shown:
        return None
    return env


def _effective_cvss(f):
    env = _cvss_rescore(f)
    if env:
        return env["score"]
    return _cvss_source(f).get("score")


def _cvss_vector_rows(vector):
    parsed = cvss_calc.parse_vector(vector) if cvss_calc else None
    if not parsed:
        return []
    plain = _CVSS_PLAIN.get(parsed["version"], {})
    metrics = parsed["metrics"]
    rows = []
    for code in metrics:
        if code.startswith("M") and code[1:] in metrics:
            continue
        shown = f"M{code}" if metrics.get(f"M{code}", "X") != "X" else code
        if code in plain:
            label, values = plain[code]
            rows.append([f"{shown}:{metrics[shown]}", label, values.get(metrics[shown], metrics[shown])])
    return rows


def _cvss_adjusted_icon(f, env):
    plain = _CVSS_PLAIN.get(env["version"], {})
    actor = ((f.get("assessment") or {}).get("reachability") or {}).get("entry_actor")
    rows = []
    for m in env["metrics"]:
        label, values = plain[cvss_calc.ENV_METRICS[m["metric"]] or m["metric"]]
        why = _ACTOR_PLAIN_REASON.get(actor, "") if m["source"] == "caller_trace" else m["reason"]
        rows.append({"label": label, "from": values.get(m["from"], m["from"]),
                     "to": values.get(m["to"], m["to"]), "why": why})
    raw = _cvss_source(f).get("score")
    shown = env["base_score"] if raw is None else raw
    data = {"mode": "adjusted", "from": f"{shown:.1f}", "to": f"{env['score']:.1f}",
            "rows": rows, "unproven": env["confidence"] == "heuristic"}
    return f'<span class="safe-ov" data-override="{_esc(json.dumps(data))}">{_ICONS["info"]}</span>'


def _remediation_lead(pkg_name, fix, affected):
    if fix:
        target = f"{_esc(pkg_name)} " if pkg_name else ""
        lead = f'Upgrade {target}to <span class="cvd-ver-box cvd-ver-fix">{_esc(fix)}</span>'
        if affected:
            lead += f'<span class="cvd-ver-range">&middot; affected versions {_esc(affected)}</span>'
        return lead
    if affected:
        return f'<span class="cvd-ver-range" style="margin-left:0">affected versions {_esc(affected)}</span>'
    return ""


def _cve_detail_row(f, purl, manifest_id, cls, score, project_root, intro="", score_from="assessment"):
    """One CVE detail row (the two-panel expansion) for the summary row above it.
    Extracted verbatim from the _cve_table loop so the diff's resolved GHOST rows can
    expand the SAME anatomy from the baseline capture's finding dict; `intro` is the
    ghost's provenance sentence, rendered as a leading labeled "Resolved" row in the
    detail's own label/body grammar - empty for live rows, so the live output is
    byte-identical to the pre-extraction form."""
    triage = f.get("triage") or {}
    cvss_d = (f.get("assessment") or {}).get("cvss") or {}
    t_cvss = triage.get("cvss") or {}
    reach  = ((f.get("assessment") or {}).get("reachability") or {})
    rem    = f.get("remediation") or {}
    # The vector must describe the score shown beside it: a live row shows the SCAN's score
    # (score_from="assessment"), a diff ghost row the lookup's (score_from="triage"). The other
    # source is only a fallback when the matching one carries no vector.
    first, second = (cvss_d, t_cvss) if score_from == "assessment" else (t_cvss, cvss_d)
    vector = first.get("vector") or second.get("vector") or ""
    pkg_name, installed_ver = _purl_name_version(purl)
    fix    = triage.get("fix_version_revised") or triage.get("fix_version")
    env = _cvss_rescore(f) if score_from == "assessment" else None
    adjusted_icon = ""
    if env:
        adjusted_icon = _cvss_adjusted_icon(f, env)
        score, cls, vector = env["score"], cvss_cls(env["score"]), env["env_vector"]

    # Left panel: CVSS score
    score_disp = f"{score:.1f}" if score is not None else "—"
    ver_label  = f"{_cvss_ver_str(first.get('vector'), first.get('version') or cvss_d.get('version'))} · {_SEV_LABEL.get(cls, cls)}"
    label_html = _esc(ver_label)
    if vector:
        label_html = (f'<span class="cvd-vec" data-vector="{_esc(vector)}" '
                      f'data-vrows="{_esc(json.dumps(_cvss_vector_rows(vector)))}">{label_html}</span>')
    left_html = (
        f'<div class="cvd-left" style="border-right-color:var(--sev-{cls}-bar)">'
        f'<div class="cvd-score-big">'
        f'<span class="cvd-score-num" style="color:var(--sev-{cls}-text)">{score_disp}</span>'
        f'<span class="cvd-score-denom">&thinsp;/ 10</span>{adjusted_icon}'
        f'</div>'
        f'<div class="cvd-score-label">{label_html}</div>'
        f'</div>'
    )

    # Right panel rows
    right_rows = ""

    components = _affected_components(f)
    if components:
        right_rows += (f'<div class="cvd-row">'
                       f'<div class="cvd-row-label">Affects</div>'
                       f'<div class="cvd-row-body">{", ".join(_code(_affected_label(p)) for p in components)}</div></div>')

    # REACHABILITY row
    reach_state = reach.get("state", "")
    if reach_state:
        dot_cls   = "bad" if reach_state == "exploitable" else "ok"
        state_cls = "bad" if reach_state == "exploitable" else "ok"
        sites     = reach.get("call_sites") or []
        reach_body = (
            f'<span class="cvd-reach-dot {dot_cls}"></span>'
            f'<span class="cvd-reach-state {state_cls}">{_esc(reach_state.replace("_"," ").title())}</span>'
        )
        # Evidence browser: the trigger sits right after the verdict it explains; the modal
        # payload rides in an inert <template> found by id (data-evid). Chips share the same id.
        evid = _reach_evidence_html(f, purl, project_root, _SOURCE_SNIPPETS, manifest_id)
        eid = _evid_id() if evid else ""
        if evid:
            reach_body += _evid_button(eid, evid)
        if sites:
            # call sites: clickable chips (3 + "+N more") that open the modal focused on a site
            # when we built evidence; otherwise plain non-clickable spans.
            if evid:
                reach_body += _evid_chips(sites, eid, project_root, inline=True)
            else:
                reach_body += ('<span class="cvd-sites cvd-sites-inline">'
                               + "".join(f'<span class="cvd-site">{_esc(_rel_site(s, project_root))}</span>' for s in sites)
                               + '</span>')
        right_rows += (f'<div class="cvd-row">'
                       f'<div class="cvd-row-label">Reachability</div>'
                       f'<div class="cvd-row-body">{reach_body}</div></div>')

    # ASSESSMENT row
    notes = triage.get("notes", "")
    if notes and triage.get("verdict") != "NOT_CVE":
        right_rows += (f'<div class="cvd-row">'
                       f'<div class="cvd-row-label">Assessment</div>'
                       f'<div class="cvd-row-body">'
                       f'<div class="cvd-assessment" style="border-left-color:var(--sev-{cls}-bar)">{_esc(notes)}</div>'
                       f'</div></div>')

    # Investigation callout (rare for CVEs, included for completeness)
    inv_block = _investigation_callout(f, project_root, purl, f.get("label", ""))
    if inv_block:
        right_rows += (f'<div class="cvd-row">'
                       f'<div class="cvd-row-label">Investigation</div>'
                       f'<div class="cvd-row-body">{inv_block}</div></div>')

    # Bottom bar (image #5 style: status badge + summary + view advisory)
    rem_status = rem.get("status")
    summary    = rem.get("summary") or rem.get("notes", "")
    if rem.get("blocker"):
        summary = f"Blocked: {rem['blocker']}"
    if rem_status == "resolved":
        badge_cls, badge_lbl = "resolved", "Fixed"
        if not summary and rem.get("new_version"):
            summary = f"Upgraded to {rem['new_version']}."
    elif rem_status == "blocked":
        badge_cls, badge_lbl = "blocked", "Blocked"
    elif rem_status == "accepted_risk":
        badge_cls, badge_lbl = "accepted", "Accepted Risk"
    elif _develop_only_deferral(rem):
        badge_cls, badge_lbl = "deferred", "Deferred"
    else:
        badge_cls, badge_lbl = "pending", "Pending"
    lead = ""
    if badge_cls not in ("resolved", "accepted"):
        upgrade_name = "" if _affected_components(f) else pkg_name
        lead = _remediation_lead(upgrade_name, fix, triage.get("affected_range", ""))
    under = _esc(summary) if lead else ""
    first_line = lead or _esc(summary)
    rem_inner = f'<span class="cvd-status {badge_cls}">{_esc(badge_lbl)}</span>'
    if first_line:
        rem_inner += f'<span class="cvd-rem-line">{first_line}</span>'
    if under:
        rem_inner += f'<div style="margin-top:4px">{under}</div>'
    acceptance = rem.get("acceptance") or {}
    if acceptance:
        acc_stmt  = acceptance.get("statement", "")
        acc_audit = acceptance.get("audit") or {}
        acc_author = acc_audit.get("author", "")
        acc_reason = acc_audit.get("reason", "")
        acc_ts     = acc_audit.get("timestamp", "")
        acc_date   = _fmt_ts(acc_ts) if acc_ts else ""
        if acc_stmt:
            rem_inner += (
                f'<div class="cvd-acceptance">'
                f'<div class="cvd-acceptance-stmt">{_esc(acc_stmt)}</div>'
            )
            meta_parts = []
            if acc_author: meta_parts.append(_esc(acc_author))
            if acc_date:   meta_parts.append(_esc(acc_date))
            if acc_reason: meta_parts.append(_esc(acc_reason))
            if meta_parts:
                rem_inner += f'<div class="cvd-acceptance-meta">{" · ".join(meta_parts)}</div>'
            rem_inner += '</div>'
    bottom_html = (
        f'<div class="cvd-row">'
        f'<div class="cvd-row-label">Remediation</div>'
        f'<div class="cvd-row-body">'
        f'<div class="cvd-remediation {badge_cls}">{rem_inner}</div>'
        f'</div></div>'
    )

    intro_html = (
        '<div class="cvd-row"><div class="cvd-row-label">Resolved</div>'
        f'<div class="cvd-row-body rl-diff-ghostnote">{intro}</div></div>'
    ) if intro else ""
    right_html = f'<div class="cvd-right">{intro_html}{right_rows}{bottom_html}</div>'
    dtl_html   = f'<div class="cve-detail-v2">{left_html}{right_html}</div>'

    return (
        f'<tr class="sev-{cls} cve-detail-row" hidden>'
        f'<td class="sev-bar"></td>'
        f'<td colspan="7" class="cve-detail-cell">'
        f'{dtl_html}'
        f'</td></tr>'
    )


def _cve_table(findings, purl, manifest_id="", project_root=None, linked_purls=None,
               cve_source_finding=None, disabled_checks=False):
    chk_dis = " disabled" if disabled_checks else ""   # read-only preview (alternate version) -> show but disable
    linked_short = {short_purl(p) for p in (linked_purls or set())}
    rows_data = []
    for f in findings:
        if f.get("type") != "vulnerability":
            continue
        if (f.get("triage") or {}).get("verdict") == "FALSE_POSITIVE":
            continue
        if "TRIAGED" in ((f.get("assessment") or {}).get("exploit") or []):
            continue
        sigs  = _signals((f.get("assessment") or {}).get("exploit") or [])
        rows_data.append((_effective_cvss(f), f, sigs))
    rows_data.sort(key=lambda x: -(x[0] or 0))
    # Diff mode: resolved findings re-materialize inside their owning card's table -- when the
    # card no longer renders a CVE table at all, a minimal one is synthesized to carry them.
    ghost_rows = _diff_ghost_cve_rows(manifest_id, purl)
    if not rows_data and not ghost_rows:
        return ""

    tbody_html = ""
    for score, f, sigs in rows_data:
        cls      = cvss_cls(score)
        risk     = _effective_risk(f)
        rcls     = _rtag_cls(risk)
        score_str = f"{score:.2f}" if score is not None else "—"
        env      = _cvss_rescore(f)
        score_td = f'<td><span class="cvss cvss-{cls}">{score_str}</span></td>'
        if env:
            score_td = (f'<td style="white-space:nowrap"><span class="cvss cvss-{cls}">{score_str}</span>'
                        f'{_cvss_adjusted_icon(f, env)}</td>')
        anchor_id = _finding_anchor(purl, f["id"], manifest_id)
        sig_html  = "".join(f'<span class="stag">{_ICONS[ic]} {_esc(t)}</span>' for ic, t in sigs)
        # a risk-acceptance overlay we applied -> offer "Revert changes" (clears the plan stamp)
        cve_rev = "accept" if (f.get("remediation") or {}).get("status") == "accepted_risk" else ""

        # If the CVE is transitive and the source package has its own card,
        # render a compact reference row instead of the full row + detail panel.
        sources = f.get("transitive_sources") or []
        linked_sources = [s for s in sources if short_purl(s) in linked_short]
        if linked_sources:
            src_purl   = linked_sources[0]
            src_anchor = _pkg_anchor(src_purl, manifest_id)
            src_name   = short_purl(src_purl)
            src_f      = (cve_source_finding or {}).get(f["id"])
            via_risk   = _effective_risk(src_f) if src_f else risk
            via_rcls   = _rtag_cls(via_risk)
            tbody_html += (
                f'<tr class="sev-{cls} cve-row-via">'
                f'<td class="sev-bar"></td>'
                f'<td class="rl-check"></td>'
                f'<td class="cve-id"><a id="{_esc(anchor_id)}">{_esc(f["id"])}</a></td>'
                f'{score_td}'
                f'<td><span class="rtag rtag-{via_rcls}">{_esc(via_risk)}</span></td>'
                f'<td class="cve-summary cve-via-summary">'
                f'via <a href="#{_esc(src_anchor)}" class="cve-via-link">{_esc(src_name)}</a>'
                f'</td>'
                f'<td class="cve-signals"></td>'
                f'<td class="rl-cell">{_kebab("cve", purl, manifest_id, f["id"], f.get("label", ""), reverted=cve_rev)}</td>'
                f'</tr>'
            )
            continue

        # Summary row (diff mode annotates in place: New / Retriaged chip after the summary
        # text, the retriaged row's CVSS quieted via the tr class -- owned voices only).
        diff_cls, diff_chip = _diff_row_extra(manifest_id, purl, f["id"])
        components = _affected_components(f)
        affects_html = (
            ' <span class="cve-affects">&middot; affects '
            f'{", ".join(_affected_link(p, linked_short) for p in components)}</span>'
        ) if components else ""
        tbody_html += (
            f'<tr class="sev-{cls} cve-row{diff_cls}">'
            f'<td class="sev-bar"></td>'
            f'<td class="rl-check">' + (
                f'<input type="checkbox" class="rl-cve-check"{chk_dis} '
                f'onclick="event.stopPropagation()" data-rl-target="{_esc(f["id"])}" '
                f'data-rl-purl="{_esc(purl)}" data-rl-manifest="{_esc(manifest_id)}" '
                f'data-rl-label="{_esc(f.get("label",""))}">' if _INTERACTIVE else '') + '</td>'
            f'<td class="cve-id"><span class="cve-toggle">{_ICONS["chev"]}</span>'
            f' <a id="{_esc(anchor_id)}">{_esc(f["id"])}</a></td>'
            f'{score_td}'
            f'<td><span class="rtag rtag-{rcls}">{_esc(risk)}</span></td>'
            f'<td class="cve-summary">{_esc(f.get("label",""))}{affects_html}{diff_chip}</td>'
            f'<td class="cve-signals"><div>{sig_html}</div></td>'
            f'<td class="rl-cell">{_kebab("cve", purl, manifest_id, f["id"], f.get("label", ""), reverted=cve_rev)}</td>'
            f'</tr>'
        )

        # Detail row — two-panel layout (extracted to _cve_detail_row so the diff's
        # resolved ghost rows can expand the same anatomy from the baseline capture).
        tbody_html += _cve_detail_row(f, purl, manifest_id, cls, score, project_root)

    bulk_actions = (("accept", "Accept risk"), ("triage", "Triage issue"),
                    ("fix", "Fix with AI"), ("ask", "Ask an AI"))
    # Bulk toolbar lives as a second thead row so it sits directly below the
    # column header and stays out of tbody row sorting. Hidden until selection.
    # Interactive-only: the card-only build omits it (nothing drives bulk selection).
    bulk_row = (
        '<tr class="rl-bulk-row" hidden><td colspan="8">'
        '<div class="rl-bulk">'
        '<span class="rl-bulk-count">0 selected</span>'
        '<div class="rl-bulk-actions">'
        + "".join(
            f'<button type="button" class="rl-bulk-btn" data-rl-bulk="{a}">{lbl}</button>'
            for a, lbl in bulk_actions
        )
        + '</div>'
        '<button type="button" class="rl-bulk-clear" data-rl-bulk="clear">Clear</button>'
        '</div></td></tr>'
    ) if _INTERACTIVE else ""
    select_all = (
        f'<input type="checkbox" class="rl-cve-all"{chk_dis} '
        f'aria-label="Select all" title="Select all CVEs">' if _INTERACTIVE else "")
    return (
        f'<div class="rl-cve-block">'
        f'<table class="cve-table">'
        f'<thead>'
        f'<tr>'
        f'<th></th><th class="rl-check">{select_all}</th>'
        f'<th>CVE / GHSA</th><th>CVSS</th>'
        f'<th>Risk</th><th>Summary</th><th>Signals</th><th></th>'
        f'</tr>'
        f'{bulk_row}'
        f'</thead>'
        f'<tbody>{tbody_html}{ghost_rows}</tbody></table>'
        f'</div>'
    )


_ROLE_LABEL = {"patch": "Patch", "minor": "Minor", "latest": "Latest", "added": "Added", "other": "Other"}


_OUTDATED_DAYS = 730   # no new release in 2 years -> "outdated"
_MAX_ADDED_VERSIONS = 5   # cap on user-added versions per package switcher


def _ver_tuple(v):
    """Leading numeric (major, minor, patch) of a version string; missing parts are 0."""
    nums = [int(x) for x in re.findall(r"\d+", v or "")[:3]]
    nums += [0] * (3 - len(nums))
    return (nums[0], nums[1], nums[2])


def _version_op_risk(version, published, base_op, ecosystem=""):
    """Per-version "behind latest" status for the version switcher's right-side pill. Reuses the
    package's latest / latest_published (from base_op) and recomputes behind/major/minor/patch + days
    for `version`, returning an op_risk-shaped dict that `_op_risk_html` can render. So picking a
    version in the dropdown updates the pill (e.g. the latest version reads 'Up to date')."""
    base_op = base_op or {}
    latest = base_op.get("latest")
    if not latest:
        return {}
    latest_pub = base_op.get("latest_published")
    cm, lm = _ver_tuple(version), _ver_tuple(latest)
    behind = _version_newer_than(latest, version, ecosystem)
    out = {"latest": latest, "latest_published": latest_pub, "behind": behind,
           "major_behind": max(0, lm[0] - cm[0]),
           "minor_behind": max(0, lm[1] - cm[1]) if lm[0] == cm[0] else None,
           "patch_behind": max(0, lm[2] - cm[2]) if lm[0] == cm[0] and lm[1] == cm[1] else None,
           "days_behind": None}
    cdt, ldt = _parse_iso(published), _parse_iso(latest_pub)
    if cdt and ldt and (cdt.tzinfo is None) == (ldt.tzinfo is None):  # avoid naive/aware subtract
        out["days_behind"] = max(0, (ldt - cdt).days)
    return out


def _op_risk_html(op, reference=None):
    """The version-status indicator (text only, colour-coded) for the version row:
      - behind latest -> warning pill "N major behind &middot; M days behind"
      - current is latest but the latest release is >2y old -> warning pill "Outdated &middot; ..."
      - current is latest and recent -> ok pill "Up to date"
      - latest unknown -> '' (no indicator)."""
    op = op or {}
    latest = op.get("latest")
    if not latest:
        return ""
    if op.get("behind"):
        if op.get("major_behind"):
            amount = f'{op["major_behind"]} major'
        elif op.get("minor_behind"):
            amount = f'{op["minor_behind"]} minor'
        elif op.get("patch_behind"):
            amount = f'{op["patch_behind"]} patch'
        else:
            amount = "1 version"
        days = op.get("days_behind")
        # show even 0 (like governance's "0 days") -- omit only when the date is unknown (None)
        tail = f' &middot; {days} days behind' if days is not None else ""
        return (f'<span class="pkg-vrisk" title="Latest available: {_esc(latest)}">'
                f'{_esc(amount)} behind{tail}</span>')
    # current is the latest version available
    ldt = _parse_iso(op.get("latest_published"))
    if ldt is not None:
        ref = reference or datetime.now(timezone.utc)
        # Coerce both to tz-aware before subtracting. `reference` is the scan's assessed_at, which is
        # naive for a tz-less string, while latest_published may be aware (or vice-versa); subtracting
        # a naive from an aware datetime raises TypeError and would kill report generation.
        if ref.tzinfo is None:
            ref = ref.replace(tzinfo=timezone.utc)
        if ldt.tzinfo is None:
            ldt = ldt.replace(tzinfo=timezone.utc)
        age = (ref - ldt).days
    else:
        age = None
    if age is not None and age >= _OUTDATED_DAYS:
        yrs = max(2, age // 365)
        return (f'<span class="pkg-vrisk pkg-vrisk-crit" title="Latest release: {_esc(latest)}">'
                f'Outdated &middot; no update in {yrs} years</span>')
    return '<span class="pkg-vok">Up to date</span>'


def _risk_chip(cls):
    """Deployment-risk verdict chip for a version (mapped from its scan status class)."""
    lbl = {"pass": "APPROVED", "warn": "WARNING", "reject": "REJECTED"}.get(cls)
    return f'<span class="vo-risk vo-risk-{cls}">{lbl}</span>' if lbl else '<span class="vo-dim">--</span>'


def _delta_html(n):
    """Signed, colour-coded delta cell vs current (negative = improvement/green, positive = worse/red)."""
    if n is None:
        return '<span class="vo-dim">--</span>'
    if n == 0:
        return '<span class="vo-dim">0</span>'
    return f'<span class="{"vo-down" if n < 0 else "vo-up"}">{n:+d}</span>'


def _short_date(iso):
    """Compact 'Mon YYYY' publish date for the version table (or '--')."""
    dt = _parse_iso(iso)
    return f"{_MONTHS[dt.month - 1][:3]} {dt.year}" if dt else "--"


# Sort ranks for the version-switcher columns whose visible text doesn't sort meaningfully (role
# order, risk severity). Emitted as the cell's data-sort value, read by the shared sorter (cellText).
_VSEL_RISK_RANK = {"pass": 0, "warn": 1, "reject": 2}
_VSEL_ROLE_RANK = {"current": 0, "patch": 1, "minor": 2, "latest": 3, "added": 4, "other": 5}


def _date_sort_key(iso):
    """An integer YYYYMMDD for a publish date (0 if unknown) -- the cell's data-sort value, since the
    visible 'Mon YYYY' text wouldn't sort chronologically."""
    dt = _parse_iso(iso)
    return dt.year * 10000 + dt.month * 100 + dt.day if dt else 0


def _version_danger(card):
    """True if a candidate version's scan flags **malware or tampering** (a fail in either Threats
    category, or a malware-type finding). Upgrading to such a version asks for confirmation."""
    sa = (card or {}).get("safe_assessment") or {}
    for cat in ("malware", "tampering"):
        c = sa.get(cat)
        if isinstance(c, dict) and (c.get("status") or "").lower() == "fail":
            return True
    return any(f.get("type") in ("threats", "malware") for f in (card or {}).get("findings", []))


def _first_approved_upgrade(candidates, status_by_ver, current="", ecosystem=""):
    """The plan-bar Upgrade drop zone targets the first APPROVED alternate version NEWER than the
    installed one. Only managed patch/minor/latest candidates qualify (ascending-version order - a
    role result at or below the installed version is dropped, since a range can resolve below it);
    user-`added` rows are excluded (arbitrary versions, possibly downgrades). Returns '' if none."""
    status_by_ver = status_by_ver or {}
    return next((c.get("version") for c in (candidates or [])
                 if c.get("role") in ("patch", "minor", "latest")
                 and status_by_ver.get(c.get("version")) == "pass"
                 and _version_newer_than(c.get("version"), current, ecosystem)), "")


def _version_select(version_options, op_risk, purl, manifest_id="", status_by_ver=None, reference=None,
                    cur_report_url="", cur_removed=False, cur_quarantined=False, explored=True,
                    drift_siblings=None):
    """The version control row (full-width, below the header, before the body). Its dropdown menu is a
    table — ROLE | VERSION | PUBLISHED | RISK | ISSUES | CVES (signed deltas vs current) — with a final
    'Add another version' button row. The right side carries the behind/outdated/up-to-date status and
    the `version` kebab. Selecting a version swaps the whole card (vsel* JS). When `explored` is False
    (the explorer never ran for this package) it shows just the current version + a 'Find upgrade
    versions' kebab.

    `drift_siblings` are OTHER versions of this same package that also resolve elsewhere in the project
    (version drift). They render as **Other** rows that JUMP to the sibling's card (not a preview swap
    or upgrade) — so the switcher doubles as a drift navigator, shown even when the explorer never ran.
    Returns '' only when explored, there are no candidates, no drift siblings, and latest is unknown."""
    vo    = version_options or {}
    cands = vo.get("candidates") or []
    others = drift_siblings or []   # other versions of THIS package present elsewhere (version drift)
    risk_html = _op_risk_html(op_risk, reference)
    status_by_ver = status_by_ver or {}
    name = _purl_name_version(purl)[0]
    cur  = (vo.get("current") or {}).get("version") or _purl_name_version(purl)[1]
    # Chat cards deliberately omit the full report bridge, so version candidates cannot be selected.
    # Show the current version and operational-risk summary without a dead dropdown.
    if not _INTERACTIVE:
        right = f'<span class="pkg-vsel-right">{risk_html}</span>' if risk_html else ""
        return (f'<div class="pkg-vsel-row"><span class="pkg-vsel-label">Version</span>'
                f'<span class="pkg-vsel-static" aria-disabled="true">'
                f'<span class="pkg-vsel-cur"><span class="vo-role">Current</span>'
                f'<span class="vo-ver">{_esc(cur)}</span></span></span>{right}</div>')
    if not cands and not others:
        if not explored:
            # The card-only view has no bridge/action-menu wiring. Keep the current version
            # informative instead of rendering a kebab that cannot do anything.
            if not _INTERACTIVE:
                return (f'<div class="pkg-vsel-row"><span class="pkg-vsel-label">Version</span>'
                        f'<span class="pkg-vsel-static" aria-disabled="true">'
                        f'<span class="pkg-vsel-cur"><span class="vo-role">Current</span>'
                        f'<span class="vo-ver"><span class="vo-ver-num">{_esc(cur)}</span></span>'
                        f'</span></span></div>')
            # Explorer hasn't run and no drift sibling -> static current version + a per-package
            # "Find upgrade versions" kebab (runs explore-versions.py --package). Hidden once explored.
            kebab = ('<button type="button" class="rl-kebab pkg-version-kebab" aria-label="Find upgrade versions" '
                     f'data-rl-kind="version" data-rl-purl="{_esc(purl)}" data-rl-manifest="{_esc(manifest_id)}" '
                     f'data-rl-unexplored="1" data-rl-label="{_esc(name)}">{_ICONS["kebab"]}</button>')
            return (f'<div class="pkg-vsel-row"><span class="pkg-vsel-label">Version</span>'
                    f'<span class="pkg-vsel-static" aria-disabled="true">'
                    f'<span class="pkg-vsel-cur"><span class="vo-role">Current</span>'
                    f'<span class="vo-ver"><span class="vo-ver-num">{_esc(cur)}</span></span></span></span>'
                    f'<span class="pkg-vsel-right">{kebab}</span></div>')
        # Explored, no alternate versions, no drift -> current (static) + its status. '' if unknown.
        # Rendered to LOOK like the dropdown trigger (Current <ver> + faded caret) for visual
        # consistency, but inert -- no `.pkg-vsel-trigger` class, so it opens nothing.
        if not risk_html:
            return ""
        return (f'<div class="pkg-vsel-row"><span class="pkg-vsel-label">Version</span>'
                f'<span class="pkg-vsel-static" aria-disabled="true">'
                f'<span class="pkg-vsel-cur"><span class="vo-role">Current</span>'
                f'<span class="vo-ver">{_esc(cur)}</span></span>{_ICONS["chev"]}</span>'
                f'<span class="pkg-vsel-right">{risk_html}</span></div>')

    def _opt(ver, role_lbl, published, counts, *, current=False, removable=False, danger=False,
             report_url="", removed=False, quarantined=False, role_key="", jump_anchor="", drift=False,
             status=""):
        st = status or status_by_ver.get(ver, "")   # drift rows pass the sibling's own scanned status
        tags = ""   # community-style registry-status pills, pinned to the RIGHT of the Version column
        if drift:
            tags += ('<span class="vo-tag vo-tag-drift" title="Also resolved elsewhere in this project '
                     'at this version (version drift)">DRIFT</span>')
        if removed:
            tags += '<span class="vo-tag vo-tag-removed" title="Removed from the registry">REMOVED</span>'
        if quarantined:
            tags += '<span class="vo-tag vo-tag-mal" title="Quarantined in Community as malicious">MALICIOUS</span>'
        tag_wrap = f'<span class="vo-tags">{tags}</span>' if tags else ""
        # Each cell carries a data-sort value the shared sorter reads (cellText: data-sort ?? text).
        # Role/Risk sort by rank (their text isn't ordinal); Published by YYYYMMDD; Version by its
        # bare number (so the tags don't pollute the value -- numeric localeCompare orders it).
        cells = (f'<span class="vo-role" data-sort="{_VSEL_ROLE_RANK.get(role_key, 9)}">{_esc(role_lbl)}</span>'
                 f'<span class="vo-ver" data-sort="{_esc(ver)}"><span class="vo-ver-num">{_esc(ver)}</span>{tag_wrap}</span>'
                 f'<span class="vo-cell vo-date" data-sort="{_date_sort_key(published)}">{_short_date(published)}</span>'
                 f'<span class="vo-cell" data-sort="{_VSEL_RISK_RANK.get(st, 9)}">{_risk_chip(st)}</span>')
        if current:
            cells += ('<span class="vo-cell vo-dim" data-sort="0">installed</span>'
                      '<span class="vo-cell vo-dim" data-sort="0">--</span>')
        elif drift:
            # a coexisting version, not an upgrade candidate -> no issue/CVE delta to show
            cells += ('<span class="vo-cell vo-dim" data-sort="0">in project</span>'
                      '<span class="vo-cell vo-dim" data-sort="0">--</span>')
        else:
            c = counts or {}
            iss, cve = c.get("issue_delta"), c.get("cve_delta")
            cells += (f'<span class="vo-cell" data-sort="{iss if iss is not None else 0}">{_delta_html(iss)}</span>'
                      f'<span class="vo-cell" data-sort="{cve if cve is not None else 0}">{_delta_html(cve)}</span>')
        if removable:
            cells += (f'<span class="vo-remove" role="button" title="Remove this added version" '
                      f'data-ver="{_esc(ver)}" data-rl-purl="{_esc(purl)}" '
                      f'data-rl-manifest="{_esc(manifest_id)}">{_ICONS["trash"]}</span>')
        else:
            cells += '<span class="vo-cell"></span>'
        # A drift ("Other") row jumps to the sibling's card instead of swapping a preview/upgrading;
        # data-jump-anchor carries that card's anchor and the click handler intercepts it.
        # The three optional attributes are concatenated OUTSIDE the f-strings. Written inline
        # they need escaped quotes inside the expression part, and a backslash there is a
        # SyntaxError before Python 3.12 (PEP 701 relaxed it) -- which killed this module at
        # parse time on any older interpreter, taking the report generator and the worklist's
        # importlib load with it, while the app's own prerequisite floor advertises 3.8.
        return (f'<button type="button" class="pkg-vsel-opt{" is-active" if current else ""}'
                f'{" pkg-vsel-other" if jump_anchor else ""}" '
                f'role="option" data-ver="{_esc(ver)}" data-status="{_esc(st)}" '
                f'data-report-url="{_esc(report_url)}"'
                + (f' data-jump-anchor="{_esc(jump_anchor)}"' if jump_anchor else "")
                + (' data-danger="1"' if danger else "")
                + (' data-cur="1"' if current else "")
                + f'>{cells}</button>')

    def _sh(label):  # a sortable header cell -- reuses the CVE table's `sortable` class + arrow CSS
        return f'<span class="sortable">{label}</span>'

    head = ('<div class="pkg-vsel-head">'
            + _sh("Role") + _sh("Version") + _sh("Published")
            + _sh("Risk") + _sh("Issues") + _sh("CVEs")
            + '<span></span></div>')
    opts = [_opt(cur, "Current", (vo.get("current") or {}).get("published"), None, current=True,
                 report_url=cur_report_url, removed=cur_removed, quarantined=cur_quarantined,
                 role_key="current")]
    for c in cands:
        cc = c.get("card") or {}
        opts.append(_opt(c.get("version", ""),
                         _ROLE_LABEL.get(c.get("role", ""), c.get("role", "").title()),
                         c.get("published"), c.get("counts"),
                         removable=(c.get("role") == "added"),
                         danger=_version_danger(c.get("card")),
                         report_url=cc.get("report_url", ""),
                         removed=cc.get("removed"), quarantined=cc.get("quarantined"),
                         role_key=c.get("role", "")))
    # Drift: other versions of this package present elsewhere -> "Other" rows that jump to their card.
    for s in others:
        opts.append(_opt(s.get("version", ""), "Other", s.get("published"), None,
                         drift=True, jump_anchor=s.get("anchor", ""), status=s.get("status", ""),
                         removed=s.get("removed"), quarantined=s.get("quarantined"),
                         role_key="other"))
    # "Add another version" scans, so it's only offered once the explorer has run for this package.
    added_n = sum(1 for c in cands if c.get("role") == "added")
    if not explored or not _INTERACTIVE:
        add_row = ""
    elif added_n >= _MAX_ADDED_VERSIONS:
        add_row = (f'<button type="button" class="pkg-vsel-add" disabled '
                   f'title="Limit of {_MAX_ADDED_VERSIONS} added versions reached">'
                   f'Maximum of {_MAX_ADDED_VERSIONS} added versions</button>')
    else:
        add_row = (f'<button type="button" class="pkg-vsel-add" data-rl-purl="{_esc(purl)}" '
                   f'data-rl-manifest="{_esc(manifest_id)}" data-name="{_esc(name)}">'
                   f'{_ICONS["aistar"]}Add another version</button>')
    menu = f'<div class="pkg-vsel-menu" role="listbox" hidden>{head}{"".join(opts)}{add_row}</div>'

    trigger = (
        '<button type="button" class="pkg-vsel-trigger" aria-haspopup="listbox">'
        f'<span class="pkg-vsel-cur"><span class="vo-role">Current</span>'
        f'<span class="vo-ver">{_esc(cur)}</span></span>{_ICONS["chev"]}</button>'
    )
    # A drift-only (never-explored) package still shows the dropdown (Current + Other rows), but its
    # kebab stays "Find upgrade versions" so the user can populate real upgrade candidates.
    if not explored and _INTERACTIVE:
        kebab = ('<button type="button" class="rl-kebab pkg-version-kebab" aria-label="Find upgrade versions" '
                 f'data-rl-kind="version" data-rl-purl="{_esc(purl)}" data-rl-manifest="{_esc(manifest_id)}" '
                 f'data-rl-unexplored="1" data-rl-label="{_esc(name)}">{_ICONS["kebab"]}</button>')
    elif _INTERACTIVE:
        kebab = (
            '<button type="button" class="rl-kebab pkg-version-kebab is-idle" aria-label="Version actions" '
            f'data-rl-kind="version" data-rl-purl="{_esc(purl)}" data-rl-manifest="{_esc(manifest_id)}" '
            f'data-rl-target="" data-rl-label="{_esc(name)}" data-rl-gate="" data-rl-reverted="">'
            f'{_ICONS["kebab"]}</button>'
        )
    else:
        kebab = ''
    # Wrench: appears only once a NON-current version is picked -> "apply (upgrade to) this version".
    # vselPick fills its data-ver/data-danger; click stages an upgrade (confirming on malware/tampering).
    wrench = (('<button type="button" class="pkg-vapply" hidden data-ver="" data-danger="" '
               f'title="Apply this version (upgrade)">{_ICONS["wrench"]}</button>')
              if _INTERACTIVE else '')
    # One status pill per version (current visible, the rest hidden); vselPick swaps which shows, so
    # the "N behind latest" indicator tracks the selected version.
    pills = [f'<span class="pkg-vstatus" data-ver="{_esc(cur)}">{risk_html}</span>']
    for c in cands:
        cp = _op_risk_html(_version_op_risk(c.get("version", ""), c.get("published"), op_risk, _purl_ecosystem(purl)), reference)
        pills.append(f'<span class="pkg-vstatus" data-ver="{_esc(c.get("version", ""))}" hidden>{cp}</span>')
    # Per-package diff data for the interactive upgrade-review dialog (the .ack-* modal): each explored
    # candidate's full behaviour diff, so the dialog renders without re-deriving. Emitted inside the card
    # (vselApply's dialog finds it via .ack-vdata); interactive-only; `<` escaped so JSON can't break <script>.
    ack_json = ""
    if _INTERACTIVE:
        ack_cands = {c.get("version"): {"published": c.get("published"), "diff": c.get("diff")}
                     for c in cands if c.get("diff")}
        if ack_cands:
            ack_data = {"purl": purl, "manifest": manifest_id,
                        "current": {"version": cur, "published": (vo.get("current") or {}).get("published")},
                        "cands": ack_cands}
            ack_json = ('<script type="application/json" class="ack-vdata">'
                        + json.dumps(ack_data).replace("<", "\\u003c") + "</script>")
    return (
        f'<div class="pkg-vsel-row">'
        f'<span class="pkg-vsel-label">Version</span>'
        f'<div class="pkg-vsel" data-name="{_esc(name)}" data-cur="{_esc(cur)}">{trigger}{menu}</div>'
        f'<span class="pkg-vsel-right">{"".join(pills)}{wrench}{kebab}</span>'
        f'</div>{ack_json}'
    )


def _pkg_meta_spans(entity, scan_time):
    """Card-header metadata spans (release date, license, removed/quarantined). Identical for the
    live card and every version-switcher preview panel, so it lives here rather than being copied."""
    pub = relative_date(entity.get("published"), reference=scan_time)
    lic = entity.get("license", "")
    spans = []
    if pub: spans.append(f"<span>{_ICONS['calendar']} Released {_esc(pub)}</span>")
    if lic: spans.append(f"<span>{_ICONS['license']} {_esc(lic)}</span>")
    if entity.get("removed"):     spans.append(f"<span>{_ICONS['trash_red']} Removed from registry</span>")
    if entity.get("quarantined"): spans.append(f"<span>{_ICONS['no_touch']} Quarantined in Community</span>")
    return spans


def _manifest_tail(purl, manifest_id, siblings, manifest_map, linked=True):
    others = [m for m in (siblings or []) if m != manifest_id]
    if not others:
        return ""
    labels = manifest_map or {}
    first = _code(labels.get(others[0]) or others[0][:8])
    if linked:
        first = _a(f"#{_pkg_anchor(purl, others[0])}", first)
    more = ""
    if len(others) > 1:
        names = ", ".join(labels.get(m) or m[:8] for m in others[1:])
        more = f' <span class="paths-more" title="{_esc(names)}">+{len(others) - 1} more</span>'
    return f'<span class="dc-also">also in {first}{more}</span>'


def _card_head(icon, purl, status, status_info_html="", target_miss="", scope=""):
    """The <h3> header shared by the live card and the preview panels: icon + purl + status badge
    (+ the live card's status-info ⓘ, empty for read-only previews)."""
    return (f'<h3>{icon}{_purl_code(purl, target_miss, scope)} — '
            f'{_status_badge(status)}{status_info_html}</h3>')


def _preview_panel(card, chain_html, manifest_id, scan_time, linked_purls,
                   project_root, cve_source_finding, transitive):
    """Render an alternate version as a read-only card panel (head + body) 'as if scanned' — reuses
    the same sub-renderers as the live card. Kebabs/checkboxes are hidden via CSS (preview)."""
    purl     = card.get("purl", "")
    findings = card.get("findings", [])
    status   = _pkg_status(card)
    has_mal  = any(f.get("type") in ("threats", "malware") for f in findings)
    icon     = _ICONS["malware"] if has_mal else (_ICONS["link"] if transitive else _ICONS["package"])

    meta = _pkg_meta_spans(card, scan_time)

    head = (
        _card_head(icon, purl, status, target_miss=_target_miss_note(card, _SCAN_TARGET) if card.get("target_miss") else "")
        + chain_html
        + (f'<div class="pkg-meta">{"".join(meta)}</div>' if meta else "")
        + _vuln_chips(findings, cve_source_finding)
    )

    body_parts = []
    # Recompute the candidate's SAFE cards from ITS (transferred/triaged) findings -- same path as the
    # live card -- so a candidate we triaged to not_affected shows cleared cards, not the raw scan.
    sa = _safe_assessment_html(card, purl, manifest_id)
    if sa: body_parts.append(sa)
    gb = _governance_callout(card)
    if gb: body_parts.append(gb)
    mb = _malware_callout(card)
    if mb: body_parts.append(mb)
    cpolicy = _load_policy_violations({"analysis": {"packages": [card]}}).get(purl, [])
    pv = _policy_callout(cpolicy, purl, manifest_id)
    if pv: body_parts.append(pv)
    cve = _cve_table(findings, purl, manifest_id, project_root, linked_purls, cve_source_finding,
                     disabled_checks=True)
    if cve: body_parts.append(cve)
    status_cls = "reject" if "REJECT" in status else "warn" if "WARN" in status else "pass"
    return head, "".join(body_parts), status_cls


def _pkg_card(pkg, reverse_deps, scan_time, policy_violations, manifest_map=None, linked_purls=None, project_root=None, cve_source_finding=None, virt=False, linked_short=None):
    purl        = pkg.get("purl", "")
    manifest_id = pkg.get("manifest_id", "")
    findings    = pkg.get("findings", [])
    status      = _pkg_badge(pkg)

    report_url = pkg.get("report_url", "")
    pkg_icon = _ICONS["malware"] if any(
        f.get("type") in ("threats", "malware")
        for f in (pkg.get("findings") or [])
    ) else _ICONS["package"]
    _links = []
    # Ask-an-AI is a report-level interaction -> omitted in the card-only build. Show-in-tree
    # is kept in EVERY build: the card-only shell ships the dep-tree modal + RL_DT core, so
    # the same link opens the same modal there (see _card_only_page).
    if _INTERACTIVE:
        _links.append(
            f'<button class="pkg-link rl-ask-pkg" '
            f'data-rl-purl="{_esc(purl)}" '
            f'data-rl-manifest="{_esc(manifest_id)}" '
            f'data-rl-label="{_esc(short_purl(purl))}">{_ICONS["aistar"]} Ask an AI</button>'
        )
    # Full report links to the SELECTED version (vselPick swaps href/visibility). Render it when the
    # current OR any candidate version carries a portal report URL; opens in a new tab. It is a plain
    # link (not an in-report control), so it is kept in the card-only build too.
    cand_has_report = any((c.get("card") or {}).get("report_url")
                          for c in ((pkg.get("version_options") or {}).get("candidates") or []))
    if report_url or cand_has_report:
        _links.append(
            f'<a href="{_esc(report_url) or "#"}" class="pkg-link pkg-fullreport" '
            f'target="_blank" rel="noopener"{"" if report_url else " hidden"}>'
            f'{_ICONS["report"]} Full report</a>')
    _links.append(
        f'<button class="pkg-link pkg-tree-btn" '
        f'data-purl="{_esc(purl)}" '
        f'data-manifest="{_esc(pkg.get("manifest_id",""))}" '
        f'data-mal="{1 if pkg_icon == _ICONS["malware"] else 0}">{_ICONS["tree"]} Show in tree</button>'
    )
    # Diff mode (THE FLIP, user-directed 2026-07-30): a changed card carries THE PREVIOUS
    # SCAN'S CARD as its OTHER SIDE. The trigger is the LAST item of this right-hand links
    # column, PINNED TO ITS BOTTOM (margin-top:auto in the stretched column, behind a
    # hairline); clicking flips the card to the embedded back face, never a navigation.
    prev_toggle, prev_panel = _diff_prev_card_for(manifest_id, purl)
    if prev_toggle:
        _links.append(prev_toggle)
    links_section = f'<div class="pkg-header-links">{"".join(_links)}</div>'

    # Dependency chain
    def _find_chain(target):
        shortest, extra = _dep_paths(target, reverse_deps)
        if shortest is None:
            return None
        _lp = linked_short if linked_short is not None else {short_purl(p) for p in (linked_purls or set())}
        def _chain_node(p):
            # Every node sits in a wrapper (.dep-node or <a>) that .dep-chain sets on the row's baseline.
            label = _code(short_purl(p))
            if p == target:
                return f'<span class="dep-node">{label}</span>'
            if p in _lp:
                return _a(f"#{purl_to_anchor(p)}", label)
            tip = "No issues found — not listed in this report"
            return (f'<span class="dep-node"><code class="chain-nolink" data-tip="{_esc(tip)}">'
                    f'{_esc(short_purl(p))}</code></span>')
        chain = f' {_ICONS["arrow"]} '.join(_chain_node(p) for p in shortest)
        extra_html = (
            f' <span class="paths-more">+{extra} path{"s" if extra != 1 else ""}</span>'
            if extra else ""
        )
        return f'<span class="dep-chain dep-chain-path">{chain}{extra_html}</span>'

    chain_html = _find_chain(short_purl(purl))
    # Header icon: the malware (shield-X) icon for malware packages, else the dep-type indicator
    # (📦 direct / 🔗 transitive). pkg_icon is the malware icon iff this package has a threat finding.
    if pkg_icon == _ICONS["malware"]:
        icon = _ICONS["malware"]
    else:
        icon = _ICONS["package"] if chain_html is None else _ICONS["link"]
    manifest_file = (manifest_map or {}).get(manifest_id, "")
    multi_manifest = len(manifest_map or {}) > 1
    tail = (_manifest_tail(purl, manifest_id, pkg.get("_sibling_manifests"), manifest_map,
                           linked=pkg.get("_sibling_links", True)) if multi_manifest else "")
    scenarios = pkg.get("scenarios")
    scope_tail = '<span class="dc-scope">develop only</span>' if _develop_only(pkg) else ""
    scope_reading = ", ".join(s for s in scenarios if isinstance(s, str)) if isinstance(scenarios, list) else ""
    if chain_html is None:
        chain_html = (
            f'<span class="dep-chain">{_ICONS["package"]} Direct dependency'
            f'{" in " + _code(manifest_file) if manifest_file else ""}{scope_tail}{tail}'
            f'</span>'
        )
    else:
        chain_html = (
            f'<span class="dep-chain">{_ICONS["link"]} Transitive dependency'
            f'{" in " + _code(manifest_file) if manifest_file else ""}{scope_tail}{tail}'
            f'</span>{chain_html}'
        )
    chain_html = chain_html or ""

    # Header
    meta_spans = _pkg_meta_spans(pkg, scan_time)

    chips_html = _vuln_chips(findings, cve_source_finding)

    status_info_html = ""

    # WARN (originally REJECT): explain why the scanner rating was reduced
    if "WARN" in status and pkg.get("recommendation") == "REJECT":
        n_downgraded = sum(1 for f in findings if (f.get("triage") or {}).get("severity_adjustment") == "DOWNGRADED")
        n_notreach   = sum(
            1 for f in findings
            if (f.get("triage") or {}).get("verdict") in ("CONFIRMED", "UPGRADED", "FIX_REVISED")
            and ((f.get("assessment") or {}).get("reachability") or {}).get("state") == "not_affected"
        )
        if n_downgraded:
            tip = f"{n_downgraded} finding{'s' if n_downgraded != 1 else ''} downgraded by triage (original scanner rating: REJECTED)"
            status_info_html = f'<span class="warn-info" data-tip="{_esc(tip)}">{_ICONS["info"]}</span>'
        elif n_notreach:
            tip = f"original scanner rating: REJECTED — {n_notreach} finding{'s' if n_notreach != 1 else ''} not reachable in project source"
            status_info_html = f'<span class="warn-info" data-tip="{_esc(tip)}">{_ICONS["info"]}</span>'

    # WARN (originally APPROVE): profile safe assessment applied but not-reachable CVEs remain
    elif "WARN" in status and pkg.get("recommendation") == "APPROVE":
        n_notreach = sum(
            1 for f in findings
            if (f.get("triage") or {}).get("verdict") in ("CONFIRMED", "UPGRADED", "FIX_REVISED")
            and ((f.get("assessment") or {}).get("reachability") or {}).get("state") == "not_affected"
        )
        if n_notreach:
            tip = f"original scanner rating: APPROVED — {n_notreach} finding{'s' if n_notreach != 1 else ''} not reachable in project source"
            status_info_html = f'<span class="warn-info" data-tip="{_esc(tip)}">{_ICONS["info"]}</span>'

    # APPROVE (originally REJECT): all blocking findings were risk-accepted
    if not status_info_html and "APPROVE" in status and pkg.get("recommendation") == "REJECT":
        accepted = [f for f in findings if (f.get("remediation") or {}).get("status") == "accepted_risk"]
        if accepted:
            accepted_vulns  = [f for f in accepted if f.get("type") == "vulnerability"]
            accepted_policy = [f for f in accepted if f.get("type") not in ("vulnerability", "threats", "malware")]
            parts = []
            if accepted_vulns:
                n_crit  = sum(1 for f in accepted_vulns if (_effective_cvss(f) or 0) >= 9.0)
                n_high  = sum(1 for f in accepted_vulns if 7.0 <= (_effective_cvss(f) or 0) < 9.0)
                n_other = len(accepted_vulns) - n_crit - n_high
                if n_crit:  parts.append(f"{n_crit} critical CVE{'s' if n_crit != 1 else ''}")
                if n_high:  parts.append(f"{n_high} high CVE{'s' if n_high != 1 else ''}")
                if n_other: parts.append(f"{n_other} CVE{'s' if n_other != 1 else ''}")
            if accepted_policy:
                n = len(accepted_policy)
                parts.append(f"{n} policy finding{'s' if n != 1 else ''}")
            n_pol = sum(1 for _, _, _, _, eff, acc, _res in policy_violations.get(purl, []) if eff == "fail" and acc)
            if n_pol: parts.append(f"{n_pol} policy violation{'s' if n_pol != 1 else ''}")
            tip = f"original scanner rating: REJECTED — {' · '.join(parts)} risk accepted"
            status_info_html = f'<span class="warn-info" data-tip="{_esc(tip)}">{_ICONS["info"]}</span>'

    # REJECT: explain whether the rejection is governance-driven or security-driven
    if not status_info_html and "REJECT" in status:
        gov_blocks = [g for g in (pkg.get("governance") or [])
                      if g.get("status") == "blocked" and not g.get("acceptance")]
        if gov_blocks:
            reasons = "; ".join(g.get("reason", "") for g in gov_blocks)
            tip = f"Governance: {reasons}"
            status_info_html = f'<span class="warn-info" data-tip="{_esc(tip)}">{_ICONS["info"]}</span>'
        else:
            parts = []
            if any(f.get("type") in ("threats", "malware") for f in findings):
                parts.append("malware detected")
            # Count only CVEs still OPEN under the canonical predicate — not the raw scanner set. An
            # inline copy here previously kept not_affected / accepted_risk CVEs, so the "why REJECT"
            # tooltip enumerated CVEs the CVE table already shows NOT REACHABLE / ACCEPTED.
            vuln_unresolved = [
                f for f in findings
                if f.get("type") == "vulnerability" and _cve_active(f, "fixed")
            ]
            # Enumerate every active CVE by severity (F7d: a security REJECT driven only by
            # medium/low or unscored CVEs used to render an EMPTY tooltip because only crit/high
            # were listed -> a red badge with no explanation on hover).
            sev_counts = {"crit": 0, "high": 0, "med": 0, "low": 0}
            for f in vuln_unresolved:
                s = cvss_severity(_effective_cvss(f))
                if s in sev_counts:
                    sev_counts[s] += 1
            for key, label in (("crit", "critical"), ("high", "high"), ("med", "medium"), ("low", "low")):
                n = sev_counts[key]
                if n: parts.append(f"{n} {label} CVE{'s' if n != 1 else ''}")
            unscored = len(vuln_unresolved) - sum(sev_counts.values())
            if unscored: parts.append(f"{unscored} other CVE{'s' if unscored != 1 else ''}")
            pkg_violations = policy_violations.get(purl, [])
            n_pol = sum(1 for _, _, _, _, eff, acc, res in pkg_violations if eff == "fail" and not acc and not res)
            if n_pol: parts.append(f"{n_pol} policy violation{'s' if n_pol != 1 else ''}")
            if parts:
                tip = " · ".join(parts)
                # Reachability drives the REJECT — a security REJECT escalates on a CONFIRMED CVE whose
                # reachability is `exploitable`, even when its severity is only high/medium (so the
                # Vulnerabilities SAFE card reads amber, not red). Say so, or the red badge over an amber
                # card looks unexplained.
                n_expl = sum(
                    1 for f in vuln_unresolved
                    if ((f.get("assessment") or {}).get("reachability") or {}).get("state") == "exploitable"
                )
                if n_expl:
                    tip += (f" — escalated to REJECTED by {n_expl} exploitable "
                            f"(reachable) CVE{'s' if n_expl != 1 else ''}")
                status_info_html = f'<span class="warn-info" data-tip="{_esc(tip)}">{_ICONS["info"]}</span>'

    # Any status: note how many findings were remediated
    if not status_info_html and "FIXED" not in status:
        n = sum(1 for f in findings if (f.get("remediation") or {}).get("status") == "resolved")
        if n:
            tip = f"{n} finding{'s' if n != 1 else ''} remediated"
            status_info_html = f'<span class="warn-info" data-tip="{_esc(tip)}">{_ICONS["info"]}</span>'

    # The current version's header content (h3 + chain + meta + chips). The full card header is
    # assembled after the body so it can wrap this and the alternate-version preview panels.
    cur_head = (
        # Diff mode: a NEW package's chip rides the card head, directly after the badge.
        _card_head(icon, purl, status, _diff_head_chip(manifest_id, purl) + status_info_html,
                   target_miss=_target_miss_note(pkg, _SCAN_TARGET) if pkg.get("target_miss") else "",
                   scope=scope_reading)
        + chain_html
        + (f'<div class="pkg-meta">{"".join(meta_spans)}</div>' if meta_spans else "")
        + chips_html
    )

    # Body
    body_parts = []

    sa = _safe_assessment_html(pkg, purl, manifest_id)
    if sa: body_parts.append(sa)

    gb = _governance_callout(pkg)
    if gb: body_parts.append(gb)

    # Malware callout — dimmed/struck-through only when all malware findings are remediated.
    active_malware = [f for f in findings if f.get("type") in ("threats", "malware")]
    all_mal_resolved = bool(active_malware) and all(
        (f.get("remediation") or {}).get("status") == "resolved" for f in active_malware
    )
    mb = _malware_callout(pkg)
    if mb:
        body_parts.append(
            f'<div class="malware-resolved">{mb}</div>' if all_mal_resolved else mb
        )

    # Investigation callout immediately after malware callout.
    inv_parts = [f.get("investigation") or {} for f in active_malware if f.get("investigation")]
    if inv_parts:
        merged_inv = {
            "indicators":     list(dict.fromkeys(i for p in inv_parts for i in (p.get("indicators") or []))),
            "exposure":       next((p["exposure"] for p in inv_parts if p.get("exposure")), ""),
            "infected_files": list({(s["path"] if isinstance(s, dict) else s): s for p in inv_parts for s in (p.get("infected_files") or [])}.values()),
            "call_sites":     list(dict.fromkeys(s for p in inv_parts for s in (p.get("call_sites") or []))),
        }
        mal_label = next((f.get("label", "") for f in active_malware if f.get("investigation")), "")
        ib = _investigation_callout({"investigation": merged_inv}, project_root, purl, mal_label)
        if ib: body_parts.append(ib)

    pv = _policy_callout(policy_violations.get(purl, []), purl, manifest_id)
    if pv: body_parts.append(pv)

    cve_tbl = _cve_table(findings, purl, manifest_id, project_root, linked_purls, cve_source_finding)
    if cve_tbl: body_parts.append(cve_tbl)

    # ----- per-version panels: the live (current) card + a hidden read-only preview per alternate
    # version. The version dropdown swaps which panel (head + body) is visible (client-side). -----
    vo      = pkg.get("version_options") or {}
    cur_ver = (vo.get("current") or {}).get("version") or _purl_name_version(purl)[1]
    transitive = "Direct dependency" not in (chain_html or "")

    cur_cls = "reject" if "REJECT" in status else "warn" if "WARN" in status else "pass"
    status_by_ver = {cur_ver: cur_cls}
    vheads  = [f'<div class="pkg-vhead" data-ver="{_esc(cur_ver)}">{cur_head}</div>']
    vbodies = [f'<div class="pkg-vbody" data-ver="{_esc(cur_ver)}" data-status="{cur_cls}">{"".join(body_parts)}</div>']
    for cand in (vo.get("candidates") or []):
        cv, card = cand.get("version", ""), cand.get("card")
        if not cv or not card:
            continue
        ch, cb, ccls = _preview_panel(card, chain_html, manifest_id, scan_time,
                                      linked_purls, project_root, cve_source_finding, transitive)
        status_by_ver[cv] = ccls
        vheads.append(f'<div class="pkg-vhead" data-ver="{_esc(cv)}" hidden>{ch}</div>')
        vbodies.append(f'<div class="pkg-vbody pkg-vpanel-preview" data-ver="{_esc(cv)}" '
                       f'data-status="{ccls}" hidden>{cb}</div>')

    # The drag surface + hint stage the card onto the plan bar -> interactive-only. Omitted in the
    # card-only build (there is no plan bar), leaving the header a plain, static block.
    drag_surface = (
        '<span class="pkg-drag-surface" draggable="true" aria-label="Drag onto the plan bar to stage — Accept / Triage / Upgrade / Fix"></span>'
        if _INTERACTIVE else "")
    drag_hint = (
        '<div class="pkg-drag-hint">Drag onto the plan bar to stage — Accept / Triage / Upgrade / Fix</div>'
        if _INTERACTIVE else "")
    header = (
        '<div class="pkg-card-header">'
        '<div class="pkg-header-main">'
        '<div class="pkg-drag-zone">'
        # The whole header is a drag affordance, but the draggable element is a *surface behind* the
        # text; the content layer is pointer-events:none so empty areas fall through to start a drag,
        # while text/links re-enable pointer events -> drag the card AND select/copy its text.
        + drag_surface
        + '<div class="pkg-drag-content">'
        + "".join(vheads)
        + drag_hint
        + '</div>'           # close pkg-drag-content
        + '</div>'           # close pkg-drag-zone
        + links_section      # links column — outside the drag zone
        + '</div>'           # close pkg-header-main
        + '</div>'           # close pkg-card-header
    )

    # Version control row: full-width, below the header, before the body (SAFE assessment).
    vsel_row = _version_select(vo, pkg.get("op_risk"), purl, manifest_id,
                               status_by_ver, reference=scan_time,
                               cur_report_url=pkg.get("report_url", ""),
                               cur_removed=pkg.get("removed"), cur_quarantined=pkg.get("quarantined"),
                               explored=bool(pkg.get("op_risk") or pkg.get("version_options")),
                               drift_siblings=pkg.get("_drift_siblings"))
    body = f'{vsel_row}<div class="pkg-card-body">{"".join(vbodies)}</div>'
    anchor_ids = [_pkg_anchor(purl, manifest_id)]
    anchors = _anchor(anchor_ids[0])
    if pkg.get("_first_occurrence"):
        anchor_ids.append(purl_to_anchor(purl))
        anchors += _anchor(anchor_ids[1])
    status_cls = "reject" if "REJECT" in status else "warn" if "WARN" in status else "pass"
    # Same assessment category the summary row carries, so the packages filter can hide/show this
    # card by scope (clean vs a specific issue category) — not just the table.
    cat = _assessment_category(_pkg_assessment_label(pkg, cve_source_finding)[1])
    upgrade_to = _first_approved_upgrade(vo.get("candidates"), status_by_ver, cur_ver, _purl_ecosystem(purl))
    # Quarantined package -> caution-tape hazard stripe across the top of the card.
    hazard = '<div class="pkg-hazard" aria-label="Quarantined"></div>' if pkg.get("quarantined") else ""
    # data-rl-upgrade is mutated by vselPick to the picked version; -default lets it restore the
    # first-approved fallback when the user re-selects Current. -danger gates the drop-zone confirm.
    # data-rl-act = provenance level; the drag/auto-sort/deck paths read it to gate Fix/Upgrade on a
    # transitive package (the kebab menus read it from their own data-rl-act via _kebab).
    act_level = (pkg.get("provenance") or {}).get("level", "")
    card = (f'<div class="pkg-card pkg-card-{status_cls}{_diff_card_class(manifest_id, purl)}" '
            f'data-manifest="{_esc(manifest_id)}" '
            f'data-assessment="{cat}" data-issue="{1 if _is_issue(pkg) else 0}" '
            f'data-purl="{_esc(purl)}" data-rl-act="{_esc(act_level)}" data-rl-upgrade="{_esc(upgrade_to)}" '
            f'data-rl-upgrade-default="{_esc(upgrade_to)}" data-rl-upgrade-danger="">'
            f'{anchors}{hazard}{header}{body}{prev_panel}'
            f'</div>')
    if not virt:
        return card
    # Virtualized: hold the card in an inert <template> (its content is parsed but kept out of the render
    # tree, so it costs no restyle/reflow) carrying the model fields the windowing core + filter/planning
    # read without cloning. The card HTML stays verbatim inside, so string-level output stays intact.
    return (f'<template class="rl-card-tpl" data-purl="{_esc(purl)}" data-manifest="{_esc(manifest_id)}" '
            f'data-status="{status_cls}" data-assessment="{cat}" data-issue="{1 if _is_issue(pkg) else 0}" '
            f'data-act="{_esc(act_level)}" '
            f'data-upgrade="{_esc(upgrade_to)}" data-anchors="{_esc(" ".join(anchor_ids))}" '
            f'data-h="{_card_height_est(pkg)}">{card}</template>')


_LOGO_SVG = (
    '<svg class="rl-logo" viewBox="0 0 98 98" fill="none" xmlns="http://www.w3.org/2000/svg">'
    '<rect width="98" height="98" fill="white"/>'
    '<g clip-path="url(#rl-logo-clip)">'
    '<path d="M56.3984 67.8699L56.3984 30.665L63.4178 30.665L63.4178 61.9625L79.1939 61.9625'
    'L79.1939 67.8699L56.3984 67.8699Z" fill="#000"/>'
    '<path d="M20.2617 67.8697L29.0417 52.6958C26.9835 51.9208 25.2388 50.4879 24.0785 48.6196'
    'C22.9181 46.7513 22.4071 44.5522 22.6247 42.3637L22.6247 42.0626C22.6247 32.2401 30.0379 30.4795'
    ' 39.0032 30.4795C42.7561 30.4795 46.1152 30.4795 49.4048 30.7112L49.4048 67.9392L42.5939 67.9392'
    'L42.5939 54.2016L39.1422 54.2016C37.9839 54.2016 36.8255 54.2016 35.8989 54.2016L27.6749 67.9855'
    'L20.2617 67.8697ZM29.5282 42.3869C29.5282 47.2055 32.3776 48.5722 38.7946 48.5722C40.0919 48.5722'
    ' 41.3429 48.5722 42.6402 48.5722L42.6402 36.3637C33.5359 36.3637 29.5282 36.3637 29.5282 42.1552'
    'V42.3869Z" fill="#000"/>'
    '</g>'
    '<defs><clipPath id="rl-logo-clip">'
    '<rect width="58.9347" height="37.4597" transform="translate(20.2656 30.4092)"/>'
    '</clipPath></defs>'
    '</svg>'
)


_FOOTER = (
    '<div class="report-footer">'
    'Generated by '
    '<a href="https://secure.software">Spectra Assure Community</a>'
    ' · '
    '<a href="https://www.reversinglabs.com">ReversingLabs</a>'
    '</div>'
)

_ASSESS_CATS = [
    ("malware",   f'{_ICONS["malware"]} Malware'),
    ("governance", f'{_ICONS["block"]} Governance'),
    ("vuln",      "Vulnerabilities"),
    ("policy",    "Policy violations"),
    ("registry",  "Registry issues"),
]


def _assessment_category(label):
    if "Malware"      in label: return "malware"
    if "Governance"   in label: return "governance"
    if "Vulnerabilit" in label: return "vuln"
    if "Policy"       in label: return "policy"
    if "removed" in label.lower() or "quarantined" in label.lower(): return "registry"
    return "clean"


def _assessment_filter(packages, cve_source_finding=None, plan=None):
    cats = {_assessment_category(_pkg_assessment_label(p, cve_source_finding)[1]) for p in packages} - {"clean"}
    if not any(_is_issue(p) for p in packages):
        return ""   # no non-approved packages -> nothing to filter; everything is shown
    # Sliding-thumb segmented control (pick exactly one), like the Staleness/Security toggle:
    # "All packages" then "All issues" (every flagged package, the default) + one segment per issue
    # category. Selecting a scope hides the cards/rows that don't match. "All issues" is default-active
    # so clean/approved packages stay hidden until you choose "All packages".
    issue_btns = '<button class="assess-seg-btn active" data-assess="__issues__">All issues</button>' + "".join(
        f'<button class="assess-seg-btn" data-assess="{cat}">{lbl}</button>'
        for cat, lbl in _ASSESS_CATS if cat in cats
    )
    return (
        f'<div class="assess-filter">'
        f'<div class="assess-seg" role="group" aria-label="Package filter">'
        f'<span class="assess-seg-thumb" aria-hidden="true"></span>'
        f'<button class="assess-seg-btn" data-assess="__all__">All packages</button>'
        f'{issue_btns}'
        f'</div>'
        f'<span class="pkg-count-wrap">'
        f'<span class="pkg-count" id="pkg-count"></span>'
        f'{_scan_info_tip(plan or {})}'
        f'</span>'
        f'<button type="button" class="assess-plan" id="assess-plan" '
        f'title="Planning mode — review the filtered packages one at a time">'
        f'<span aria-hidden="true">\U0001F680</span></button>'
        f'</div>'
    )


def _manifest_rel_label(file_path, project_root):
    """Manifest path relative to the scan folder, e.g. `frontend/package.json` -- the ONE label
    every manifest surface reads (filter dropdown, package cards, dependency-tree sections), so
    a monorepo where several manifests share a basename (two `package.json`s) stays
    disambiguated everywhere, with the same text on every surface.

    A RELATIVE stored path is ALREADY the project-relative label (plan.py stores `--manifest`
    verbatim, and the suite's fixtures use bare relative values): it is normalized and used
    as-is -- resolving it against the process CWD made the label depend on where the renderer
    happened to be launched (a nonexistent `sub/frontend/package.json` from inside the project,
    the ambiguous bare basename from outside it). An ABSOLUTE path is relativized against the
    scan folder. Falls back to the bare basename when the path can't be made relative to the
    project (missing/unknown file, no project root, different drive, or a path that escapes the
    scan folder). Labels always use forward slashes, like every other relativized path in the
    report (`_rel_site`, the investigation callouts)."""
    raw = (file_path or "").strip()
    if not raw or raw in ("unknown", "."):
        return Path(raw).name or "(unknown)"
    if project_root:
        try:
            rel = (os.path.relpath(raw, os.path.abspath(str(project_root)))
                   if os.path.isabs(raw) else os.path.normpath(raw))
            if rel != ".." and not rel.startswith(".." + os.sep):
                return Path(rel).as_posix()
        except (ValueError, OSError):
            pass  # e.g. different Windows drive -> fall back to the basename
    return Path(raw).name


def _manifest_label_map(manifests, project_root):
    """id -> display label for every manifest surface, via ``_manifest_rel_label``, with one
    extra guarantee: colliding labels are disambiguated. Same-basename manifests normally
    diverge through their relative paths, but the FALLBACK label is a bare basename (path
    outside the scan folder, different drive, no project root) and can collide -- a collision
    gets each manifest's parent directory prefixed (``elsewhere/package.json``), so the
    dropdown never offers two identical option texts distinguished only by hidden ids.
    Parents that also collide are left as-is (nothing distinguishing remains to show)."""
    labels = {m["id"]: _manifest_rel_label(m.get("file", ""), project_root) for m in manifests}
    counts: dict = {}
    for label in labels.values():
        counts[label] = counts.get(label, 0) + 1
    for m in manifests:
        mid = m["id"]
        if counts[labels[mid]] < 2:
            continue
        parent = Path((m.get("file") or "").strip()).parent.name
        if parent:
            labels[mid] = f"{parent}/{labels[mid]}"
    return labels


def _packages_heading(manifests, project_root=None):
    if len(manifests) > 1:
        labels = _manifest_label_map(manifests, project_root)
        options = '<option value="">All manifests</option>' + "".join(
            f'<option value="{_esc(m["id"])}">{_esc(labels[m["id"]])}</option>'
            for m in manifests
        )
        dropdown = f'<select id="manifest-filter" class="manifest-filter">{options}</select>'
    else:
        dropdown = ""
    return (
        f'<div class="section-head">'
        f'<h2 id="packages">Packages</h2>{dropdown}'
        f'</div>'
    )


# ---------------------------------------------------------------------------
# Vulnerability exploitation lifecycle chart
# ---------------------------------------------------------------------------

_LC_STAGES = [
    ("unknown", "Exploits Unknown",      "Software composition analysis has identified one or more known vulnerabilities."),
    ("exists",  "Exploits Exist",        "Available threat intelligence telemetry has confirmed that the reported vulnerabilities are actively being exploited by malicious actors."),
    ("malware", "Exploited by Malware",  "Available threat intelligence telemetry has confirmed that the reported vulnerabilities are actively being exploited by malicious actors. Malware code that propagates through these vulnerabilities has been created."),
    ("mandate", "Patching Mandated",     "Vulnerabilities are in the CISA Known Exploited Vulnerability (KEV) catalog."),
]
_LC_FLAG_MAP = {"MANDATE": "mandate", "MALWARE": "malware", "EXISTS": "exists"}


def _vuln_lifecycle_chart(packages, plan):
    scan_buckets  = {key: [] for key, *_ in _LC_STAGES}
    triaged_buckets = {key: [] for key, *_ in _LC_STAGES}
    fixed_buckets = {key: [] for key, *_ in _LC_STAGES}
    # Verdicts that drop a CVE out of the funnel at the *triaged* stage (not real / not applicable).
    DROP_AT_TRIAGE = {"FALSE_POSITIVE", "NOT_CVE"}

    # Collect EVERY scanner-reported CVE — the chart's first stage is "Scan results", i.e. the raw
    # scanner output, so it must show up as soon as the scanner reports a CVE (before any triage).
    # Triage and remediation only *narrow* the later stages; they never gate the scan stage. Dedupe
    # the same CVE across package versions by worst state.
    cve_winner = {}  # cve_id -> (pkg, finding)
    for pkg in packages:
        for f in pkg.get("findings", []):
            if f.get("type") != "vulnerability":
                continue
            cve_id = f.get("id")
            if not cve_id:
                continue
            existing = cve_winner.get(cve_id)
            if existing is None or _finding_activity_score(f) < _finding_activity_score(existing[1]):
                cve_winner[cve_id] = (pkg, f)

    for cve_id, (pkg, f) in cve_winner.items():
        flags      = set((f.get("assessment") or {}).get("exploit") or [])
        score      = _effective_cvss(f)
        triage     = f.get("triage") or {}
        rem        = f.get("remediation") or {}
        fix        = triage.get("fix_version_revised") or triage.get("fix_version")
        reachable  = ((f.get("assessment") or {}).get("reachability") or {}).get("state")
        entry = {
            "id":         cve_id,
            "score":      score,
            "fixable":    bool(fix),
            "fix":        fix,
            "anchor":     _pkg_anchor(pkg.get("purl", ""), pkg.get("manifest_id", "")),
            "label":      f.get("label", ""),
            "verdict":    triage.get("verdict"),
            "adjustment": triage.get("severity_adjustment"),
            "notes":      triage.get("notes", ""),
            "rem_status": "deferred" if _develop_only_deferral(rem) else rem.get("status"),
            "exploit":    sorted(flags),
        }

        bucket = next((v for k, v in _LC_FLAG_MAP.items() if k in flags), "unknown")
        scan_buckets[bucket].append(entry)
        # Triaged stage: drop false-positives / not-applicable and not-reachable findings.
        if triage.get("verdict") not in DROP_AT_TRIAGE and reachable != "not_affected":
            triaged_buckets[bucket].append(entry)
            # "Remaining" = reachable and not closed out. An accepted risk is a closed
            # decision (like a fix), so it is excluded from remaining alongside resolved.
            if rem.get("status") not in ("resolved", "accepted_risk"):
                fixed_buckets[bucket].append(entry)

    scan_total    = sum(len(v) for v in scan_buckets.values())
    triaged_total = sum(len(v) for v in triaged_buckets.values())
    fixed_total   = sum(len(v) for v in fixed_buckets.values())
    accepted_total = sum(
        1 for v in triaged_buckets.values() for e in v if e["rem_status"] == "accepted_risk"
    )
    if scan_total == 0:
        return ""

    stems_html  = '<div class="lc-stem"></div>' * 4
    dots_html   = '<div class="lc-dot"></div>' * 4
    labels_html = "".join(
        f'<div class="lc-label-col">{_esc(lbl)}'
        f'<span class="warn-info" data-tip="{_esc(desc)}">{_ICONS["info"]}</span>'
        f'</div>'
        for _, lbl, desc in _LC_STAGES
    )

    # Stage availability mirrors the pipeline bar: a stage is selectable only when it isn't Pending
    # (real CVE verdicts / remediations), not just because `triaged_at` was stamped.
    has_triage, has_remediate = _stage_flags(packages, plan.get("analysis", {}).get("triage_scope"))
    # Default to the most-advanced view the report has reached.
    default_view  = "fixed" if has_remediate else "triaged" if has_triage else "scan"

    # Stage selector — same Stage dropdown styling as the Package Age chart (this chart has only the
    # pipeline-stage axis, so just the dropdown; no Security/Staleness segmented control).
    def _stage_opt(view, label, enabled):
        sel = " selected" if view == default_view else ""
        dis = "" if enabled else " disabled"
        return f'<option value="{view}"{sel}{dis}>{_esc(label)}</option>'

    stage_select = (
        '<div class="age-controls">'
        '<label class="age-stage">Stage '
        '<select id="lc-stage-select" aria-label="Vulnerability lifecycle stage">'
        + _stage_opt("scan", "Scan results", True)
        + _stage_opt("triaged", "After triage", has_triage)
        + _stage_opt("fixed", "After fixing", has_remediate)
        + '</select></label></div>'
    )

    def _buckets_to_js(buckets):
        out = {}
        for key, *_ in _LC_STAGES:
            entries = sorted(buckets[key], key=lambda e: e["score"] or 0, reverse=True)
            out[key] = entries
        return out

    data_js = json.dumps({
        "scan":    _buckets_to_js(scan_buckets),
        "triaged": _buckets_to_js(triaged_buckets),
        "fixed":   _buckets_to_js(fixed_buckets),
        "subtitles": {
            "scan":    f"{scan_total} Vulnerabilit{'y' if scan_total == 1 else 'ies'}",
            "triaged": f"{triaged_total} Reachable Vulnerabilit{'y' if triaged_total == 1 else 'ies'}",
            "fixed":   (
                f"{fixed_total} Remaining Vulnerabilit{'y' if fixed_total == 1 else 'ies'}"
                + (f" · {accepted_total} Accepted" if accepted_total else "")
            ),
        },
    }).replace('</', '<\\/')

    js = (
        "(function(){"
        f"const LC={data_js};"
        "const stageKeys=['unknown','exists','malware','mandate'];"
        "function sevCls(s){if(s==null)return 'l';return s>=9?'c':s>=7?'h':s>=4?'m':'l';}"
        "function sevLbl(s){if(s==null)return '?';return s>=9?'C':s>=7?'H':s>=4?'M':'L';}"
        "function sevFull(s){if(s==null)return 'UNKNOWN';return s>=9?'CRITICAL':s>=7?'HIGH':s>=4?'MEDIUM':'LOW';}"
        # Escape untrusted plan/advisory text (CVE id, summary label, triage notes, fix version) before
        # it goes into innerHTML: these come from third-party package/advisory metadata. Every other
        # tooltip in the report escapes; this chart's did not -- advisory text with '<' broke the markup
        # and crafted text was injectable.
        "function esc(s){return String(s==null?'':s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/\"/g,'&quot;');}"

        # Build tip data keyed by CVE ID from all entries across all views
        "const TD={};"
        "['scan','triaged','fixed'].forEach(v=>Object.values(LC[v]).forEach(arr=>arr.forEach(e=>{TD[e.id]=e;})));"

        # Tooltip element
        "const tip=document.getElementById('lc-tip');"
        # Reparent to <body> so the fixed tooltip is a clean top-level compositor layer.
        "if(tip&&tip.parentNode!==document.body)document.body.appendChild(tip);"
        # Positioning is rAF-throttled so we do at most one style write per frame instead of one per
        # raw mousemove — keeps the tooltip smooth once the virtualized deck has grown the DOM.
        "let lcRaf=0,lcE=null;"
        "function _lcPlace(){lcRaf=0;if(!lcE)return;var e=lcE;var x=e.clientX+14,y=e.clientY-10;"
        "if(x+310>window.innerWidth)x=e.clientX-314;"
        # translate3d = compositor-only move (no layout/paint of the large tree that left/top forces)
        "tip.style.transform='translate3d('+x+'px,'+y+'px,0)';}"
        "function hideTip(){tip.style.display='none';if(lcRaf){cancelAnimationFrame(lcRaf);lcRaf=0;}lcE=null;}"
        "function moveTip(e){lcE=e;if(!lcRaf)lcRaf=requestAnimationFrame(_lcPlace);}"
        "function showTip(d,ev){"
        "const sc=sevCls(d.score),sl=sevFull(d.score);"
        "let h='<div class=\"lc-tip-head lc-tip-head-'+sc+'\">SEVERITY LEVEL '+sl+'</div>';"
        "h+='<div class=\"lc-tip-body\">';"
        "h+='<div class=\"lc-tip-cve\">'+esc(d.id)+'</div>';"
        "if(d.label)h+='<div class=\"lc-tip-label\">'+esc(d.label)+'</div>';"
        "h+='<hr class=\"lc-tip-sep\">';"
        "if(d.score!=null)h+=row('CVSS Score',d.score.toFixed(1));"
        "if(d.exploit&&d.exploit.length){const em={EXISTS:'Exploit exists',MALWARE:'Exploited by malware',MANDATE:'Patching mandated'};"
        "h+=row('Exploit',d.exploit.map(f=>em[f]||esc(f)).join(' · '));}"
        "if(d.fix)h+=row('Fix version',esc(d.fix));"
        "if(d.verdict){"
        "h+='<hr class=\"lc-tip-sep\">';"
        "let vl=esc(d.verdict);if(d.adjustment&&d.adjustment!=='UNCHANGED')vl+=' · '+esc(d.adjustment);"
        "h+=row('Triage',vl);"
        "if(d.notes){const n=d.notes.length>130?d.notes.slice(0,130)+'…':d.notes;"
        "h+='<div class=\"lc-tip-notes\">'+esc(n)+'</div>';}}"
        "if(d.rem_status){"
        "h+='<hr class=\"lc-tip-sep\">';"
        "const rm={resolved:window.RL_ICO.resolved+' Resolved',accepted_risk:'Accepted risk',blocked:window.RL_ICO.blocked+' Blocked',skipped:'Skipped',deferred:'Deferred'};"
        "h+=row('Remediation',rm[d.rem_status]||esc(d.rem_status));}"
        "h+='</div>';"
        "tip.innerHTML=h;lcE=ev;_lcPlace();tip.style.display='block';}"
        "function row(k,v){return '<div class=\"lc-tip-row\"><span class=\"lc-tip-key\">'+k+':</span><span class=\"lc-tip-val\">'+v+'</span></div>';}"

        # Render boxes and attach tip listeners
        "function attachTip(){"
        "document.querySelectorAll('#lc-boxes .lc-cve-id').forEach(a=>{"
        "const d=TD[a.dataset.cid];if(!d)return;"
        "a.addEventListener('mouseenter',ev=>showTip(d,ev));"
        "a.addEventListener('mouseleave',hideTip);"
        "a.addEventListener('mousemove',moveTip);});}"
        "function renderBoxes(view){"
        "const buckets=LC[view];"
        "let html='';"
        "for(const key of stageKeys){"
        "const entries=buckets[key],cnt=entries.length,"
        "fixCnt=entries.filter(e=>e.fixable).length;"
        "if(cnt===0){html+='<div class=\"lc-box lc-box-empty\"><div class=\"lc-none\">None</div></div>';continue;}"
        "let inner='<div class=\"lc-count\">'+cnt+' <span class=\"lc-fix\">('+fixCnt+' Fixable)</span></div>';"
        "entries.slice(0,5).forEach(e=>{"
        "const sc=sevCls(e.score),sl=sevLbl(e.score);"
        "inner+='<div class=\"lc-cve-row\">"
        "<span class=\"lc-sev lc-sev-'+sc+'\">'+sl+'</span>"
        "<a class=\"lc-cve-id\" data-cid=\"'+esc(e.id)+'\" href=\"#'+e.anchor+'\">'+esc(e.id)+'</a></div>';});"
        "if(entries.length>5)inner+='<div class=\"lc-more\">+'+(entries.length-5)+' more</div>';"
        "html+='<div class=\"lc-box\">'+inner+'</div>';}"
        "document.getElementById('lc-boxes').innerHTML=html;"
        "document.getElementById('lc-subtitle').textContent=LC.subtitles[view];"
        "attachTip();}"
        "var lcSel=document.getElementById('lc-stage-select');"
        "if(lcSel)lcSel.addEventListener('change',function(){renderBoxes(this.value);});"
        f"renderBoxes('{default_view}');"
        "})();"
    )

    return (
        '<div class="age-card">'
        '<div class="age-card-head">'
        '<span class="age-card-title">Vulnerability Lifecycle</span>'
        '<span class="age-card-sep">|</span>'
        '<span id="lc-subtitle" class="age-card-median"></span>'
        + stage_select
        + '</div>'
        + '<div class="age-card-body">'
        + '<div class="lc-chart">'
        + '<div class="lc-row-boxes" id="lc-boxes"></div>'
        + f'<div class="lc-row-stems">{stems_html}</div>'
        + f'<div class="lc-row-axis"><div class="lc-dots">{dots_html}</div></div>'
        + f'<div class="lc-row-labels">{labels_html}</div>'
        + '</div>'
        + '</div>'
        + '</div>'
        + f'<script>{js}</script>'
    )


# ---------------------------------------------------------------------------
# Package age chart
# ---------------------------------------------------------------------------

_AGE_CATEGORIES = ["licenses", "secrets", "vulnerabilities", "hardening", "tampering", "malware"]
_AGE_CAT_LABELS = {
    "vulnerabilities": "Vulnerabilities",
    "malware":         "Malware",
    "secrets":         "Secrets",
    "licenses":        "Licenses",
    "hardening":       "Hardening",
    "tampering":       "Tampering",
}
_MONTHS = ["January","February","March","April","May","June","July",
           "August","September","October","November","December"]


_AGE_LENSES = ("scan", "triaged", "fixed")


def _package_age_chart(packages, plan):
    from collections import defaultdict

    year_counts  = defaultdict(int)
    # year_cats[lens][year][cat] = {"warn": n, "fail": n}
    year_cats    = {lens: defaultdict(lambda: defaultdict(lambda: {"warn": 0, "fail": 0}))
                    for lens in _AGE_LENSES}
    all_dates    = []
    unknown      = 0

    for pkg in packages:
        pub = pkg.get("published") or ""
        try:
            year = int(pub[:4])
            if year < 1970 or year > 2100:
                raise ValueError
        except (ValueError, TypeError):
            unknown += 1
            continue
        year_counts[year] += 1
        all_dates.append(pub)
        for cat in _AGE_CATEGORIES:
            for lens in _AGE_LENSES:
                status = _effective_category_status(pkg, cat, lens)
                if status == "fail":
                    year_cats[lens][year][cat]["fail"] += 1
                elif status == "warning":
                    year_cats[lens][year][cat]["warn"] += 1

    if not year_counts:
        return ""

    # Operational-risk aggregates (independent of the findings lenses): per installed-year staleness.
    # The Staleness view conveys drift by recoloring the installed-version bars on a freshness
    # gradient (old release-year cohorts -> red), on the same single y-axis as every other view.
    oprisk_year = defaultdict(lambda: {"total": 0, "behind": 0, "maj": 0, "min": 0, "pat": 0})
    days_behind_list = []
    any_oprisk = False
    for pkg in packages:
        op = pkg.get("op_risk") or {}
        if op.get("latest"):
            any_oprisk = True
        pub = pkg.get("published") or ""
        try:
            iy = int(pub[:4])
            if not (1970 <= iy <= 2100):
                raise ValueError
        except (ValueError, TypeError):
            iy = None
        if iy is not None:
            oprisk_year[iy]["total"] += 1
            if op.get("behind"):
                oprisk_year[iy]["behind"] += 1
                if op.get("major_behind"):   oprisk_year[iy]["maj"] += 1
                elif op.get("minor_behind"): oprisk_year[iy]["min"] += 1
                elif op.get("patch_behind"): oprisk_year[iy]["pat"] += 1
        if op.get("behind") and op.get("days_behind") is not None:
            days_behind_list.append(op["days_behind"])

    behind_total = sum(d["behind"] for d in oprisk_year.values())
    pkgs_total   = sum(d["total"] for d in oprisk_year.values())
    med_days     = 0
    if days_behind_list:
        days_behind_list.sort()
        med_days = days_behind_list[len(days_behind_list) // 2]

    # Median release date
    all_dates.sort()
    mid_date = all_dates[len(all_dates) // 2]
    try:
        dt  = _parse_iso(mid_date)
        if dt is None: raise ValueError
        med_str = f"{_MONTHS[dt.month - 1]} {dt.year}"
        med_year = dt.year
    except Exception:
        total = sum(year_counts.values())
        target = total // 2 + 1
        cum = 0
        med_year = sorted(year_counts)[-1]
        for y in sorted(year_counts):
            cum += year_counts[y]
            if cum >= target:
                med_year = y
                break
        med_str = str(med_year)

    headline = f"50% of packages released before {med_str}"
    if unknown:
        headline += f" · {unknown} package{'s' if unknown != 1 else ''} with no release date"

    # SVG layout
    CHART_W, CHART_H = 900, 280
    PAD_L, PAD_R, PAD_T, PAD_B = 55, 20, 20, 45
    plot_w = CHART_W - PAD_L - PAD_R
    plot_h = CHART_H - PAD_T - PAD_B

    min_yr  = min(year_counts)
    max_yr  = max(year_counts)
    years   = list(range(min_yr, max_yr + 1))
    n_bars  = len(years)
    spacing = plot_w / n_bars
    bar_w   = max(4, int(spacing) - 2)

    max_count = max(year_counts.values())
    # Round up Y-axis to a nice ceiling
    nice_max = max_count
    for step in [1, 2, 5, 10, 20, 25, 50, 100, 200, 500, 1000, 2000, 5000]:
        nice_max = step * 5
        if nice_max >= max_count:
            break
    else:
        # max_count exceeds the largest step; round up to next multiple of 5000
        nice_max = ((max_count + 4999) // 5000) * 5000

    def bar_y(count):
        return PAD_T + plot_h - (count / nice_max * plot_h)

    # Gridlines + Y labels
    grid = ""
    for i in range(6):
        val = step * i
        y   = bar_y(val)
        grid += (
            f'<line x1="{PAD_L}" y1="{y:.1f}" x2="{CHART_W-PAD_R}" y2="{y:.1f}" '
            f'stroke="var(--border)" stroke-width="1" stroke-dasharray="4,3"/>'
            f'<text x="{PAD_L-6}" y="{y+4:.1f}" text-anchor="end" font-size="10" '
            f'fill="var(--text-muted)">{val}</text>'
        )

    # Axes
    axes = (
        f'<line x1="{PAD_L}" y1="{PAD_T}" x2="{PAD_L}" y2="{PAD_T+plot_h}" '
        f'stroke="var(--border)" stroke-width="1.5"/>'
        f'<line x1="{PAD_L}" y1="{PAD_T+plot_h}" x2="{CHART_W-PAD_R}" y2="{PAD_T+plot_h}" '
        f'stroke="var(--border)" stroke-width="1.5"/>'
        f'<text transform="rotate(-90)" x="{-(PAD_T+plot_h//2)}" y="14" '
        f'text-anchor="middle" font-size="10" fill="var(--text-muted)">Packages</text>'
    )

    # Bars + X labels + tooltip data
    bars = ""
    xlabels = ""
    tip_data = {}
    lens_totals = {lens: {"warn": 0, "fail": 0} for lens in _AGE_LENSES}
    show_every = max(1, n_bars // 20)

    for i, year in enumerate(years):
        cx  = PAD_L + (i + 0.5) * spacing
        cnt = year_counts.get(year, 0)
        if cnt:
            bh      = (cnt / nice_max) * plot_h
            bh_draw = max(bh, 4)             # minimum visible height
            bx      = cx - bar_w / 2
            by      = PAD_T + plot_h - bh_draw   # keep baseline fixed
            bars += (
                f'<rect class="age-bar" data-year="{year}" '
                f'x="{bx:.1f}" y="{by:.1f}" width="{bar_w}" height="{bh_draw:.1f}" '
                f'rx="2" fill="var(--text-heading)" opacity="0.85"/>'
            )
            bars += (
                f'<text class="age-bar-lbl" x="{cx:.1f}" y="{by-3:.1f}" text-anchor="middle" '
                f'font-size="9" fill="var(--text-muted)">{cnt}</text>'
            )
            lenses = {}
            for lens in _AGE_LENSES:
                cats = {
                    cat: dict(year_cats[lens][year][cat])
                    for cat in _AGE_CATEGORIES
                    if year_cats[lens][year][cat]["warn"] or year_cats[lens][year][cat]["fail"]
                }
                lenses[lens] = cats
                for v in cats.values():
                    lens_totals[lens]["warn"] += v["warn"]
                    lens_totals[lens]["fail"] += v["fail"]
            oy = oprisk_year.get(year, {"total": cnt, "behind": 0, "maj": 0, "min": 0, "pat": 0})
            tip_data[str(year)] = {
                "count": cnt, "lenses": lenses,
                "oprisk": {"behind": oy["behind"], "total": oy["total"],
                           "maj": oy["maj"], "min": oy["min"], "pat": oy["pat"]},
            }

        if i % show_every == 0:
            xlabels += (
                f'<text x="{cx:.1f}" y="{PAD_T+plot_h+16}" text-anchor="middle" '
                f'font-size="10" fill="var(--text-muted)">{year}</text>'
            )

    # Median marker
    med_svg = ""
    if med_year in years:
        try:
            _med_dt = _parse_iso(mid_date)
            if _med_dt is None: raise ValueError
            _med_frac = (_med_dt.month - 0.5) / 12
        except Exception:
            _med_frac = 0.5
        mx = PAD_L + (years.index(med_year) + _med_frac) * spacing
        med_svg = (
            # Triangle pointing down at top of plot
            f'<polygon points="{mx-5:.1f},{PAD_T-7} {mx+5:.1f},{PAD_T-7} {mx:.1f},{PAD_T-1}" '
            f'fill="var(--sev-h-bar)" pointer-events="none"/>'
            # Dotted line down to the axis (round caps make actual dots)
            f'<line x1="{mx:.1f}" y1="{PAD_T+1}" x2="{mx:.1f}" y2="{PAD_T+plot_h}" '
            f'stroke="var(--sev-h-bar)" stroke-width="1.5" stroke-dasharray="0.1,5" '
            f'stroke-linecap="round" opacity="0.7" pointer-events="none"/>'
        )

    # Staleness view: show ONLY the stale packages, stacked by how far behind they are
    # (patch=blue at the bottom, minor=orange, major=red on top). Heights are exact cumulative
    # positions on the shared y-axis, so segments meet perfectly (no min-height clamp -> no drift).
    # Drawn over the (transparented) total bars, which stay as the hover hitbox. Hidden elsewhere.
    baseline = PAD_T + plot_h
    stale_bars = ""
    for i, year in enumerate(years):
        oy = oprisk_year.get(year)
        if not oy or not oy.get("behind"):
            continue
        cx = PAD_L + (i + 0.5) * spacing
        bx = cx - bar_w / 2
        running = 0
        for key, color in (("pat", "var(--sev-l-bar)"), ("min", "var(--sev-h-bar)"), ("maj", "var(--sev-c-bar)")):
            n = oy.get(key, 0)
            if not n:
                continue
            y0 = baseline - running / nice_max * plot_h            # segment bottom
            running += n
            y1 = baseline - running / nice_max * plot_h            # segment top (= next bottom)
            stale_bars += (
                f'<rect x="{bx:.1f}" y="{y1:.2f}" width="{bar_w}" height="{y0 - y1:.2f}" '
                f'fill="{color}" pointer-events="none"/>'
            )
        # Count label on top of THIS bar — the number of stale packages (running == behind total).
        top = baseline - running / nice_max * plot_h
        stale_bars += (
            f'<text x="{cx:.1f}" y="{top - 3:.1f}" text-anchor="middle" '
            f'font-size="9" fill="var(--text-muted)">{running}</text>'
        )
    stale_g = f'<g class="age-stale" style="display:none">{stale_bars}</g>'

    svg = (
        # will-change:transform puts the SVG on its own compositor layer. An SVG is a single atomic
        # paint object, so without this the moving fixed tooltip (and the per-bar opacity transitions)
        # force the browser to re-rasterize the WHOLE chart every frame — the "entire bar chart flashes
        # green" seen with paint-flashing. On its own layer it's composited, not repainted.
        f'<svg viewBox="0 0 {CHART_W} {CHART_H}" width="100%" style="display:block;overflow:visible;will-change:transform">'
        f'{grid}{axes}{bars}{stale_g}{xlabels}{med_svg}'
        f'</svg>'
    )

    # Stage availability mirrors the pipeline bar: a stage is selectable only when it isn't Pending
    # (real CVE verdicts / remediations), not just because `triaged_at` was stamped.
    has_triage, has_remediate = _stage_flags(packages, plan.get("analysis", {}).get("triage_scope"))
    # Default to the most-advanced view the report has reached.
    default_view  = "fixed" if has_remediate else "triaged" if has_triage else "scan"

    # Controls live BELOW the chart: a two-way segmented control (Security vs Staleness) plus a
    # Stage dropdown that refines the Security view across pipeline stages (hidden under Staleness).
    def _stage_opt(val, label, enabled):
        sel = " selected" if val == default_view else ""
        dis = "" if enabled else " disabled"
        return f'<option value="{val}"{sel}{dis}>{_esc(label)}</option>'

    stage_select = (
        '<label class="age-stage">Stage '
        '<select id="age-stage-select" aria-label="Risk pipeline stage">'
        + _stage_opt("scan", "Scan results", True)
        + _stage_opt("triaged", "After triage", has_triage)
        + _stage_opt("fixed", "After fixing", has_remediate)
        + '</select></label>'
    )
    stale_dis   = "" if any_oprisk else " disabled"
    stale_title = "" if any_oprisk else ' title="Version exploration has not been run yet"'
    controls_html = (
        '<div class="age-controls">'
        '<div class="age-seg" role="tablist" aria-label="Chart view" data-active="1">'
        '<span class="age-seg-thumb" aria-hidden="true"></span>'
        '<button type="button" class="age-seg-btn" data-ageprimary="staleness" '
        f'role="tab" aria-selected="false"{stale_dis}{stale_title}>Staleness</button>'
        '<button type="button" class="age-seg-btn active" data-ageprimary="security" '
        'role="tab" aria-selected="true">Security</button>'
        '</div>'
        f'{stage_select}'
        '</div>'
    )

    data_js     = json.dumps(tip_data).replace('</', '<\\/')
    cat_lbl_js  = json.dumps(_AGE_CAT_LABELS).replace('</', '<\\/')
    totals_js   = json.dumps(lens_totals).replace('</', '<\\/')
    js = (
        "(function(){"
        f"const D={data_js},L={cat_lbl_js},LT={totals_js};"
        f"const OPR={{behind:{behind_total},total:{pkgs_total},medDays:{med_days}}};"
        f"let view='{default_view}';"
        "const tip=document.getElementById('age-tip');"
        # Reparent to <body> so the fixed tooltip is a clean top-level compositor layer (like the other
        # report tooltips) — moving it via transform then composites instead of repainting the chart.
        "if(tip&&tip.parentNode!==document.body)document.body.appendChild(tip);"
        "const summary=document.getElementById('age-lens-summary');"
        "function icon(type,n){return type==='fail'"
        "?'<span style=\"color:var(--sev-c-text)\">&#10060; '+n+' REJECTED</span>'"
        ":'<span style=\"color:var(--sev-h-text)\">&#9888;&#65039; '+n+' WARNING</span>';}"
        "function renderSummary(){"
        "if(view==='oprisk'){if(!OPR.behind){summary.innerHTML='<span style=\"color:var(--sev-pass-text,#3fb950)\">All packages at latest</span>';return;}"
        "var pct=OPR.total?Math.round(OPR.behind/OPR.total*100):0;"
        "var s='<span style=\"color:var(--sev-h-text)\">'+pct+'% behind latest</span>';"
        "if(OPR.medDays)s+=' <span style=\"color:var(--text-muted)\">&middot; median '+OPR.medDays+' days behind</span>';"
        "summary.innerHTML=s;return;}"
        "const t=LT[view]||{warn:0,fail:0};"
        "if(!t.fail&&!t.warn){summary.innerHTML='<span style=\"color:var(--sev-pass-text,#3fb950)\">No package findings</span>';return;}"
        "const parts=[];if(t.fail)parts.push(icon('fail',t.fail));if(t.warn)parts.push(icon('warn',t.warn));"
        "summary.innerHTML=parts.join('&nbsp;&nbsp;');}"
        "function applyView(){var op=view==='oprisk';"
        # Staleness: hide the total bars' fill (keep them as a transparent full-height hover hitbox)
        # and their total-count labels; the .age-stale group (stale segments + their own count labels
        # sitting on top of each stale stack) + legend become the visible content.
        "document.querySelectorAll('.age-stale').forEach(function(g){g.style.display=op?'':'none';});"
        "var lg=document.getElementById('age-legend');if(lg)lg.style.display=op?'':'none';"
        "document.querySelectorAll('.age-bar-lbl').forEach(function(t){t.style.display=op?'none':'';});"
        "document.querySelectorAll('.age-bar').forEach(function(b){"
        # Staleness: full bars become DASHED OUTLINES (the per-year cohort), so the distribution is
        # visible even when nothing is stale; the .age-stale segments fill the behind portion on top.
        "if(op){b.setAttribute('fill','transparent');b.setAttribute('pointer-events','all');"
        "b.setAttribute('stroke','var(--text-muted)');b.setAttribute('stroke-width','1');b.setAttribute('stroke-dasharray','3,3');}"
        "else{b.setAttribute('fill','var(--text-heading)');b.removeAttribute('pointer-events');"
        "b.removeAttribute('stroke');b.removeAttribute('stroke-dasharray');}});}"
        # Two-level control: segmented Security/Staleness + a Stage dropdown (refines Security).
        "const seg=document.querySelectorAll('.age-seg-btn');"
        "const stageSel=document.getElementById('age-stage-select');"
        "const stageWrap=stageSel?stageSel.closest('.age-stage'):null;"
        "let primary='security';"
        "function syncView(){var stale=(primary==='staleness');"
        "view=stale?'oprisk':(stageSel?stageSel.value:'scan');"
        "if(stageSel)stageSel.disabled=stale;"               # stage is meaningless in Staleness -> show it disabled
        "if(stageWrap)stageWrap.classList.toggle('is-disabled',stale);"
        "renderSummary();applyView();}"
        "seg.forEach(function(b){b.addEventListener('click',function(){"
        "if(this.hasAttribute('disabled'))return;primary=this.dataset.ageprimary;"
        "var box=this.closest('.age-seg');if(box)box.dataset.active=Array.prototype.indexOf.call(seg,this);"  # slide the thumb
        "seg.forEach(function(x){var on=x===b;x.classList.toggle('active',on);x.setAttribute('aria-selected',on?'true':'false');});"
        "syncView();});});"
        "if(stageSel)stageSel.addEventListener('change',function(){if(primary==='security')syncView();});"
        "syncView();"
        # Tooltip positioning is rAF-throttled and reads the tip height ONCE per hover (cached in
        # tipH), never per mousemove. Reading offsetHeight on every move forced a synchronous
        # document reflow — cheap on a clean DOM, but expensive once the virtualized findings deck
        # has mounted cards and dirtied layout, which is why the lag only showed after scrolling.
        # tipH is a fixed height ESTIMATE, never measured: reading tip.offsetHeight after each
        # innerHTML rebuild forced a full synchronous reflow of the (large, virtualized) DOM on every
        # bar the cursor crossed. The value only decides whether to flip the tip above the cursor near
        # the viewport bottom, so an estimate is fine — worst case it flips a touch early.
        "let tipH=300,rafId=0,lastE=null;"
        "function _agePlace(){rafId=0;if(!lastE)return;var e=lastE;"
        "var x=e.clientX+14,y=e.clientY-10;"
        "if(x+260>window.innerWidth)x=e.clientX-264;"
        "if(y+tipH>window.innerHeight)y=e.clientY-tipH-4;"
        # translate3d moves the tip on the compositor — no per-frame layout/paint of the (large,
        # virtualized) tree, which left/top would force. This is what keeps the follow smooth.
        "tip.style.transform='translate3d('+x+'px,'+y+'px,0)';}"
        "function _ageOnMove(e){lastE=e;if(!rafId)rafId=requestAnimationFrame(_agePlace);}"
        "function _ageShow(el,h){tip.innerHTML=h;tip.style.display='block';_agePlace();}"
        "document.querySelectorAll('.age-bar').forEach(b=>{"
        "b.addEventListener('mouseenter',function(ev){"
        "const d=D[this.dataset.year];if(!d)return;lastE=ev;"
        "let h='<div class=\"age-tip-year\">Year '+this.dataset.year+'</div>';"
        "h+='<div class=\"age-tip-count\"><strong>'+d.count+' Package'+(d.count!==1?'s':'')+ ' Released</strong></div>';"
        "if(view==='oprisk'){const o=d.oprisk||{behind:0,total:d.count,maj:0,min:0,pat:0,latest:0};"
        "h+='<hr class=\"age-tip-sep\">';"
        "if(o.behind){h+='<div class=\"age-tip-label\">'+o.behind+' of '+o.total+' behind latest</div>';"
        "h+='<table class=\"age-tip-table\">';"
        "if(o.maj)h+='<tr><td>Major behind</td><td>&#8594;</td><td><strong>'+o.maj+'</strong></td></tr>';"
        "if(o.min)h+='<tr><td>Minor behind</td><td>&#8594;</td><td><strong>'+o.min+'</strong></td></tr>';"
        "if(o.pat)h+='<tr><td>Patch behind</td><td>&#8594;</td><td><strong>'+o.pat+'</strong></td></tr>';"
        "if(o.total-o.behind>0)h+='<tr><td>Up to date</td><td>&#8594;</td><td><strong>'+(o.total-o.behind)+'</strong></td></tr>';"
        "h+='</table>';}else{h+='<div class=\"age-tip-label\">All '+o.total+' up to date</div>';}"
        "_ageShow(this,h);return;}"
        "const cats=Object.entries((d.lenses&&d.lenses[view])||{});"
        "if(cats.length){h+='<hr class=\"age-tip-sep\">';"
        "h+='<div class=\"age-tip-label\">Packages with findings:</div>';"
        "h+='<table class=\"age-tip-table\">';"
        "for(const[cat,v]of cats){"
        "const tot=v.warn+v.fail,right=v.fail?icon('fail',v.fail):icon('warn',v.warn);"
        "h+='<tr><td>'+L[cat]+': <strong>'+tot+'</strong></td><td>&#8594;</td><td>'+right+'</td></tr>';}"
        "h+='</table>';}"
        "else{var vl={scan:'in scan results',triaged:'after triage',fixed:'after fixing'}[view]||'in this view';"
        "h+='<hr class=\"age-tip-sep\"><div class=\"age-tip-label\">No findings '+vl+'</div>';}"
        "_ageShow(this,h);});"
        "b.addEventListener('mouseleave',function(){tip.style.display='none';"
        "if(rafId){cancelAnimationFrame(rafId);rafId=0;}lastE=null;});"
        "b.addEventListener('mousemove',_ageOnMove);});})();"
    )

    return (
        f'<div class="age-card">'
        f'<div class="age-card-head">'
        f'<span class="age-card-title">Package Age</span>'
        f'<span class="age-card-sep">|</span>'
        f'<span class="age-card-median">'
        f'<svg width="10" height="10" style="vertical-align:middle;margin-right:6px;flex-shrink:0">'
        f'<polygon points="0,1 10,1 5,8" fill="var(--sev-h-bar)"/>'
        f'</svg>'
        f'{_esc(headline)}</span>'
        f'<span class="age-card-sep">|</span>'
        f'<span id="age-lens-summary" class="age-card-median"></span>'
        f'{controls_html}'
        f'</div>'
        f'<div class="age-card-body">{svg}'
        f'<div class="age-tip" id="age-tip"></div>'
        f'<div class="age-legend" id="age-legend" style="display:none">'
        f'<span class="age-leg"><i style="background:var(--sev-c-bar)"></i>Major behind</span>'
        f'<span class="age-leg"><i style="background:var(--sev-h-bar)"></i>Minor behind</span>'
        f'<span class="age-leg"><i style="background:var(--sev-l-bar)"></i>Patch behind</span>'
        f'</div>'
        f'</div>'
        f'</div>'
        f'<script>{js}</script>'
    )


# ---------------------------------------------------------------------------
# License compliance card
# ---------------------------------------------------------------------------

# Families rl-protect can report, in severity order (worst first).
# "clean" families are not listed in the warnings table.
_LIC_CLEAN = frozenset({"permissive", "public-domain"})
_LIC_SEVERITY_ORDER = [
    "proprietary", "non-commercial", "shareware", "freemium",
    "copyleft", "weak-copyleft", "freeware", "unknown",
]
_LIC_DISPLAY = {
    "public-domain":  "Public Domain",
    "permissive":     "Permissive",
    "weak-copyleft":  "Weak Copyleft",
    "copyleft":       "Copyleft",
    "freeware":       "Freeware",
    "shareware":      "Shareware",
    "freemium":       "Freemium",
    "non-commercial": "Non-Commercial",
    "proprietary":    "Proprietary",
    "unknown":        "Unknown",
}


def _lic_family(license_str):
    if not license_str:
        return "unknown"
    family = license_str.split(" (")[0].strip().lower().replace(" ", "-")
    # Whitelist to [a-z0-9-]. `family` comes from untrusted package license metadata and is
    # interpolated raw into CSS class names (lic-seg-{fam}/lic-dot-{fam}) and a display label; a
    # crafted license like `x"><script>` would otherwise break out. Every real family is already in
    # this charset, so legitimate values are unchanged; a hostile one collapses to a harmless token.
    family = re.sub(r"[^a-z0-9-]", "", family)
    return family or "unknown"


def _has_lic_issue(pkg):
    fam = _lic_family(pkg.get("license") or "")
    return fam not in _LIC_CLEAN and fam != "unknown"


def _lic_sort_key(family):
    if family in _LIC_CLEAN:
        return (0, family)
    if family == "unknown":
        return (2, "")
    try:
        return (1, _LIC_SEVERITY_ORDER.index(family))
    except ValueError:
        return (1, len(_LIC_SEVERITY_ORDER))


def _license_compliance_card(packages, linked_purls=None, reverse_deps=None):
    from collections import Counter, defaultdict
    if not packages:
        return ""

    _rd     = reverse_deps or {}
    _lp     = linked_purls or set()
    family_counts: Counter = Counter()
    problematic: dict[str, list] = defaultdict(list)

    for pkg in packages:
        lic    = pkg.get("license") or ""
        family = _lic_family(lic)
        family_counts[family] += 1
        if family not in _LIC_CLEAN and family != "unknown":
            purl      = pkg.get("purl", "")
            sp        = short_purl(purl)
            spdx      = lic.split(" (", 1)[1].rstrip(")") if " (" in lic else ""
            is_trans   = sp in _rd
            icon       = _ICONS["link"] if is_trans else _ICONS["package"]
            href       = f"#{_pkg_anchor(purl, pkg.get('manifest_id',''))}" if purl in _lp else None
            problematic[family].append((sp, spdx, href, icon))

    ordered_fams = sorted(family_counts, key=_lic_sort_key)

    bar_segs = "".join(
        f'<div class="lic-seg-{fam}" style="flex:{family_counts[fam]}"></div>'
        for fam in ordered_fams
    )
    bar_html = f'<div class="lic-bar">{bar_segs}</div>'

    chips = []
    for fam in ordered_fams:
        label = _LIC_DISPLAY.get(fam, fam.replace("-", " ").title())
        chips.append(f'<span class="lic-dot lic-dot-{fam}"></span>&nbsp;{family_counts[fam]} {_esc(label)}')
    stats_html = (
        '<div class="lic-stats">'
        + '<span class="lic-stat-sep">·</span>'.join(chips)
        + '</div>'
    )

    warn_count = sum(len(v) for v in problematic.values())
    subtitle   = (
        f"{warn_count} package{'s' if warn_count != 1 else ''} require attention"
        if warn_count else "No license issues found"
    )

    warn_html = ""
    if problematic:
        rows = []
        for fam in sorted(problematic, key=_lic_sort_key):
            label = _LIC_DISPLAY.get(fam, fam.replace("-", " ").title())
            rows.append(
                f'<tr class="lic-group-row"><td colspan="2">'
                f'<span class="lic-dot lic-dot-{fam}"></span>&nbsp;{_esc(label)}'
                f'</td></tr>'
            )
            for name, spdx, href, icon in problematic[fam]:
                name_html = _a(href, _code(name)) if href else _code(name)
                lic_html  = f'<span class="lic-lic-tag">{_esc(spdx)}</span>' if spdx else ""
                rows.append(
                    f'<tr>'
                    f'<td><span class="rl-iconcell">{icon} {name_html}</span></td>'
                    f'<td class="lic-col">{lic_html}</td>'
                    f'</tr>'
                )
        warn_html = (
            f'<table class="pkg-table lic-table">'
            f'<thead><tr><th>Package</th><th>License</th></tr></thead>'
            f'<tbody>{"".join(rows)}</tbody>'
            f'</table>'
        )

    return (
        f'<div class="age-card">'
        f'<div class="age-card-head">'
        f'<span class="age-card-title">License Compliance</span>'
        f'<span class="age-card-sep">|</span>'
        f'<span class="age-card-median">{_esc(subtitle)}</span>'
        f'</div>'
        f'<div class="age-card-body">'
        + bar_html + stats_html + warn_html
        + '</div></div>'
    )


# ---------------------------------------------------------------------------
# Expanded template
# ---------------------------------------------------------------------------

_BEHAVIOR_REVIEW_MODULE = None
_PLAN_MODULE = None


def _target_choices() -> dict:
    global _PLAN_MODULE
    if _PLAN_MODULE is None:
        try:
            import importlib.util
            spec = importlib.util.spec_from_file_location(
                "_plan_for_report", os.path.join(os.path.dirname(os.path.abspath(__file__)), "plan.py"))
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            _PLAN_MODULE = mod
        except Exception:  # without plan.py the editor's pickers offer only the profile's own values
            _PLAN_MODULE = False
    choices = getattr(_PLAN_MODULE, "TARGET_CHOICES", None) or {}
    return {key: list(values) for key, values in choices.items()}


def _behavior_review():
    """behavior-review.py (sibling script): the three behavior tiers over the vendored prevalence
    data, so the Upgrade Actions row states what actually needs a human. Loaded once; a missing
    module leaves every row without a tier line rather than failing the render."""
    global _BEHAVIOR_REVIEW_MODULE
    if _BEHAVIOR_REVIEW_MODULE is None:
        try:
            import importlib.util
            spec = importlib.util.spec_from_file_location(
                "_behavior_review_for_report",
                os.path.join(os.path.dirname(os.path.abspath(__file__)), "behavior-review.py"))
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            _BEHAVIOR_REVIEW_MODULE = mod
        except Exception:
            _BEHAVIOR_REVIEW_MODULE = False
    return _BEHAVIOR_REVIEW_MODULE or None


_VERSION_LABEL_RANK = {"dev": 0, "a": 2, "alpha": 2, "b": 3, "beta": 3, "pre": 4, "preview": 4,
                       "c": 5, "rc": 5, "cr": 5, "post": 7, "rev": 7}
_VERSION_RELEASE_RANK = 6
_VERSION_UNKNOWN_LABEL_RANK = 1


def _version_key(version):
    """(epoch, every numeric part, label rank, label numbers) - dev < alpha < beta < rc < release <
    post, a fourth part counts (2.2.6.4 > 2.2.6); None when no numeric core is found."""
    text = str(version or "").strip()
    epoch_match = re.match(r"^(\d+)!(.*)$", text)
    epoch = int(epoch_match.group(1)) if epoch_match else 0
    match = re.match(r"^\D*?(\d+(?:\.\d+)*)(.*)$", epoch_match.group(2) if epoch_match else text)
    if not match:
        return None
    parts = tuple(int(part) for part in match.group(1).split("."))
    tail = match.group(2).split("+", 1)[0]
    label = re.search(r"[A-Za-z]+", tail)
    if not label and re.match(r"^-\d", tail):
        return epoch, parts, _VERSION_UNKNOWN_LABEL_RANK, tuple(int(number) for number in re.findall(r"\d+", tail))
    if not label:
        return epoch, parts, _VERSION_RELEASE_RANK, ()
    rank = _VERSION_LABEL_RANK.get(label.group(0).lower(), _VERSION_UNKNOWN_LABEL_RANK)
    return epoch, parts, rank, tuple(int(number) for number in re.findall(r"\d+", tail))


def _padded_version_key(key, width):
    return key[0], key[1] + (0,) * (width - len(key[1])), key[2], key[3]


_MAVEN_QUALIFIER_RANK = {"alpha": 0, "a": 0, "beta": 1, "b": 1, "milestone": 2, "m": 2, "rc": 3, "cr": 3,
                         "snapshot": 4, "ga": 5, "final": 5, "release": 5, "sp": 6}


def _maven_version_key(version):
    tokens = re.findall(r"\d+|[a-z]+", str(version or "").lower())
    numbers = []
    while tokens and tokens[0].isdigit():
        numbers.append(int(tokens.pop(0)))
    if not numbers:
        return None
    while len(numbers) > 1 and numbers[-1] == 0:
        numbers.pop()
    rank, qualifier_number = 5, 0
    if tokens and tokens[0] in _MAVEN_QUALIFIER_RANK:
        rank = _MAVEN_QUALIFIER_RANK[tokens.pop(0)]
        if tokens and tokens[0].isdigit():
            qualifier_number = int(tokens.pop(0))
    flavour = "-".join(token for token in tokens if not token.isdigit())
    build = tuple(int(token) for token in tokens if token.isdigit())
    return tuple(numbers), rank, qualifier_number, flavour, build


def _maven_version_newer_than(target, current):
    new, cur = _maven_version_key(target), _maven_version_key(current)
    if new is None or cur is None:
        return True
    if new[3] != cur[3]:
        return False
    pad = max(len(new[0]), len(cur[0]))
    return ((new[0] + (0,) * (pad - len(new[0])), new[1], new[2], new[4])
            > (cur[0] + (0,) * (pad - len(cur[0])), cur[1], cur[2], cur[4]))


def _version_sort_key(version, ecosystem=""):
    if ecosystem == "maven":
        key = _maven_version_key(version)
        return (0,) if key is None else (1, key[0] + (0,) * (8 - len(key[0])), key[1], key[2], key[4], key[3])
    key = _version_key(version)
    return (0,) if key is None else (1,) + _padded_version_key(key, max(8, len(key[1])))


def _purl_ecosystem(purl):
    return str(purl or "").split(":", 1)[-1].split("/", 1)[0].lower()


def _version_newer_than(target, current, ecosystem=""):
    """True when target is a newer version than current (epoch, padded parts, then the label rank,
    then the label numbers); an unparsable side never blocks."""
    if ecosystem == "maven":
        return _maven_version_newer_than(target, current)
    new, cur = _version_key(target), _version_key(current)
    if new is None or cur is None:
        return True
    pad = max(len(new[1]), len(cur[1]))
    return _padded_version_key(new, pad) > _padded_version_key(cur, pad)


def _major_change(current, target):
    """The breaking axis: the leading integer differs, or both are 0.x and the minor differs."""
    cur = re.match(r"^\D*(\d+)(?:\.(\d+))?", str(current or ""))
    new = re.match(r"^\D*(\d+)(?:\.(\d+))?", str(target or ""))
    if not (cur and new):
        return False
    if cur.group(1) != new.group(1):
        return True
    return cur.group(1) == "0" and cur.group(2) is not None and new.group(2) is not None and cur.group(2) != new.group(2)


def _upgrade_row_bits(purl, cur, rec):
    """The summary bits after "resolves N findings": the behaviors that need a human (review tier),
    the ones still to be judged, and a major-version note - or nothing, when the upgrade is clearly
    beneficial and Upgrade dependencies would apply it without asking."""
    bits = []
    review = _behavior_review()
    card = rec.get("card") or {}
    added = ((rec.get("diff") or {}).get("indicator_changes") or {}).get("added") or []
    if review is not None:
        behaviors = review.classify_added(purl, added, card.get("behavior_review"))
        for text in (review.review_summary(behaviors), review.judge_summary(behaviors)):
            if text:
                bits.append(text)
    elif added:
        bits.append(f"{len(added)} new behavior{'' if len(added) == 1 else 's'} to review")
    needs = card.get("needs_triage") or []
    if needs:
        bits.append(f"{len(needs)} candidate finding{'' if len(needs) == 1 else 's'} still need{'s' if len(needs) == 1 else ''} triage")
    if _major_change(cur, rec.get("version")):
        bits.append("major version change")
    return bits


_IMPL_ACT_LABELS = {"upgrade": "Upgrade dependencies", "remediate": "Run remediation",
                    "worklist-fix": "Worklist fix", "scan": "Scan with agents"}


def _impl_plural(count, noun):
    return f"{count} {noun}{'' if count == 1 else 's'}"


def _impl_act_label(run):
    act = str((run or {}).get("act") or "")
    return _IMPL_ACT_LABELS.get(act) or act or "The remediation run"


def _impl_counts(packages):
    counts = {"applied": 0, "not_applied": 0, "review": 0, "no_fix": 0, "other_held": 0}
    for entry in packages:
        status = entry.get("status")
        if status in counts:
            counts[status] += 1
        if status == "not_applied" and entry.get("action") == "none":
            counts["no_fix"] += 1
        if status == "not_applied" and entry.get("action") in ("remove", "code_change"):
            counts["other_held"] += 1
    return counts


def _impl_int(value):
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0


def _impl_narrative(run, packages, files, tests):
    """The Implementation card's opening text block: fixed sentences over the run's recorded
    counts, so two runs with the same facts read the same and no model prose enters. A record
    with neither a run nor package rows (the standalone CLI's) gets no narrative at all."""
    run = run or {}
    if not run and not packages:
        return ""
    act = _impl_act_label(run)
    counts = _impl_counts(packages)
    parts = []
    explored = _impl_int(run.get("explored"))
    if explored:
        sentence = f"{act} explored {_impl_plural(explored, 'package')}"
        if _impl_int(run.get("rounds")):
            sentence += f" across {_impl_plural(_impl_int(run.get('rounds')), 'round')}"
        if run.get("recommended") is not None:
            sentence += f" and found a recommended upgrade for {_impl_int(run.get('recommended'))} of them"
        parts.append(sentence + ".")
    elif counts["applied"] + counts["not_applied"]:
        parts.append(f"{act} worked through {_impl_plural(counts['applied'] + counts['not_applied'], 'package')}.")
    judged = run.get("judged") if isinstance(run.get("judged"), dict) else {}
    if _impl_int(judged.get("total")):
        parts.append(f"The triager judged {_impl_plural(_impl_int(judged.get('total')), 'unlisted behavior')}, "
                     f"{_impl_int(judged.get('expected'))} expected for their packages and "
                     f"{_impl_int(judged.get('review'))} for your review.")
    if counts["applied"]:
        sentence = f"The remediator applied {_impl_plural(counts['applied'], 'upgrade')}"
        if run.get("act") == "upgrade":
            sentence += " under the behavior review rule in one turn"
        parts.append(sentence + ".")
    held_upgrades = counts["not_applied"] - counts["no_fix"] - counts["other_held"]
    if held_upgrades:
        parts.append(f"{_impl_plural(held_upgrades, 'upgrade')} {'was' if held_upgrades == 1 else 'were'} not applied.")
    if counts["other_held"]:
        parts.append(f"{_impl_plural(counts['other_held'], 'change')} {'was' if counts['other_held'] == 1 else 'were'} not applied.")
    if counts["no_fix"]:
        parts.append(f"The remediator found no fix for {_impl_plural(counts['no_fix'], 'package')}.")
    if counts["review"]:
        parts.append(f"{_impl_plural(counts['review'], 'upgrade')} await{'s' if counts['review'] == 1 else ''} your decision.")
    closing = []
    if files:
        closing.append(f"{_impl_plural(len(files), 'file')} changed")
    if tests:
        if (tests.get("failed") or 0) > 0:
            closing.append("the test suite failed")
        elif (tests.get("passed") or 0) > 0:
            closing.append("the test suite passed")
        else:
            closing.append("the test suite did not run")
    if closing:
        text = " and ".join(closing)
        parts.append(text[:1].upper() + text[1:] + ".")
    return f"<p>{' '.join(parts)}</p>" if parts else ""


def _impl_package_cell(entry, linked_purls):
    purl = entry.get("purl") or ""
    shown = short_purl(purl) if purl else entry.get("name") or ""
    if purl in linked_purls:
        return _a(f"#{purl_to_anchor(purl)}", _code(shown))
    return _code(shown)


def _impl_upgrade_cell(entry):
    if entry.get("status") == "not_applied" and entry.get("action") == "none":
        return "no fix"
    return f"{_esc(entry.get('old_version') or '?')} &rarr; {_esc(entry.get('new_version') or '?')}"


def _impl_rollup_ids(packages):
    out = {}
    for pkg in packages:
        base = str(pkg.get("purl") or "").split("?")[0]
        for f in pkg.get("findings", []):
            if f.get("type") == "vulnerability" and "TRIAGED" in ((f.get("assessment") or {}).get("exploit") or []):
                out.setdefault(base, set()).add(str(f.get("id")))
    return out


def _impl_attributed(entry, rollups):
    ids = [str(item) for item in (entry.get("findings") or [])]
    known = rollups.get(str(entry.get("purl") or "").split("?")[0], set())
    return bool(ids) and all(item in known for item in ids)


def _impl_acceptance_cell(entry):
    acceptance = entry.get("acceptance") if isinstance(entry.get("acceptance"), dict) else None
    if not acceptance or not acceptance.get("statement"):
        return ""
    text = _esc(acceptance["statement"])
    if acceptance.get("source") != "policy":
        meta = " ".join(_esc(part) for part in (acceptance.get("author"), acceptance.get("channel")) if part)
        if meta:
            text += f" <em>&mdash; {meta}</em>"
    return text


def _impl_version_key(version, ecosystem=""):
    if ecosystem == "maven":
        return _version_sort_key(version, ecosystem)
    release, _plus, _build = str(version or "").partition("+")
    main, _dash, pre = release.partition("-")
    parts = lambda text: [(0, int(part)) if part.isdigit() else (1, part) for part in text.split(".") if text]
    return (parts(main), 0 if pre else 1, parts(pre))


def _impl_recorded_reviews(packages):
    """What the plan holds for the Implementation card's review rows, per manifest: `diffs` = the
    behavior diff each blocked upgrade review recorded on its finding, keyed (manifest_id,
    qualifier-free purl) as {..: (published, {target_version: diff})}; `installed` = keyed
    (manifest_id, name) as {version: {"open": findings neither remediated, accepted nor a false
    positive, "cands": the card's explored candidate versions that carry a diff}}."""
    recorded = {"diffs": {}, "installed": {}}
    for pkg in packages or []:
        purl = str(pkg.get("purl") or "").split("?")[0]
        if not purl:
            continue
        manifest = str(pkg.get("manifest_id") or "")
        name, version = _purl_name_version(purl)
        open_count = sum(1 for f in pkg.get("findings") or []
                         if (f.get("remediation") or {}).get("status") not in ("resolved", "accepted_risk")
                         and (f.get("triage") or {}).get("verdict") != "FALSE_POSITIVE")
        cands = {str(c.get("version")) for c in ((pkg.get("version_options") or {}).get("candidates") or []) if c.get("diff")}
        slot = recorded["installed"].setdefault((manifest, name), {}).setdefault(version, {"open": 0, "cands": set()})
        slot["open"] += open_count
        slot["cands"] |= cands
        targets = {}
        for finding in pkg.get("findings") or []:
            rem = finding.get("remediation") if isinstance(finding.get("remediation"), dict) else {}
            target = str(rem.get("new_version") or "")
            if rem.get("status") != "blocked" or not target or target in targets:
                continue
            diffs = rem.get("diff") if isinstance(rem.get("diff"), list) else [rem.get("diff")]
            diff = next((d for d in diffs if isinstance(d, dict) and d.get("indicator_changes") is not None), None)
            if diff:
                targets[target] = diff
        if targets:
            recorded["diffs"][(manifest, purl)] = (pkg.get("published"), targets)
    return recorded


def _impl_recorded_for(recorded, key, entry):
    """(manifest_id, value) from the `key` table for the review row's own manifest; when the row
    names no manifest or one the plan no longer holds at all, the one other manifest holding the
    package; else None."""
    table = (recorded or {}).get(key) or {}
    manifest = str(entry.get("manifest_id") or "")
    base = str(entry.get("purl") or "").split("?")[0]
    ident = base if key == "diffs" else _purl_name_version(base)[0]
    if (manifest, ident) in table:
        return manifest, table[(manifest, ident)]
    known = {mid for (mid, _name) in ((recorded or {}).get("installed") or {})}
    if manifest and manifest in known:
        return None
    matches = [(mid, value) for (mid, item), value in table.items() if item == ident]
    return matches[0] if len(matches) == 1 else None


def _impl_review_data(entry, recorded):
    """The Review link's dialog data for one awaiting-review entry, from the recorded diff: the same
    shape the package card embeds for its explored candidates, so the dialog opens after a rebuild
    dropped the explorer's data or when the explorer never ran."""
    if not _INTERACTIVE:
        return ""
    purl = str(entry.get("purl") or "")
    manifest, (published, targets) = _impl_recorded_for(recorded, "diffs", entry) or ("", (None, {}))
    target = str(entry.get("new_version") or "")
    diff = targets.get(target)
    if not diff:
        return ""
    data = {"purl": purl, "manifest": entry.get("manifest_id") or manifest,
            "current": {"version": entry.get("old_version") or "", "published": published},
            "cands": {target: {"published": None, "diff": diff}}}
    return ('<script type="application/json" class="ack-vdata">'
            + json.dumps(data).replace("<", "\\u003c") + "</script>")


def _impl_review_cell(entry, recorded):
    """The Recorded-as cell: the Review link when the package is still installed at the reviewed
    version and a diff exists to show (recorded on the review, or on the card's own candidate); a
    linkless line when nothing can be shown; the Superseded reading when the plan holds the package
    at other versions only, or not at all."""
    target = str(entry.get("new_version") or "")
    link = (f'<a class="impl-review" href="#" data-purl="{_esc(entry.get("purl") or "")}"'
            f' data-ver="{_esc(target)}" data-act="{_esc(entry.get("provenance") or "")}">Review</a>')
    if not _INTERACTIVE:
        link = "no link outside the served report"
    installed = (recorded or {}).get("installed")
    if installed is None:
        return f"Blocked upgrade review &middot; {link}"
    _mid, versions = _impl_recorded_for(recorded, "installed", entry) or ("", {})
    reviewed = {v for v in (_purl_name_version(str(entry.get("purl") or "").split("?")[0])[1], str(entry.get("old_version") or "")) if v}
    here = [versions[v] for v in reviewed if v in versions]
    if here:
        recorded_diff = target in (_impl_recorded_for(recorded, "diffs", entry) or ("", (None, {})))[1][1]
        if recorded_diff or any(target in slot["cands"] for slot in here):
            return f"Blocked upgrade review &middot; {link}"
        return "Blocked upgrade review &middot; no upgrade details recorded"
    if not versions:
        return "Superseded &middot; no longer installed since this run"
    open_now = sum(slot["open"] for slot in versions.values())
    ecosystem = _purl_ecosystem(entry.get("purl"))
    moved = ", ".join(sorted(versions, key=lambda version: _impl_version_key(version, ecosystem)))
    remain = "no open findings" if not open_now else f"{open_now} open finding{'' if open_now == 1 else 's'} remain{'s' if open_now == 1 else ''}"
    return f"Superseded &middot; moved to {_esc(moved)} since this run; {remain}"


def _impl_tables(run, packages, linked_purls, recorded=None, rollups=None):
    """One pkg-table per outcome set on the shared column plan (.impl-table), each followed by
    a text block stating what the record means; a set with no rows renders nothing."""
    act = str((run or {}).get("act") or "")
    act_label = _impl_act_label(run)
    rollups = rollups or {}
    out = []
    applied = [entry for entry in packages if entry.get("status") == "applied"]
    if applied:
        rows = [[_impl_package_cell(entry, linked_purls), _impl_upgrade_cell(entry),
                 _esc(", ".join(str(item) for item in (entry.get("findings") or []))),
                 _impl_acceptance_cell(entry)] for entry in applied]
        policy = sum(1 for entry in applied if (entry.get("acceptance") or {}).get("source") == "policy")
        human = sum(1 for entry in applied if (entry.get("acceptance") or {}).get("statement") and (entry.get("acceptance") or {}).get("source") != "policy")
        sentences = []
        if policy:
            sentences.append(f"{_impl_plural(policy, 'acceptance')} {'was' if policy == 1 else 'were'} recorded by the application under the behavior review rule: the behaviors the new version adds are common in its ecosystem outside the sensitive categories, or the triager judged them expected for what the package does.")
        if human:
            sentences.append(f"{human} {'is' if human == 1 else 'are'} yours, recorded from the upgrade review with the diff you saw.")
        if not policy and not human:
            sentences.append("No behavior acknowledgement was recorded for these.")
        out.append('<p class="impl-label">Packages upgraded</p>'
                   + _dt_table(["Package", "Upgrade", "Resolves", "Accepted on your behalf" if policy and not human else "Acknowledgement"], rows, cls="pkg-table impl-table")
                   + f"<p>{' '.join(sentences)}</p>")
    held = [entry for entry in packages if entry.get("status") == "not_applied"]
    if held:
        attributed = [] if act == "upgrade" else [entry for entry in held if _impl_attributed(entry, rollups)]

        def next_cell(entry):
            if act == "upgrade":
                return f"Retried on the next {_esc(act_label)} run, same target."
            if entry in attributed:
                return 'Attributed by rl-protect to a transitive dependency; listed under <a href="#appendix">Excluded findings</a>.'
            return "Recorded on the package card with the remediator's reason."

        rows = [[_impl_package_cell(entry, linked_purls), _impl_upgrade_cell(entry),
                 _esc(entry.get("note") or ""), next_cell(entry)] for entry in held]
        after = ("Nothing about these was decided; they stay in the apply set and the next "
                 f"{_esc(act_label)} run tries them again with the same targets."
                 if act == "upgrade" else
                 "Each block is recorded on the package's card with the remediator's reason.")
        if attributed:
            others = len(held) - len(attributed)
            after = ((f"{_impl_plural(others, 'block')} {'is' if others == 1 else 'are'} recorded on the package's card "
                      "with the remediator's reason. ") if others else "")
            after += (f"{_impl_plural(len(attributed), 'row')} "
                      f"{'is an rl-protect attribution' if len(attributed) == 1 else 'are rl-protect attributions'}, "
                      "listed in the appendix.")
        out.append('<p class="impl-label">Not applied</p>'
                   + _dt_table(["Package", "Upgrade", "What the remediator recorded", "Next"], rows, cls="pkg-table impl-table")
                   + f"<p>{after}</p>")
    review = [entry for entry in packages if entry.get("status") == "review"]
    if review:
        rows = []
        data = []
        for entry in review:
            data.append(_impl_review_data(entry, recorded))
            rows.append([_impl_package_cell(entry, linked_purls), _impl_upgrade_cell(entry),
                         _esc(entry.get("note") or ""), _impl_review_cell(entry, recorded)])
        out.append('<p class="impl-label">Awaiting your review</p>'
                   + _dt_table(["Package", "Upgrade", "Why it waits", "Recorded as"], rows, cls="pkg-table impl-table")
                   + "<p>Review opens the upgrade review for that package; Replace applies it with your acknowledgement on the record, Keep leaves the installed version.</p>"
                   + "".join(data))
    return "".join(out)


def _impl_meta(run):
    run = run or {}
    if not run:
        return ""
    spans = [f"<span>{_esc(_impl_act_label(run))}</span>"]
    if run.get("at"):
        spans.append(f"<span>{_esc(_fmt_ts(run['at']))}</span>")
    if run.get("runtime"):
        spans.append(f"<span>{_esc(run['runtime'])}</span>")
    return f'<div class="pkg-meta">{"".join(spans)}</div>'


def _actions_section(packages):
    """The Actions section (rendered before Findings): one row per package that has a recommended,
    findings-resolving upgrade — package name, current -> target, what it resolves, what still needs
    a human (behaviors in the review tier, a major version change), and a 'Review' button that opens
    the upgrade-review dialog (which stages the upgrade as a plan action). Rows with nothing after
    the resolves count are the ones Upgrade dependencies applies without asking. Interactive-only;
    returns '' when there is nothing to act on."""
    if not _INTERACTIVE:
        return ""
    rows = []
    for pkg in packages:
        purl = pkg.get("purl") or ""
        if not purl:
            continue
        provenance = pkg.get("provenance")
        level = provenance.get("level") if isinstance(provenance, dict) else provenance
        if level == "transitive":
            continue
        vo = pkg.get("version_options") or {}
        # Recommended upgrade = the first APPROVE candidate newer than the installed version that
        # resolves findings or clears a SAFE family, introduces nothing new, and carries a diff (so
        # the dialog has data). Candidates are pre-sorted by version.
        cur = (vo.get("current") or {}).get("version") or _purl_name_version(purl)[1]
        rec = next((c for c in (vo.get("candidates") or [])
                    if c.get("recommendation") == "APPROVE"
                    and _version_newer_than(c.get("version"), cur, _purl_ecosystem(purl))
                    and ((c.get("resolves") or []) or (c.get("family_resolves") or []))
                    and not (c.get("introduces") or []) and not (c.get("family_introduces") or [])
                    and c.get("diff")), None)
        if not rec:
            continue
        tgt = rec.get("version") or ""
        name = _purl_name_version(purl)[0] if purl else purl
        resolved_n = (rec.get("counts") or {}).get("resolved") or len(rec.get("resolves") or [])
        families = [_SAFE_CAT_LABEL.get(item, str(item).capitalize()) for item in (rec.get("family_resolves") or [])]
        clears = f"clears the {' and '.join(families)} check{'' if len(families) == 1 else 's'}" if families else ""
        if resolved_n:
            bits = [f"resolves {resolved_n} finding{'' if resolved_n == 1 else 's'}" + (f" and {clears}" if clears else "")]
        else:
            bits = [clears]
        review_bits = _upgrade_row_bits(purl, cur, rec)
        summary = " - ".join(bits + review_bits)
        act = str(level or "")
        review_attr = ' data-review="1"' if review_bits else ""
        rows.append(
            f'<div class="rl-action" data-manifest="{_esc(str(pkg.get("manifest_id") or ""))}" data-purl="{_esc(purl)}" data-ver="{_esc(tgt)}" data-act="{_esc(act)}"{review_attr}>'
            f'<span class="rl-action-ico">{_ICONS["swap"]}</span>'
            f'<span class="rl-action-text">'
            f'<span class="rl-action-name">{_esc(name)}</span>'
            f'<span class="rl-action-vers"><span class="rl-action-from">{_esc(cur)}</span>'
            f'{_ICONS["arrow"]}<span class="rl-action-to">{_esc(tgt)}</span></span>'
            f'<span class="rl-action-sum">{_esc(summary)}</span>'
            f'</span>'
            f'<button type="button" class="rl-action-btn">Review</button>'
            f'</div>'
        )
    if not rows:
        return ""
    total = len(rows)
    median = f"{total} recommended upgrade{'' if total == 1 else 's'}"
    mode = ('<button type="button" class="assess-plan" id="rl-upgrade-mode" '
            'title="Upgrade mode — review the pending upgrades one at a time">'
            '<span aria-hidden="true">\U0001F9D9</span></button>')
    # Same card chassis as the License Compliance card (age-card): title + a short description in the
    # head, the action rows in the body.
    return (
        '<div class="age-card" id="actions">'
        '<div class="age-card-head">'
        '<span class="age-card-title">Upgrade Actions</span>'
        '<span class="age-card-sep">|</span>'
        f'<span class="age-card-median">{_ICONS["aistar"]}{_esc(median)}</span>'
        + mode +
        '</div>'
        '<div class="age-card-body"><div class="rl-actions">' + "".join(rows) + "</div></div>"
        "</div>"
    )


# ---------------------------------------------------------------------------
# Scan diff (report-native diff mode, --diff-baseline)
#
# THE APP PICKS, THE REPORT SHOWS: a rendered report is a projection of (plan, one
# baseline). The bar's comparison is STATIC text; there is exactly ONE diff per
# document, and switching baselines is a fresh render (no in-report picker, no
# management controls). The bar exists ONLY in baseline renders -- its presence IS
# the diff mode (the planning-chrome pattern); no flag = byte-identical report.
# Annotations ride the surfaces that render each finding (owned voices only), so
# category completeness is inherent. Approved design:
# proposals/report-diff-mode.html (Claude Design, 2026-07-28).
# ---------------------------------------------------------------------------

_DIFF: dict = {}   # empty = diff mode off (every hook below emits nothing)

_DIFF_SEV_CLS = {"critical": "c", "high": "h", "medium": "m", "low": "l"}


def _fmt_scan_moment(value) -> str:
    """A scan MOMENT in the settled absolute voice: 'YYYY-MM-DD &middot; HH:MM' (middot splits
    date from time; weekday-relative readings are banned for scan moments -- sporadic scan
    history makes them ambiguous past a week)."""
    dt = _parse_iso(value) if isinstance(value, str) else value
    if not dt:
        return "—"
    return f"{dt:%Y-%m-%d} &middot; {dt:%H:%M}"


def _diff_rel_label(value, project) -> str:
    """The manifest's project-relative POSIX path -- must equal the capture writer's `_rel_key`
    (engine._finding_captures) or no key ever matches."""
    candidate = Path(str(value))
    try:
        rel = candidate.resolve().relative_to(project) if candidate.is_absolute() else candidate
    except (ValueError, OSError):
        try:
            rel = Path(os.path.relpath(str(candidate), str(project)))
        except ValueError:
            rel = candidate
    return rel.as_posix()


def _diff_severity(score) -> "str | None":
    try:
        value = float(score)
    except (TypeError, ValueError):
        return None
    if value >= 9.0: return "critical"
    if value >= 7.0: return "high"
    if value >= 4.0: return "medium"
    if value > 0:    return "low"
    return None


def _diff_purl_base(purl) -> str:
    return str(purl or "").split("?")[0].rsplit("@", 1)[0]


def _diff_current_rows(plan) -> list:
    """The current plan's finding rows in the CAPTURE's own shape/identity (mirror of
    engine._finding_captures, minus the worklist category stamp -- classification only needs
    key + status + severity on the current side)."""
    analysis = plan.get("analysis", {})
    report = analysis.get("report", {})
    project = report.get("project") or ""
    manifests = report.get("manifests") or []
    mid_label = {str(m.get("id")): _diff_rel_label(m["file"], project)
                 for m in manifests if m.get("file")}
    rows = []
    for pkg in analysis.get("packages", []):
        mid = str(pkg.get("manifest_id") or "")
        label = mid_label.get(mid, mid)
        purl = pkg.get("purl") or ""
        base = _diff_purl_base(purl)
        pkg_status = pkg.get("effective_status") or ""
        for f in pkg.get("findings", []):
            fid = str(f.get("id") or "")
            triage = f.get("triage") if isinstance(f.get("triage"), dict) else {}
            cvss = (triage or {}).get("cvss") if isinstance((triage or {}).get("cvss"), dict) else {}
            rem = f.get("remediation") if isinstance(f.get("remediation"), dict) else {}
            rows.append({
                "manifest": label, "purl": purl, "id": fid,
                "severity": _diff_severity((cvss or {}).get("score")),
                "status": (rem or {}).get("status") or pkg_status,
                "key": f"{label}|{base}|{fid}",
                "mid": mid, "base": base,
            })
    return rows


def compute_scan_diff(plan, baseline_findings, baseline_meta) -> dict:
    """Classify current-vs-baseline per version-independent finding key
    (manifest|purl-base|id): new = key only current; resolved = key only baseline;
    retriaged = same key, status or severity moved; removed package = every key of a
    purl-base gone; new package = purl-base absent from the baseline. Returns the _DIFF
    working state ({} disables the mode)."""
    base_rows = [r for r in (baseline_findings or []) if r.get("key")]
    if not base_rows and not baseline_meta:
        return {}
    cur_rows = _diff_current_rows(plan)
    cur_by_key = {r["key"]: r for r in cur_rows}
    base_by_key = {str(r.get("key")): r for r in base_rows}
    label_to_mid = {r["manifest"]: r["mid"] for r in cur_rows}

    new_keys = set(cur_by_key) - set(base_by_key)
    resolved_keys = set(base_by_key) - set(cur_by_key)
    retriaged = {}
    for key in set(cur_by_key) & set(base_by_key):
        cur, base = cur_by_key[key], base_by_key[key]
        # A severity move counts only when BOTH runs recorded one: the derived severity
        # comes from the triager's recorded CVSS, and a run that simply lacks that data
        # (null on one side) is missing information, not a retriage -- null-vs-value
        # fabricated "Retriaged" chips on APPROVE->APPROVE rows (live pair, 2026-07-29).
        sev_base, sev_cur = base.get("severity") or None, cur.get("severity") or None
        severity_moved = sev_base is not None and sev_cur is not None and sev_base != sev_cur
        status_base, status_cur = str(base.get("status") or ""), str(cur.get("status") or "")
        if status_base != status_cur or severity_moved:
            retriaged[key] = {
                "status": (status_base, status_cur) if status_base != status_cur else None,
                "severity": (sev_base, sev_cur) if severity_moved else None,
            }

    # Package-level sets, keyed (manifest label, purl base) -- version-independent.
    cur_pkgs: dict = {}
    for r in cur_rows:
        cur_pkgs.setdefault((r["manifest"], r["base"]), r)
    cur_pkg_bases = set(cur_pkgs)
    base_pkgs: dict = {}
    for r in base_rows:
        label = str(r.get("manifest") or "")
        base = _diff_purl_base(r.get("purl"))
        base_pkgs.setdefault((label, base), []).append(r)
    new_pkg = cur_pkg_bases - set(base_pkgs)
    removed_pkg = {k: v for k, v in base_pkgs.items() if k not in cur_pkg_bases}

    # Resolved rows re-materialize inside their OWNING card -- group them per surviving package.
    resolved_by_pkg: dict = {}
    for key in resolved_keys:
        row = base_by_key[key]
        pk = (str(row.get("manifest") or ""), _diff_purl_base(row.get("purl")))
        if pk in cur_pkg_bases:
            resolved_by_pkg.setdefault(pk, []).append(row)

    # A changed package: any new/resolved/retriaged finding, a new package, or a version move
    # (same base purl, different resolved version -- the upgrade class; no chip, but it counts).
    changed = set()
    for r in cur_rows:
        pk = (r["manifest"], r["base"])
        if r["key"] in new_keys or r["key"] in retriaged:
            changed.add(pk)
    changed |= set(resolved_by_pkg)
    changed |= new_pkg
    # Baseline purl per package (qualifier-stripped): drives the upgrade classification AND
    # the previous-card link's anchor -- an upgraded card's CURRENT anchor does not exist in
    # the baseline snapshot, its OLD version's does.
    base_ver: dict = {}
    for r in base_rows:
        pk = (str(r.get("manifest") or ""), _diff_purl_base(r.get("purl")))
        ver = str(r.get("purl") or "").split("?")[0]
        base_ver.setdefault(pk, ver)
    for pk, r in cur_pkgs.items():
        if pk in base_ver and base_ver[pk] != str(r.get("purl") or "").split("?")[0]:
            changed.add(pk)

    return {
        "on": True,
        "mid_label": {mid: label for label, mid in label_to_mid.items()},
        "new": new_keys,
        "retriaged": retriaged,
        "resolved_by_pkg": resolved_by_pkg,
        "new_pkg": new_pkg,
        "removed_pkg": removed_pkg,
        "changed": changed,
        "added_n": len(new_keys),
        "resolved_n": len(resolved_keys),
        # The baseline's SCAN moment (scannedAt = the plan's assessed_at at capture, the
        # same clock the current operand's assessed_at speaks and the app's picker shows).
        # completedAt is the CAPTURE moment, minutes later - printing it made the bar's
        # "vs" operand disagree with the run the user just picked. Fallback only for
        # captures made before scannedAt existed.
        "baseline_at": (baseline_meta or {}).get("scannedAt") or (baseline_meta or {}).get("completedAt") or "",
        # The captured baseline report's identity: changed cards link to "the previous
        # scan's card" inside it (reports/history/<run-id>/report.html#<anchor>) when the
        # capture actually holds a report snapshot.
        "baseline_run_id": str((baseline_meta or {}).get("runId") or ""),
        "baseline_report": bool((baseline_meta or {}).get("report")),
        "baseline_purl": base_ver,
        # FULL baseline purl (qualifiers included) per package: the embedded before-card is
        # extracted from the baseline report by its exact data-purl.
        "baseline_full_purl": {
            (str(r.get("manifest") or ""), _diff_purl_base(r.get("purl"))): str(r.get("purl") or "")
            for r in reversed(base_rows)
        },
    }


def _diff_key_for(manifest_id, purl, fid) -> str:
    label = _DIFF.get("mid_label", {}).get(str(manifest_id or ""), str(manifest_id or ""))
    return f"{label}|{_diff_purl_base(purl)}|{fid}"


def _diff_pkg_key(manifest_id, purl):
    label = _DIFF.get("mid_label", {}).get(str(manifest_id or ""), str(manifest_id or ""))
    return (label, _diff_purl_base(purl))


def _diff_row_extra(manifest_id, purl, fid) -> "tuple[str, str]":
    """(extra tr class, chip html) for one rendered finding row. A NEW package's rows carry no
    row chips -- its whole card is new, the chip rides the card head (row chips would be noise)."""
    if not _DIFF:
        return "", ""
    if _diff_pkg_key(manifest_id, purl) in _DIFF["new_pkg"]:
        return "", ""
    key = _diff_key_for(manifest_id, purl, fid)
    if key in _DIFF["new"]:
        return "", '<span class="rl-diff-new">New</span>'
    if key in _DIFF["retriaged"]:
        # The chip states the transition itself: the status move when there is one, else the
        # severity move ("Retriaged · REJECT → WARN" / "Retriaged · critical → high").
        moved = _DIFF["retriaged"][key]
        transition = moved.get("status") or moved.get("severity")
        label = "Retriaged"
        if transition and transition[0] and transition[1]:
            label = f"Retriaged &middot; {_esc(_status_label(transition[0]))} &rarr; {_esc(_status_label(transition[1]))}"
        return " rl-diff-retriaged", f'<span class="rl-diff-quiet">{label}</span>'
    return "", ""


def _diff_head_chip(manifest_id, purl) -> str:
    if _DIFF and _diff_pkg_key(manifest_id, purl) in _DIFF["new_pkg"]:
        return '<span class="rl-diff-new">New</span>'
    return ""


def prepare_diff_baseline_packages(packages, plan) -> dict:
    """Index the CAPTURED baseline package DATA for before-card rendering: the
    before-card shows INSIDE the diff, rendered from the capture's data through the
    generator's own card renderer, never scraped from old markup. Returns the context the
    per-card renderer needs: packages keyed (manifest label, purl base) plus the baseline
    set's own reverse-deps / policy / CVE-source maps, so the before-card is built exactly
    the way its own report built it."""
    if not packages:
        return {}
    mid_label = _DIFF.get("mid_label", {})
    by_key = {}
    by_purl = {}
    for pkg in packages:
        mid = str(pkg.get("manifest_id") or "")
        label = mid_label.get(mid, mid)
        by_key.setdefault((label, _diff_purl_base(pkg.get("purl"))), pkg)
        by_purl[(label, str(pkg.get("purl") or "").split("?")[0])] = pkg
    return {
        "by_key": by_key,
        "by_purl": by_purl,
        "reverse_deps": build_reverse_deps(packages),
        "policy_by_purl": _load_policy_violations({"analysis": {"packages": packages}}),
        "cve_source_finding": _cve_source_finding_map(packages),
    }


def _diff_prev_assets(pk_key, exact_purl=None) -> "tuple[str, str]":
    """(flip trigger, back face) carrying THE PREVIOUS SCAN'S CARD as the card's OTHER SIDE
    (THE FLIP, user-directed 2026-07-30, superseding the header toggle + inline panel):
    the trigger rides the BOTTOM of the card's right-hand links column and flips the card
    to its back face; the back face is the baseline card rendered from the capture's
    package data by the real card renderer in the card-only build's read-only posture
    (_INTERACTIVE off: no checkboxes, kebabs, or Ask-an-AI). The rendered markup is then
    neutralized for embedding: the root sheds `pkg-card`/data-purl/data-manifest (the
    Deck's `.pkg-card[data-purl]` collection and the filter pipeline can never pick it up;
    its status-tint modifier classes stay) and every `id` is stripped so the baseline card
    cannot collide with the live card's anchors or evidence payloads. The flip-back
    control is injected INSIDE the embedded card's own links column - the exact corner
    the front trigger occupies, so the control never moves through a flip.
    `exact_purl` pins the exact baseline VERSION (a removed ghost's own version) when the
    base alone is ambiguous (two versions of one base in the baseline); the base key is the
    fallback for the changed-card path, whose baseline version legitimately differs.
    Both empty when the capture carries no package data or the package is not in it."""
    global _INTERACTIVE
    baseline = _DIFF.get("baseline_packages") or {}
    pkg = None
    if exact_purl:
        ver = str(exact_purl).split("?")[0]
        pkg = (baseline.get("by_purl") or {}).get((pk_key[0], ver))
    if not pkg:
        pkg = (baseline.get("by_key") or {}).get(pk_key)
    if not pkg:
        return "", ""
    mid_label = _DIFF.get("mid_label", {})
    baseline_at = _DIFF.get("baseline_at")
    was_interactive = _INTERACTIVE
    _INTERACTIVE = False
    # Blank the diff state for the inner render: the before-card is the PLAIN previous card
    # (no diff chips of its own), and an active _DIFF here would recurse (_pkg_card calls
    # the diff hooks, which call _pkg_card).
    saved_diff = dict(_DIFF)
    _DIFF.clear()
    try:
        card = _pkg_card(
            dict(pkg), baseline["reverse_deps"], _parse_iso(baseline_at),
            baseline["policy_by_purl"], mid_label,
            {p.get("purl", "") for p in (baseline.get("by_key") or {}).values()},
            None, baseline["cve_source_finding"], False,
        )
    finally:
        _DIFF.update(saved_diff)
        _INTERACTIVE = was_interactive
    root_tag = card[:card.index(">") + 1]
    neutral_tag = (root_tag
                   .replace('class="pkg-card ', 'class="rl-diff-prevroot ', 1)
                   .replace(' data-purl="', ' data-prev-purl="', 1)
                   .replace(' data-manifest="', ' data-prev-manifest="', 1))
    card = re.sub(r'\s+id="[^"]*"', '', neutral_tag + card[len(root_tag):])
    moment = _fmt_scan_moment(_DIFF.get("baseline_at"))
    # The flip-back lives at the bottom of the embedded card's OWN links column (its other
    # links are hidden by the back-face recipe - dead weight on a frozen render); the foot
    # div is the fallback only if a future card shape ever drops the column.
    flip_back = (f'<button class="pkg-link rl-diff-flip" aria-pressed="true" '
                 f'title="Flip back to the current scan&rsquo;s card">'
                 f'{_ICONS["flip"]} Current scan</button>')
    links_at = card.find('<div class="pkg-header-links">')
    if links_at != -1:
        links_close = card.index('</div>', links_at)
        card = card[:links_close] + flip_back + card[links_close:]
    else:
        card += f'<div class="rl-flip-foot">{flip_back}</div>'
    trigger = (f'<button class="pkg-link rl-diff-flip" aria-pressed="false" '
               f'title="Flip to the previous scan&rsquo;s card &middot; {moment}">'
               f'{_ICONS["flip"]} Previous scan</button>')
    head = f'<div class="rl-diff-prevhead">Previous scan &middot; {moment} &middot; read-only</div>'
    back = f'<div class="rl-diff-backface">{head}{card}</div>'
    return trigger, back


def _diff_prev_card_for(manifest_id, purl) -> "tuple[str, str]":
    """The changed-card variant of _diff_prev_assets (gated on the diff classification;
    a NEW package has no previous card)."""
    if not _DIFF or not _DIFF.get("baseline_packages"):
        return "", ""
    key = _diff_pkg_key(manifest_id, purl)
    if key not in _DIFF["changed"] or key in _DIFF["new_pkg"]:
        return "", ""
    return _diff_prev_assets(key)


def _diff_card_class(manifest_id, purl) -> str:
    if _DIFF and _diff_pkg_key(manifest_id, purl) in _DIFF["changed"]:
        return " rl-diff-changed"
    return ""


def _diff_resolved_rows(manifest_id, purl, want_policy) -> list:
    """The card's resolved (baseline-only) capture rows, split by surface: policy codes
    (SQ/TH-prefixed ids) re-materialize in the policy table, everything else in the CVE table."""
    if not _DIFF:
        return []
    rows = _DIFF["resolved_by_pkg"].get(_diff_pkg_key(manifest_id, purl)) or []
    def _is_policy(row):
        return str(row.get("id") or "")[:2].upper() in ("SQ", "TH")
    return [r for r in rows if _is_policy(r) == want_policy]


def _diff_ghost_cve_rows(manifest_id, purl) -> str:
    """Resolved findings re-materialized as ghost rows in the report's own .malware-resolved
    recipe -- content from the baseline capture, muted Resolved chip. The ghost row wears
    the FULL row anatomy so it aligns with its live neighbours: the checkbox is DISABLED
    (a resolved finding can never be staged;
    the box keeps the column rhythm - the worklist precedent) and the chevron renders only
    when the baseline capture carries the full finding dict (packages.json), expanding the
    REAL detail row - the finding AS IT WAS at the baseline, led by a labeled "Resolved"
    provenance row in the detail's own row grammar."""
    out = ""
    baseline_pkg = ((_DIFF.get("baseline_packages") or {}).get("by_key") or {}).get(
        _diff_pkg_key(manifest_id, purl)) or {}
    baseline_findings = {str(d.get("id") or ""): d for d in (baseline_pkg.get("findings") or [])}
    for row in _diff_resolved_rows(manifest_id, purl, want_policy=False):
        sev = _DIFF_SEV_CLS.get(str(row.get("severity") or ""), "l")
        fid = str(row.get("id") or "")
        f = baseline_findings.get(fid)
        check = ('<input type="checkbox" class="rl-cve-check" disabled '
                 'onclick="event.stopPropagation()">' if _INTERACTIVE else '')
        toggle = f'<span class="cve-toggle">{_ICONS["chev"]}</span> ' if f else ''
        out += (
            f'<tr class="sev-{sev} cve-row rl-diff-resolved">'
            f'<td class="sev-bar"></td><td class="rl-check">{check}</td>'
            f'<td class="cve-id">{toggle}<a>{_esc(fid)}</a></td>'
            f'<td><span class="vo-dim">—</span></td>'
            f'<td></td>'
            f'<td class="cve-summary">{_esc(str(row.get("summary") or ""))}'
            f'<span class="rl-diff-quiet">Resolved</span></td>'
            f'<td class="cve-signals"></td><td class="rl-cell"></td>'
            f'</tr>'
        )
        if f:
            score = ((f.get("triage") or {}).get("cvss") or {}).get("score")
            score_from = "triage"
            if score is None:
                score = ((f.get("assessment") or {}).get("cvss") or {}).get("score")
                score_from = "assessment"
            out += _cve_detail_row(
                f, purl, manifest_id, sev, score, None,
                intro="No longer present in the current scan; details below are "
                      "from the baseline capture.", score_from=score_from)
    return out


def _diff_ghost_policy_rows(manifest_id, purl, exclude=()) -> str:
    """Resolved policy checks as ghost rows in the policy table. Deliberately NOT `pol-row`:
    the status filter governs live rows; a ghost is a diff annotation and stays visible.
    `exclude` = codes the card still renders LIVE (a code can leave the findings capture while
    its check row survives as PASS -- ghosting it would duplicate a visible row)."""
    out = ""
    for row in _diff_resolved_rows(manifest_id, purl, want_policy=True):
        if str(row.get("id") or "") in exclude:
            continue
        out += (
            f'<tr class="rl-diff-resolved">'
            f'<td><span class="policy-code">{_esc(str(row.get("id") or ""))}</span></td>'
            f'<td></td>'
            f'<td style="color:var(--text)">{_esc(str(row.get("summary") or ""))}'
            f'<span class="rl-diff-quiet">Resolved</span></td>'
            f'<td>&mdash;</td><td class="rl-cell"></td>'
            f'</tr>'
        )
    return out


def _diff_removed_cards() -> str:
    """Ghost card HEADS for packages gone from the current run (struck purl, dimmed, facts from
    the baseline capture; body not rendered -- a removed package has no live data to show)."""
    if not _DIFF:
        return ""
    out = ""
    for index, ((label, base), rows) in enumerate(sorted(_DIFF["removed_pkg"].items())):
        purl = str((rows[0] if rows else {}).get("purl") or base)
        ghost_toggle, ghost_panel = _diff_prev_assets((label, base), exact_purl=purl)
        ghost_links = f'<div class="pkg-header-links">{ghost_toggle}</div>' if ghost_toggle else ''
        status = str((rows[0] if rows else {}).get("status") or "").upper()
        badge = (f' <span class="badge badge-{ {"APPROVE": "pass", "WARN": "warn"}.get(status, "fail") }">'
                 f'{_esc(_status_label(status))}</span>') if status in ("APPROVE", "WARN", "REJECT") else ""
        n = len(rows)
        out += (
            f'<div class="pkg-card rl-diff-removed rl-diff-changed" data-diff-removed="1">'
            f'<a id="diff-removed-{index}"></a>'
            f'<div class="pkg-card-header"><div class="pkg-header-main"><div class="pkg-drag-zone">'
            f'<h3>{_ICONS["package"]}{_code(short_purl(purl))} &mdash;{badge}'
            f'<span class="rl-diff-quiet">Removed</span></h3>'
            f'<span class="dep-chain">{_ICONS["package"]}<span class="dc-line">Was in {_code(label)} at the baseline scan</span></span>'
            f'</div>{ghost_links}</div></div>'
            f'<div class="rl-diff-removed-copy">Removed since the baseline scan &mdash; '
            f'{n} recorded finding{"s" if n != 1 else ""} left with it. '
            f'Facts from the previous scan&rsquo;s capture.</div>'
            f'{ghost_panel}'
            f'</div>'
        )
    return out


# The Findings empty state's baked shell (approved variant A): title/description are filled
# by _syncDeckEmpty per cause, so the block itself is cause-free markup. The id is the JS
# hook; the CLASS is the recipe root (.rl-deck-empty) - the first cut shipped id-only and
# rendered unstyled (raw paragraphs + UA button, user screenshot 2026-07-31).
_DECK_EMPTY_HTML = ('<div id="rl-deck-empty" class="rl-deck-empty" hidden>'
                    '<p class="rl-de-t"></p><p class="rl-de-d"></p></div>')


def _diff_bar_html(cur_moment, pkg_total) -> str:
    """The Scan-diff bar: a document-level ribbon directly after the report header band --
    four hairline-separated clusters: comparison identity (STATIC) | judgment deltas |
    scope | navigation. Emitted ONLY in baseline renders."""
    if not _DIFF:
        return ""
    added, resolved = _DIFF["added_n"], _DIFF["resolved_n"]
    changed_n = len(_DIFF["changed"]) + len(_DIFF["removed_pkg"])
    hidden_n = max(0, pkg_total - len(_DIFF["changed"]))
    # The +N / -N pair wears the shipped slash voice: +N red (worse), -N green, zero dim.
    up = f'<span class="up">+{added}</span>' if added else '<span class="dim">+0</span>'
    down = (f'<span class="down">&minus;{resolved}</span>' if resolved
            else f'<span class="dim">&minus;0</span>')
    delta = (f'<span class="rl-delta">{up} <span class="dim">/</span> {down} '
             f'<span class="dim">findings</span></span>')
    scope = (f'<span class="db-scope">{changed_n} of {pkg_total + len(_DIFF["removed_pkg"])} packages changed'
             f' &middot; {hidden_n} unchanged hidden</span>'
             f'<span class="db-scope"><button type="button" id="rl-diff-showall">Show all</button></span>')
    nav_total = changed_n
    return (
        f'<div class="rl-diffbar" role="region" aria-label="Scan diff">'
        f'<span class="db-group"><span class="db-title">Scan diff</span>'
        f'<span class="db-runs">{cur_moment} vs <b>{_fmt_scan_moment(_DIFF["baseline_at"])}</b></span></span>'
        f'<span class="db-sep"></span>'
        f'<span class="db-group">{delta}</span>'
        f'<span class="db-sep"></span>'
        f'<span class="db-group">{scope}</span>'
        f'<span class="db-nav">'
        f'<span class="db-count" id="rl-diff-count">change 0 of {nav_total}</span>'
        f'<button type="button" id="rl-diff-prev" title="Previous change" aria-label="Previous change">'
        f'<svg class="rl-ico" viewBox="0 0 24 24" aria-hidden="true"><path d="M4 12l1.41 1.41L11 7.83V20h2V7.83l5.58 5.59L20 12l-8-8-8 8z"/></svg></button>'
        f'<button type="button" id="rl-diff-next" title="Next change" aria-label="Next change">'
        f'<svg class="rl-ico" viewBox="0 0 24 24" aria-hidden="true"><path d="M20 12l-1.41-1.41L13 16.17V4h-2v12.17l-5.58-5.59L4 12l8 8 8-8z"/></svg></button>'
        f'</span>'
        f'</div>'
    )


# The ONLY new CSS the diff mode introduces (approved additions block, report-side rules).
# Emitted as its own <style> exclusively in baseline renders, so a no-flag render's bytes
# never move.
_DIFF_CSS = """<style id="rl-diff-css">
.rl-diffbar{position:sticky;top:8px;z-index:30;display:flex;align-items:center;gap:16px;flex-wrap:wrap;padding:10px 16px;margin:0 -14px 14px;background:var(--surface);border:1px solid var(--border);border-radius:10px;box-shadow:0 2px 8px var(--shadow-md)}
.rl-diffbar .db-group{display:inline-flex;align-items:baseline;gap:9px;white-space:nowrap}
.rl-diffbar .db-sep{width:1px;align-self:stretch;margin:2px 0;background:var(--border-faint)}
.rl-diffbar .db-title{font-weight:800;color:var(--text-heading);font-size:.86rem;white-space:nowrap}
.rl-diffbar .db-runs{color:var(--text-muted);font-size:.8rem;font-variant-numeric:tabular-nums;white-space:nowrap}
.rl-diffbar .db-runs b{color:var(--text-heading);font-weight:700}
.rl-delta{display:inline-flex;gap:5px;font-size:.8rem;font-weight:800;font-variant-numeric:tabular-nums}
.rl-delta .up{color:var(--badge-fail-text)}
.rl-delta .down{color:var(--badge-pass-text)}
.rl-delta .dim{color:var(--text-muted);opacity:.7;font-weight:600}
.db-scope{color:var(--text-muted);font-size:.8rem}
.db-scope button{border:0;background:none;padding:0;color:var(--link);font-family:inherit;font-size:.8rem;font-weight:600;cursor:pointer;text-decoration:underline;text-underline-offset:2px}
.db-nav{margin-left:auto;display:inline-flex;align-items:center;gap:4px}
.db-nav .db-count{color:var(--text-muted);font-size:.8rem;font-variant-numeric:tabular-nums;margin-right:4px;white-space:nowrap}
.db-nav button{display:inline-grid;place-items:center;width:26px;height:26px;border:1px solid var(--border);border-radius:7px;background:var(--surface);color:var(--text-muted);cursor:pointer;padding:0}
.db-nav button:hover{color:var(--text);border-color:var(--text-muted)}
.db-nav .rl-ico{width:14px;height:14px;fill:currentColor}
.rl-diff-new{display:inline-block;margin-left:6px;padding:1px 7px;border-radius:999px;font-size:.62rem;line-height:1.5;font-weight:800;letter-spacing:.06em;text-transform:uppercase;white-space:nowrap;color:var(--link);border:1px solid color-mix(in srgb,var(--link) 45%,transparent);background:color-mix(in srgb,var(--link) 12%,transparent)}
.rl-diff-quiet{display:inline-block;margin-left:6px;padding:1px 7px;border-radius:999px;font-size:.62rem;line-height:1.5;font-weight:800;letter-spacing:.06em;text-transform:uppercase;white-space:nowrap;color:var(--text-muted);border:1px solid var(--border);background:var(--surface-alt)}
tr.rl-diff-resolved td:not(.sev-bar){opacity:.45;filter:grayscale(.4)}
tr.rl-diff-resolved .cve-id a,tr.rl-diff-resolved .policy-code,tr.rl-diff-resolved .cve-summary,tr.rl-diff-resolved td[style]{text-decoration:line-through}
tr.rl-diff-retriaged .cvss{opacity:.55}
.pkg-card.rl-diff-removed{opacity:.55;filter:grayscale(.35)}
.pkg-card.rl-diff-removed h3 code{text-decoration:line-through}
.rl-diff-removed-copy{padding:12px 20px;color:var(--text-muted);font-style:italic;font-size:.85rem}
/* THE PREVIOUS SCAN'S CARD is the card's OTHER SIDE (THE FLIP, user-directed 2026-07-30,
   superseding the header toggle + inline panel). The trigger is the last item of the
   right-hand links column, pinned to its BOTTOM; the back face is the prevpanel language
   promoted to a full face - surface-alt backdrop, the read-only identity strip, the
   neutralized baseline card. The embedded root replicates the card frame minus the deck
   classes, so the Deck and the filter pipeline can never pick it up; everything inside
   is display-only except the flip-back, which lives at the bottom of the embedded
   card's OWN links column - the exact corner the front trigger occupies, so the control
   never moves through a flip. */
.pkg-header-links .rl-diff-flip{margin-top:auto;padding-top:8px;border-top:1px solid var(--border-faint);text-align:left}
.pkg-card.rl-diff-removed .pkg-header-links .rl-diff-flip{border-top:0;padding-top:0}
.rl-diff-backface{display:none;background:var(--surface-alt);padding:12px 20px 16px}
.pkg-card.rl-flipped{border-style:dashed}
.pkg-card.rl-flipped>.rl-diff-backface{display:block}
.pkg-card.rl-flipped>:not(.rl-diff-backface){display:none}
.pkg-card.rl-diff-removed.rl-flipped{opacity:1;filter:none}
.rl-diff-prevhead{margin:0 0 10px;font-size:.68rem;font-weight:800;letter-spacing:.08em;text-transform:uppercase;color:var(--text-muted);font-variant-numeric:tabular-nums;text-align:center}
.rl-diff-ghostnote{color:var(--text-muted)}
.rl-diff-prevroot{background:var(--surface);border-right:1px solid var(--border);border-bottom:1px solid var(--border);border-left:1px solid var(--border);border-radius:10px;box-shadow:0 1px 4px var(--shadow);overflow:hidden}
.rl-diff-backface button,.rl-diff-backface input,.rl-diff-backface select,.rl-diff-backface a{pointer-events:none}
.rl-diff-backface .pkg-header-links{display:flex}
.rl-diff-backface .pkg-header-links>:not(.rl-diff-flip){display:none}
.rl-diff-backface .pkg-header-links .rl-diff-flip{pointer-events:auto;border-top:0;cursor:pointer}
.rl-diff-backface .pkg-drag-hint{display:none}
.rl-flip-foot{display:flex;justify-content:flex-end;padding:0 20px 12px}
.rl-flip-foot .rl-diff-flip{border:0;background:none;padding:0}
/* The half-turn: rotate to edge-on (.rl-flip-mid), swap faces at the midpoint, then drop
   .rl-flip-mid so the transition carries the card back flat with the new face. The turn
   ACCELERATES into the edge (ease-in while .rl-flip-mid drives it) and DECELERATES out
   (the base ease-out takes over on the return) - one continuous motion, never
   slow-lurch-slow; the wide perspective keeps a full-width card from splaying, and the
   height snap between faces happens at the edge-on midpoint, where the card is invisible.
   will-change promotes the card to its own layer for the animation's duration only. */
.pkg-card.rl-flip-anim{transition:transform .22s ease-out;will-change:transform}
.pkg-card.rl-flip-anim.rl-flip-mid{transition-timing-function:ease-in;transform:perspective(2000px) rotateY(90deg)}
@media (prefers-reduced-motion:reduce){.pkg-card.rl-flip-anim{transition:none}.pkg-card.rl-flip-anim.rl-flip-mid{transform:none}}
</style>"""


def _diff_js(anchor_list, ghost_count=0) -> str:
    """Scoping + change navigation, emitted ONLY in baseline renders. Scope integrates into the
    ONE filter pipeline (window.__diffScope, consulted by applyFilters for live cards and the
    RL_DECK.setVisible predicate alike -- applyFilters overwrites el.hidden on every run, so a
    baked hidden attribute cannot survive it; the predicate is the mechanism for BOTH deck
    modes). Navigation walks the changed cards via findByAnchor/rlRevealRec with the report's
    own rl-flash; removed-package ghosts are live elements and use the element path.
    The walk covers only the anchors the user can currently SEE (deck records expose
    rec.hidden after every setVisible pass; live elements expose el.hidden) -- the default
    "All issues" assessment filter hides clean packages, and stepping into a hidden card
    read as a dead arrow. The counter re-syncs on every arrow press and,
    via delegated click/change listeners, whenever a filter control runs the pipeline."""
    payload = json.dumps({"anchors": anchor_list, "ghosts": ghost_count}).replace("</", "<\\/")
    return (
        "<script id=\"rl-diff-js\">(function(){\n"
        f"var D={payload};\n"
        "function pkgBase(p){p=String(p||'').split('?')[0];var i=p.lastIndexOf('@');return i>0?p.slice(0,i):p;}\n"
        "// changedTotal/ghosts feed the Findings empty state: zero changes overall selects the\n"
        "// AFFIRMATIVE no-changes voice, and ghost cards (removals the pipeline never hides)\n"
        "// keep the block hidden - a removals-only diff is not an empty deck.\n"
        "window.__diffScope={on:true,changedTotal:D.anchors.length,ghosts:D.ghosts||0,\n"
        "  okEl:function(el){ return !this.on || el.classList.contains('rl-diff-changed'); },\n"
        "  ok:function(rec){ if(!this.on) return true;\n"
        "    // LIVE-mode deck records carry anchors:'' but el (recFromCard) -- the element's own\n"
        "    // baked class is the authority whenever one exists (mounted virt cards included);\n"
        "    // the anchors fallback serves only inert template records (recFromTpl, el:null).\n"
        "    if(rec&&rec.el&&rec.el.classList) return rec.el.classList.contains('rl-diff-changed');\n"
        "    var a=(rec&&rec.anchors?rec.anchors:'').split(' ');\n"
        "    for(var i=0;i<a.length;i++){ if(a[i]&&D.anchors.indexOf(a[i])>=0) return true; }\n"
        "    return false; }};\n"
        "var showall=document.getElementById('rl-diff-showall');\n"
        "if(showall) showall.addEventListener('click',function(){\n"
        "  window.__diffScope.on=!window.__diffScope.on;\n"
        "  showall.textContent=window.__diffScope.on?'Show all':'Changed only';\n"
        "  if(window.__rlApplyFilters) window.__rlApplyFilters();\n"
        "});\n"
        "var curId=null,count=document.getElementById('rl-diff-count');\n"
        "// Only anchors the user can currently SEE: deck records carry rec.hidden after every\n"
        "// setVisible pass, live elements (removed-package ghosts included) carry el.hidden --\n"
        "// the default All-issues filter hides clean packages, and stepping into a hidden card\n"
        "// read as a dead arrow.\n"
        "function visAnchors(){ var out=[],i,id,rec,el;\n"
        "  for(i=0;i<D.anchors.length;i++){ id=D.anchors[i];\n"
        "    rec=window.RL_DECK?window.RL_DECK.findByAnchor(id):null;\n"
        "    if(rec){ if(!rec.hidden) out.push(id); continue; }\n"
        "    el=document.getElementById(id); el=el&&(el.closest('.pkg-card')||el);\n"
        "    if(el&&!el.hidden) out.push(id); }\n"
        "  return out; }\n"
        "function syncCount(){ if(!count) return; var vis=visAnchors();\n"
        "  var at=curId?vis.indexOf(curId):-1; if(at<0) curId=null;\n"
        "  count.textContent='change '+(at<0?0:at+1)+' of '+vis.length; }\n"
        "function go(step){ var vis=visAnchors(); if(!vis.length){ syncCount(); return; }\n"
        "  var at=curId?vis.indexOf(curId):-1;\n"
        "  var next=at<0?(step>0?0:vis.length-1):(at+step+vis.length)%vis.length;\n"
        "  curId=vis[next];\n"
        "  if(count) count.textContent='change '+(next+1)+' of '+vis.length;\n"
        "  var id=curId;\n"
        "  // Navigation always lands on the FRONT (live) face: a flipped card flips back\n"
        "  // instantly before the reveal/flash - the annotations being walked live there.\n"
        "  var rec=window.RL_DECK?window.RL_DECK.findByAnchor(id):null;\n"
        "  if(rec){ if(rec.el&&rec.el.classList) rec.el.classList.remove('rl-flipped','rl-flip-anim','rl-flip-mid');\n"
        "    if(window.rlRevealRec) window.rlRevealRec(rec); return; }\n"
        "  var el=document.getElementById(id);\n"
        "  el=el&&(el.closest('.pkg-card')||el);\n"
        "  if(el){ el.classList.remove('rl-flipped','rl-flip-anim','rl-flip-mid');\n"
        "    el.scrollIntoView({block:'start'}); if(window.RL_flash) window.RL_flash(el); }\n"
        "}\n"
        "var pv=document.getElementById('rl-diff-prev'),nx=document.getElementById('rl-diff-next');\n"
        "if(pv) pv.addEventListener('click',function(){go(-1);});\n"
        "if(nx) nx.addEventListener('click',function(){go(1);});\n"
        "// Filter controls re-run the pipeline; re-sync the visible-change counter after they do\n"
        "// (rAF: applyFilters has finished by the next frame). Delegated, so virt remounts and\n"
        "// dropdowns alike are covered.\n"
        "document.addEventListener('click',function(e){ var t=e.target&&e.target.closest&&\n"
        "  e.target.closest('.assess-seg-btn,#rl-diff-showall');\n"
        "  if(t) requestAnimationFrame(syncCount); });\n"
        "document.addEventListener('change',function(){ requestAnimationFrame(syncCount); });\n"
        "// THE FLIP (delegated: survives Deck remounts of virt cards; user-directed\n"
        "// 2026-07-30). Half-turn to edge-on, swap faces at the midpoint, same transition\n"
        "// carries the card back flat; reduced-motion (and any missed transitionend, via\n"
        "// the timeout backstop) swaps instantly. Both faces are BAKED - a flip is a class\n"
        "// toggle, never a re-render. Each face's own button is the aria truth (front\n"
        "// 'Previous scan' aria-pressed=false, back 'Current scan' aria-pressed=true).\n"
        "function doFlip(card){\n"
        "  var m=window.matchMedia&&window.matchMedia('(prefers-reduced-motion: reduce)');\n"
        "  if(m&&m.matches){ card.classList.toggle('rl-flipped'); return; }\n"
        "  if(card.classList.contains('rl-flip-anim')) return;\n"
        "  card.classList.add('rl-flip-anim','rl-flip-mid');\n"
        "  var swapped=false;\n"
        "  function half(){ if(swapped)return; swapped=true;\n"
        "    card.classList.toggle('rl-flipped');\n"
        "    card.classList.remove('rl-flip-mid');\n"
        "    setTimeout(function(){ card.classList.remove('rl-flip-anim'); },280);\n"
        "  }\n"
        "  card.addEventListener('transitionend',half,{once:true});\n"
        "  setTimeout(half,320);\n"
        "}\n"
        "document.addEventListener('click',function(e){\n"
        "  var t=e.target&&e.target.closest&&e.target.closest('.rl-diff-flip');\n"
        "  if(!t)return; e.preventDefault();\n"
        "  var card=t.closest('.pkg-card');\n"
        "  if(!card||!card.querySelector('.rl-diff-backface'))return;\n"
        "  doFlip(card);\n"
        "});\n"
        "if(window.__rlApplyFilters) window.__rlApplyFilters();\n"
        "syncCount(); requestAnimationFrame(syncCount);\n"
        "window.addEventListener('load',function(){requestAnimationFrame(syncCount);});\n"
        "})();</script>"
    )


def render_report(plan, policy_by_purl, bridge_port=_BRIDGE_PORT, bridge_token="",
                  diff_baseline=None, diff_meta=None, diff_baseline_packages=None):
    global _DISABLED_ASSESS, _INTERACTIVE, _VERSION_AGE_DAYS, _THREAT_MODEL
    _INTERACTIVE = True   # a full report is always interactive (defensive: a prior card-only build set it False)
    _THREAT_MODEL = (plan.get("analysis", {}) or {}).get("threat_model") or ""
    _DISABLED_ASSESS = _disabled_assess_cats(plan)   # categories the profile turned off -> "disabled" cards
    _VERSION_AGE_DAYS = _min_version_age(plan)
    report   = plan.get("analysis", {}).get("report", {})
    packages = plan.get("analysis", {}).get("packages", [])
    # Provenance/actionability map for the kebab gate (single build). Rebuilt each call so a second
    # report in the same process (tests) can't inherit a stale level.
    _ACT_LEVELS.clear()
    for _p in packages:
        _lvl = (_p.get("provenance") or {}).get("level", "")
        if _lvl:
            _ACT_LEVELS[_act_key(_p.get("manifest_id", ""), _p.get("purl", ""))] = _lvl
    _SCAN_TARGET.clear()
    _SCAN_TARGET.update(((plan.get("analysis", {}).get("recipe") or {}).get("target")) or {})
    # Per-build sequence reset, same rule as the per-build globals above: without it a second
    # render in one process numbers its evidence ids from where the first stopped, so two
    # renders of the SAME plan are not byte-identical (single-render CLI output is unchanged).
    global _EVID_SEQ
    _EVID_SEQ = 0
    # Scan diff: computed ONLY when a baseline was handed in; an empty _DIFF disables every
    # diff hook below, keeping the no-flag render byte-identical.
    _DIFF.clear()
    if diff_baseline is not None:
        _DIFF.update(compute_scan_diff(plan, diff_baseline, diff_meta or {}))
        # The captured baseline PACKAGE DATA: the source the embedded before-cards are
        # rendered from (absent = no panels, the diff still renders).
        if diff_baseline_packages:
            _DIFF["baseline_packages"] = prepare_diff_baseline_packages(diff_baseline_packages, plan)
    impl     = plan.get("analysis", {}).get("implementation") or {}
    stats    = _collect_stats(packages)
    project  = Path(report.get("project", "Unknown")).name
    manifests    = report.get("manifests", [])
    scan_time    = _parse_iso(manifests[0].get("assessed_at")) if manifests else None
    # Source root for reachability snippets; a recorded root goes stale when the folder moves.
    project_root = _resolve_project_root(report, manifests)

    # Show EVERY package, not just flagged ones. The old report hid clean/approved packages, but the
    # version switcher now lets you upgrade any dependency (e.g. a clean package that is years behind
    # latest), so a clean package still needs a visible, actionable card + table row. _pkg_sort_key
    # keeps the flagged ones on top and clean/APPROVE ones at the bottom.
    active_pkgs = list(packages)
    reverse_deps = build_reverse_deps(packages)

    table_pkgs = sorted(packages, key=_pkg_sort_key)
    linked_purls = {p.get("purl", "") for p in active_pkgs}

    # Map CVE ID → the direct (non-transitive) finding for that CVE (via-row authoritative risk tag).
    cve_source_finding = _cve_source_finding_map(packages)

    pkg_table = (
        _summary_table(table_pkgs, reverse_deps=reverse_deps, linked_purls=linked_purls, cve_source_finding=cve_source_finding)
        if table_pkgs
        else f'<p>{_ICONS["resolved"]} No packages found in the scan.</p>'
    )

    active_pkgs.sort(key=_pkg_sort_key)

    # The one manifest label (project-relative, collision-proofed) on every surface: the card
    # "Direct dependency in ..." lines and the dep-tree section heads must match the dropdown,
    # or selecting `backend/package.json` filters cards that still just say `package.json`.
    manifest_map = _manifest_label_map(manifests, project_root)

    # Version drift: the same package (base purl, no @version) present at multiple versions in the
    # resolved graph. Annotate each card with the OTHER coexisting versions so its version switcher
    # can list them as "Other" rows that jump to the sibling card -- surfacing that the project needs
    # several versions of the package. Grouped over the rendered cards so every "Other" row has a target.
    _drift_by_base: dict = {}
    for _p in active_pkgs:
        _base = _p.get("purl", "").split("?")[0].rsplit("@", 1)[0]
        _drift_by_base.setdefault(_base, []).append(_p)
    for _p in active_pkgs:
        _base = _p.get("purl", "").split("?")[0].rsplit("@", 1)[0]
        _group = _drift_by_base.get(_base) or []
        if len(_group) < 2:
            continue
        sibs = []
        for _q in _group:
            if _q is _p:
                continue
            _qp = _q.get("purl", "")
            sibs.append({
                "version":     _purl_name_version(_qp)[1],
                "published":   _q.get("published"),
                "status":      _q.get("effective_status", ""),
                "removed":     _q.get("removed"),
                "quarantined": _q.get("quarantined"),
                "anchor":      _pkg_anchor(_qp, _q.get("manifest_id", "")),
            })
        sibs.sort(key=lambda s: _date_sort_key(s.get("published")), reverse=True)  # newest sibling first
        _p["_drift_siblings"] = sibs

    # Virtualize the findings section once there are enough cards that a live DOM of all of them would
    # cost Firefox/Safari per-interaction restyle/reflow. Below the threshold, cards render live as before.
    virt = len(active_pkgs) > _VIRT_PKGS

    linked_short = frozenset(short_purl(p) for p in linked_purls)
    cards = []
    excluded = []
    seen_purls: set = set()
    manifests_by_purl: dict = {}
    for pkg in active_pkgs:
        manifests_by_purl.setdefault(pkg.get("purl", ""), []).append(pkg.get("manifest_id", ""))
    warned, loose_warnings = _scan_warnings(packages, manifests)
    for pkg in active_pkgs:
        purl = pkg.get("purl", "")
        pkg["_first_occurrence"] = purl not in seen_purls
        pkg["_sibling_manifests"] = manifests_by_purl.get(purl, [])
        pkg["_scan_warnings"] = warned.get(_warning_key(pkg.get("manifest_id"), purl), [])
        seen_purls.add(purl)
        cards.append(_pkg_card(
            pkg, reverse_deps, scan_time,
            policy_by_purl, manifest_map, linked_purls, project_root,
            cve_source_finding, virt, linked_short,
        ))
        for f in pkg.get("findings", []):
            if (f.get("triage") or {}).get("verdict") == "FALSE_POSITIVE":
                notes = (f.get("triage") or {}).get("notes", "") or ""
                excluded.append((f["id"], pkg["purl"], "FALSE POSITIVE", notes))
            elif "TRIAGED" in ((f.get("assessment") or {}).get("exploit") or []):
                excluded.append((f["id"], pkg["purl"], "TRIAGED",
                                 "rl-protect attributed this CVE to a transitive dependency "
                                 "not directly managed in this project. No action required."))

    if not active_pkgs:
        findings_html = f'<p>{_ICONS["resolved"]} No packages found in the scan.</p>'

    blocked_html = _blocked_section(packages, linked_purls)
    scan_warnings_html = _scan_warnings_callout(loose_warnings)

    # Implementation
    impl_html = ""
    if impl:
        impl_parts = []
        files = impl.get("files_changed") or []
        impl_packages = [entry for entry in (impl.get("packages") or []) if isinstance(entry, dict)]
        impl_run = impl.get("run") if isinstance(impl.get("run"), dict) else {}
        narrative = _impl_narrative(impl_run, impl_packages, files, impl.get("test_results") or {})
        if narrative:
            impl_parts.append(narrative)
        tables = _impl_tables(impl_run, impl_packages, linked_purls, _impl_recorded_reviews(active_pkgs),
                              _impl_rollup_ids(packages))
        if tables:
            impl_parts.append(tables)
        if files:
            items = "".join(
                f'<li>{_code(fc["path"])}'
                f'<span class="impl-change">{_esc(fc.get("change",""))}</span></li>'
                for fc in files
            )
            impl_parts.append(
                f'<p class="impl-label">Files changed</p>'
                f'<ul class="impl-files">{items}</ul>'
            )
        tr = impl.get("test_results")
        if tr:
            passed, failed = tr.get("passed", 0), tr.get("failed", 0)
            # Zero executed tests is the absence of a verdict, not a green one: a suite that
            # never ran must not wear the Passed badge (the notes below carry why it did not
            # run). Failed always wins; Passed requires at least one executed test.
            if failed > 0:
                status_str, badge_kind = f'{_ICONS["blocked"]} Failed', "fail"
            elif passed > 0:
                status_str, badge_kind = f'{_ICONS["resolved"]} Passed', "pass"
            else:
                status_str, badge_kind = f'{_ICONS["pending"]} Not run', "warn"
            impl_parts.append(
                f'<p class="impl-label">Test suite</p>'
                f'<div class="impl-test-result">'
                f'<span class="badge badge-{badge_kind}">{status_str}</span>'
                f'<span class="impl-test-counts">'
                f'<strong>{passed}</strong> passed &nbsp; <strong>{failed}</strong> failed</span>'
                f'<span class="impl-test-suite">{_esc(tr.get("suite",""))}</span>'
                f'</div>'
            )
            if tr.get("notes"):
                impl_parts.append(f'<p><em>{_esc(tr["notes"])}</em></p>')
        header = (
            '<div class="pkg-card-header">'
            f'<div class="pkg-header-row"><h3>{_ICONS["fix"]} Changes &amp; Test Results</h3></div>'
            f'{_impl_meta(impl_run)}'
            '</div>'
        )
        impl_html = (
            '<h2 id="implementation">Implementation</h2>'
            f'<div class="pkg-card">{header}'
            f'<div class="pkg-card-body">'
            + "".join(impl_parts)
            + '</div></div>'
        )

    findings_html = "".join(cards)

    # Appendix
    appendix_html = ""
    if excluded:
        ex_rows = []
        for id_, full_purl, tag, detail in excluded:
            sp = short_purl(full_purl)
            pkg_cell = (
                _a(f"#{purl_to_anchor(full_purl)}", _code(sp))
                if full_purl in linked_purls
                else _code(sp)
            )
            reason_cell = f'<span class="excl-tag">{_esc(tag)}</span>'
            if detail:
                reason_cell += f'<span class="excl-detail">{_esc(detail)}</span>'
            ex_rows.append([_esc(id_), pkg_cell, reason_cell])
        appendix_html = (
            '<h2 id="appendix">Appendix — Excluded Findings</h2>'
            + _dt_table(["CVE/GHSA", "Package", "Reason"], ex_rows)
        )

    # Build dependency tree data keyed by manifest_id
    active_purls = {p.get("purl", "") for p in active_pkgs}
    dt_data = _dep_tree_data(packages, manifest_map, active_purls)
    dt_script = '<script>window.__dt={json};</script>'.format(
        json=json.dumps(dt_data).replace('</', '<\\/')
    )

    # Scan-diff assembly (empty strings when the mode is off). The nav list is the changed
    # cards in DECK ORDER plus the removed-package ghosts appended after them.
    diff_pieces = {"css": "", "bar": "", "removed": "", "js": ""}
    if _DIFF:
        changed_anchors = [
            _pkg_anchor(p.get("purl", ""), p.get("manifest_id", ""))
            for p in active_pkgs
            if _diff_pkg_key(p.get("manifest_id", ""), p.get("purl", "")) in _DIFF["changed"]
        ]
        removed_anchors = [f"diff-removed-{i}" for i in range(len(_DIFF["removed_pkg"]))]
        diff_pieces["css"] = _DIFF_CSS
        diff_pieces["bar"] = _diff_bar_html(_fmt_scan_moment(scan_time), len(active_pkgs))
        diff_pieces["removed"] = _diff_removed_cards()
        diff_pieces["js"] = _diff_js(changed_anchors + removed_anchors, len(removed_anchors))

    body = "\n".join([
        f'<div class="report-header">{_LOGO_SVG}<h1>Supply Chain Security Report — {_esc(project)}</h1></div>',
        # A conditional ELEMENT, never an empty string: "\n".join would keep an empty line and
        # break the no-flag render's byte-identity.
        *([diff_pieces["css"] + diff_pieces["bar"]] if _DIFF else []),
        _pipeline_meta(plan),
        '<h2 id="summary">Summary</h2>',
        _dashboard(packages, stats),
        *([scan_warnings_html] if scan_warnings_html else []),
        _actions_section(packages),
        _package_age_chart(packages, plan),
        _vuln_lifecycle_chart(packages, plan),
        _license_compliance_card(packages, linked_purls, reverse_deps),
        _packages_heading(manifests, project_root),
        _assessment_filter(table_pkgs, cve_source_finding=cve_source_finding, plan=plan),
        pkg_table,
        '<h2 id="findings">Findings</h2>',
        # Wrapped so planning mode can keep just the package cards visible (#rl-pkgs) and
        # hide every other report section via CSS. In virtualized mode the cards are inert <template>s
        # and #rl-vport is the live mount point the windowing core fills; otherwise cards are baked live.
        # The trailing #rl-deck-empty is the Findings empty state (approved variant A): hidden at
        # rest, revealed by applyFilters/_syncDeckEmpty when the pipeline hides every card.
        (f'<section id="rl-pkgs"><div id="rl-vport"></div>{findings_html}{diff_pieces["removed"]}{_DECK_EMPTY_HTML}</section>'
         if virt else f'<section id="rl-pkgs">{findings_html}{diff_pieces["removed"]}{_DECK_EMPTY_HTML}</section>'),
        *([blocked_html] if blocked_html else []),
        impl_html,
        appendix_html,
        _FOOTER,
        dt_script,
        *([diff_pieces["js"]] if _DIFF else []),
    ])
    recorded_profile = (plan.get("analysis", {}).get("profile") or {}).get("path") or ""
    return _html_page(f"Supply Chain Security Report — {project}", body, recorded_profile,
                      bridge_port=bridge_port, bridge_token=bridge_token, pkg_count=len(packages),
                      virt=virt)


# ---------------------------------------------------------------------------
# Dependency-tree data (window.__dt) — ONE builder shared by the full report, the
# package-card inline tree panel, and the standalone `dependency-tree` view.
# ---------------------------------------------------------------------------

def _dep_tree_data(packages, manifest_map, active_purls):
    """`{manifest_id: {file, packages:[...]}}` — the window.__dt payload the RL_DT renderer
    consumes. `active_purls` marks packages that have a card in the current document (the
    modal's click-to-navigate anchors); embed hosts pass all purls and render without anchors."""
    # First pass: collect every purl that is referenced as a dep of another package.
    # Packages NOT in this set are roots — i.e., direct manifest dependencies.
    _dep_refs: dict[str, set] = {}
    for pkg in packages:
        mid = pkg.get("manifest_id", "")
        if mid not in _dep_refs:
            _dep_refs[mid] = set()
        for dep in (pkg.get("dependencies") or []):
            _dep_refs[mid].add(dep.split("?")[0])

    dt_data = {}
    for pkg in packages:
        mid = pkg.get("manifest_id", "")
        if mid not in dt_data:
            dt_data[mid] = {"file": manifest_map.get(mid, mid), "packages": []}
        _is_malware = any(
            f.get("type") in ("threats", "malware")
            for f in (pkg.get("findings") or [])
        )
        _has_card = pkg["purl"] in active_purls
        _is_direct = pkg["purl"].split("?")[0] not in _dep_refs.get(mid, set())
        dt_data[mid]["packages"].append({
            "purl":       pkg["purl"],
            # the reconciled badge (same as the card/tiles) — raw effective_status misses a package
            # held at WARN/REJECT only by residual SAFE risk, colouring the dep-tree node too green.
            "rec":        _pkg_badge(pkg),
            "status":     _pkg_worst_status(pkg),
            "mal":        _is_malware,
            "card":       _has_card,
            "direct":     _is_direct,
            "deps":       pkg.get("dependencies", []),
            "pub":        pkg.get("published"),
            "lic":        pkg.get("license", ""),
            "removed":    bool(pkg.get("removed")),
            "quarantined":bool(pkg.get("quarantined")),
        })
    return dt_data


def _dt_embed_scripts(dt_data):
    """Script tags an embed shell (package card / standalone tree) needs before mounting the
    RL_DT renderer: the icon table, the tree data, and the shared core."""
    # Computed OUTSIDE the f-string: the </ break-up needs backslashes, and a backslash in an
    # f-string expression part is a SyntaxError before Python 3.12 (see _opt in the version
    # selector for the same fix and why it matters).
    embedded_dt = json.dumps(dt_data).replace("</", "<\\\\/")
    return (
        f'<script>window.RL_ICO={json.dumps(_ICONS)};\n'
        f'window.__dt={embedded_dt};</script>\n'
        f'<script>{_DT_CORE_JS}</script>\n'
    )


# ---------------------------------------------------------------------------
# Card-only render mode (the `package-card` view — a single package card in a minimal,
# non-interactive HTML shell, for embedding in a chat reply). Reuses the SAME `_pkg_card`
# renderer as the full report (one canonical card path — no duplicate implementation).
# ---------------------------------------------------------------------------

_CARD_ONLY_JS = r'''(function(){var frameToken=new URLSearchParams(location.search).get("frame")||"";function post(type,href){parent.postMessage({type:type,token:frameToken,href:href},'*');}function apply(callout){if(!callout)return;var boxes=callout.querySelectorAll('.pol-filter input'),rows=callout.querySelectorAll('tr.pol-row'),on={};Array.prototype.forEach.call(boxes,function(box){if(box.checked)on[box.getAttribute('data-st')]=true;});Array.prototype.forEach.call(rows,function(row){row.style.display=!boxes.length||on[row.getAttribute('data-status')]?'':'none';});}function init(){Array.prototype.forEach.call(document.querySelectorAll('.callout-policy'),apply);var report=document.querySelector('.pkg-fullreport[href]:not([hidden])');if(report)post('spectra-package-card-report-link',report.href);}if(document.readyState==='loading')document.addEventListener('DOMContentLoaded',init,{once:true});else init();document.addEventListener('change',function(event){if(event.target&&event.target.matches('.pol-filter input'))apply(event.target.closest('.callout-policy'));});document.addEventListener('click',function(event){var row=event.target.closest&&event.target.closest('tr.cve-row');if(row){var detail=row.nextElementSibling;if(detail&&detail.classList.contains('cve-detail-row')){var opening=detail.hidden;detail.hidden=!opening;row.classList.toggle('cve-row-open',opening);return;}}var link=event.target.closest&&event.target.closest('a[target="_blank"][href]');if(link){event.preventDefault();post('spectra-package-card-link',link.href);}});document.addEventListener('rl-dt-modal',function(event){var open=event&&event.detail&&event.detail.open;var root=document.querySelector('.report');var height=root?Math.ceil(root.getBoundingClientRect().height):0;parent.postMessage({type:'spectra-package-card-size',token:frameToken,height:open?Math.max(height,560):height},'*');});})();'''
def _embed_norm_base(value):
    """Encoding-insensitive base purl for the single-artifact lookups (card / dependency
    tree): strip the ?qualifier and decode %-escapes, so a decoded scoped-npm request
    (pkg:npm/@babel/core@1) resolves the plan's percent-encoded record. The same
    normalization the in-page normP jump matcher applies, on the Python side."""
    base = str(value or "").split("?")[0]
    try:
        return unquote(base)
    except Exception:
        return base.replace("%40", "@")


def _card_only_page(card_html, title, theme="auto", interactive=False, tree=None):
    """Minimal self-contained HTML shell for ONE package card. Carries the report's theme tokens + CSS
    so the card is styled identically to the full report, but NO report JS, plan bar, dashboard, or
    navigation. `theme` ∈ dark/light/auto (auto follows sessionStorage/OS like the full report).
    Padding is trimmed so the card sits flush for an iframe.

    `interactive` defaults False (the card is fully static — the chat-card use). When True the card's
    kebabs are emitted (see `render_package_card`), so the shell ALSO ships the kebab/menu CSS
    (`_BRIDGE_CSS`) to style them — but it still ships NO JS: an interactive host (the Electron app)
    must supply the menu behavior and bridge token itself. Do not set interactive True for a
    plain static embed.

    `tree` (optional) = {"data": <__dt payload>}: ships the report's dep-tree MODAL (markup,
    RL_DT core, modal JS, data) in the card shell, so the card's own "Show in tree" link opens
    the same modal it opens in the full report. Anchors are pre-stripped from the data by the
    caller (a single-card embed has no deck to navigate)."""
    theme = theme if theme in ("dark", "light", "auto") else "auto"
    interactive_css = _BRIDGE_CSS if interactive else (
        # The card header's column layout (main content | links) normally rides in the
        # bridge CSS, which a non-interactive shell does not ship. Recreate ONLY the
        # layout here -- none of the bridge's drag affordances -- so the header links
        # column (Show in tree) sits beside the header exactly as in the full report.
        'body.rl-card-only .pkg-header-main{display:flex;align-items:flex-start;gap:14px;}\n'
        'body.rl-card-only .pkg-drag-zone{flex:1;min-width:0;}\n'
        'body.rl-card-only .pkg-drag-content{display:flex;flex-direction:column;gap:6px;}\n'
    )
    tree_html = ""
    if tree:
        purl_disp = (
            'window.RL_purlDisp=window.RL_purlDisp||function(p){if(!p)return "";'
            'var i=p.indexOf("?");var b=i<0?p:p.slice(0,i);var q=i<0?"":p.slice(i);'
            'try{b=decodeURIComponent(b);}catch(e){b=b.replace(/%40/gi,"@");}return b+q;};'
        )
        tree_html = (
            f'{_dt_embed_scripts(tree.get("data") or {})}'
            f'{_DT_MODAL}\n'
            f'<script>{purl_disp}</script>\n'
            f'<script>{_DT_MODAL_JS}</script>\n'
        )
    if theme == "auto":
        html_attrs = 'data-theme="light"'
        theme_script = (
            '<script>(function(){try{'
            'var t=sessionStorage.getItem("theme")||(matchMedia("(prefers-color-scheme:dark)").matches?"dark":"light");'
            'var h=document.documentElement;h.dataset.theme=t;h.style.colorScheme=t;'
            '}catch(e){}})();</script>\n')
    else:
        html_attrs = f'data-theme="{theme}" style="color-scheme:{theme}"'
        theme_script = ""
    return (
        f'<!DOCTYPE html>\n<html lang="en" {html_attrs}>\n<head>\n'
        f'<meta charset="utf-8">\n'
        f'{theme_script}'
        f'<meta name="viewport" content="width=device-width,initial-scale=1">\n'
        f'{_favicon_link()}'
        f'<title>{_esc(title)}</title>\n'
        f'<style>\n{_THEME_TOKENS}{_CSS}{interactive_css}\n'
        f'body.rl-card-only{{margin:0;background:transparent;}}'
        f'body.rl-card-only .report{{max-width:1100px;margin:0 auto;padding:16px;}}'
        f'body.rl-card-only .pkg-card{{margin:0;}}'
        f'body.rl-card-only .pkg-fullreport{{display:none;}}'
        f'</style>\n</head>\n<body class="rl-card-only">\n'
        f'<script>{_CARD_ONLY_JS}</script>\n'
        f'{_sprite_defs()}\n'
        f'<div class="report">\n{card_html}\n{tree_html}</div>\n'
        f'</body>\n</html>\n'
    )


def render_package_card(plan, options=None):
    """Render a SINGLE package's card in the `package-card` view — the canonical `_pkg_card` renderer
    wrapped in a minimal, non-interactive shell (no second card implementation).

    `options` is the versioned render request: `{schemaVersion:1, view:"package-card",
    focus:{purl}, theme, interactive}`. `interactive` defaults False (card-only mode).

    Returns `{html, resolved_purl, view, found, interactive, theme, height_estimate}`. When the
    requested purl is absent from the plan, `found` is False and `html` is a small "not found" card."""
    global _DISABLED_ASSESS, _INTERACTIVE, _VERSION_AGE_DAYS, _THREAT_MODEL
    options = options or {}
    focus = options.get("focus") or {}
    want_purl = focus.get("purl") or options.get("purl") or ""
    theme = options.get("theme", "auto")
    interactive = bool(options.get("interactive", False))

    analysis = plan.get("analysis", {})
    _THREAT_MODEL = (analysis or {}).get("threat_model") or ""
    report   = analysis.get("report", {})
    packages = analysis.get("packages", [])

    # Locate the target package: exact purl first, then encoding-insensitive base purl
    # (ignoring the ?artifact= qualifier and %-escape differences).
    want_base = _embed_norm_base(want_purl)
    pkg = (next((p for p in packages if p.get("purl") == want_purl), None)
           or next((p for p in packages if _embed_norm_base(p.get("purl")) == want_base), None))

    _DISABLED_ASSESS = _disabled_assess_cats(plan)
    _VERSION_AGE_DAYS = _min_version_age(plan)
    _ACT_LEVELS.clear()
    for _p in packages:
        _lvl = (_p.get("provenance") or {}).get("level", "")
        if _lvl:
            _ACT_LEVELS[_act_key(_p.get("manifest_id", ""), _p.get("purl", ""))] = _lvl
    _SCAN_TARGET.clear()
    _SCAN_TARGET.update(((plan.get("analysis", {}).get("recipe") or {}).get("target")) or {})
    _INTERACTIVE = interactive
    try:
        if pkg is None:
            title = f"Package not found — {short_purl(want_purl) or want_purl}"
            card = (f'<div class="pkg-card pkg-card-pass"><div class="pkg-card-header">'
                    f'<div class="pkg-header-main"><h3>{_ICONS["blocked"]} Package not found</h3></div></div>'
                    f'<div class="pkg-card-body"><p>No package matching '
                    f'<code>{_esc(want_purl)}</code> was found in this scan.</p></div></div>')
            return {"html": _card_only_page(card, title, theme), "resolved_purl": None,
                    "view": "package-card", "found": False, "interactive": interactive,
                    "theme": theme, "height_estimate": 0}

        manifests    = report.get("manifests", [])
        scan_time    = _parse_iso(manifests[0].get("assessed_at")) if manifests else None
        # Same project-root resolution as the full report.
        project_root = _resolve_project_root(report, manifests)
        # The full report's manifest label (project-relative, collision-proofed), so an
        # embedded card names its manifest exactly as the report deck does.
        manifest_map = _manifest_label_map(manifests, project_root)
        reverse_deps = build_reverse_deps(packages)
        linked_purls = {p.get("purl", "") for p in packages}
        cve_source_finding = _cve_source_finding_map(packages)
        policy_by_purl = _load_policy_violations(plan)

        # Version-drift siblings: if the same base purl exists at several versions in this plan, the
        # switcher lists the others as "Other" rows (parity with the full report). Annotate the target.
        _base = pkg.get("purl", "").split("?")[0].rsplit("@", 1)[0]
        _group = [q for q in packages if q.get("purl", "").split("?")[0].rsplit("@", 1)[0] == _base]
        if len(_group) > 1:
            sibs = []
            for _q in _group:
                if _q is pkg:
                    continue
                _qp = _q.get("purl", "")
                sibs.append({"version": _purl_name_version(_qp)[1], "published": _q.get("published"),
                             "status": _q.get("effective_status", ""), "removed": _q.get("removed"),
                             "quarantined": _q.get("quarantined"),
                             "anchor": _pkg_anchor(_qp, _q.get("manifest_id", ""))})
            sibs.sort(key=lambda s: _date_sort_key(s.get("published")), reverse=True)
            pkg["_drift_siblings"] = sibs
        pkg["_sibling_manifests"] = [q.get("manifest_id", "") for q in packages if q.get("purl") == pkg.get("purl")]
        pkg["_sibling_links"] = False
        pkg["_scan_warnings"] = _scan_warnings(packages, manifests)[0].get(_warning_key(pkg.get("manifest_id"), pkg.get("purl")), [])

        card = _pkg_card(pkg, reverse_deps, scan_time, policy_by_purl, manifest_map,
                         linked_purls, project_root, cve_source_finding, virt=False)
        resolved = pkg.get("purl", "")
        title = short_purl(resolved) or resolved
        # The dep-tree modal, scoped to this package's manifest. `card` flags are stripped
        # so tree rows never render as navigation anchors (a single-card embed has no deck).
        mid = pkg.get("manifest_id", "")
        dt_all = _dep_tree_data(packages, manifest_map, linked_purls)
        scoped = {mid: dt_all.get(mid, {"file": manifest_map.get(mid, mid), "packages": []})}
        for entry in scoped[mid].get("packages") or []:
            entry["card"] = False
        tree = {"data": scoped}
        return {"html": _card_only_page(card, title, theme, interactive, tree=tree), "resolved_purl": resolved,
                "view": "package-card", "found": True, "interactive": interactive,
                "theme": theme, "height_estimate": _card_height_est(pkg)}
    finally:
        _INTERACTIVE = True   # restore the default so a later full-report build is unaffected


# ---------------------------------------------------------------------------
# Standalone dependency-tree render mode (the `dependency-tree` view — the report's
# dep-tree visualization as its own self-contained page). Same RL_DT core, same CSS,
# with the modal's controls (Rejected only / direction toggle) as page chrome.
# ---------------------------------------------------------------------------

_TREE_ONLY_JS = """\
(function(){
  const container=document.getElementById('dt-pre');
  const dirBtn=document.getElementById('dt-dir');
  const filterBtn=document.getElementById('dt-filter');
  let rev=false,onlyReject=false;
  const opts=window.__dtView||{};
  function render(){
    window.RL_DT.render(container,{data:window.__dt,mid:opts.mid,purl:opts.purl,rev:rev,onlyReject:onlyReject,anchors:false});
  }
  if(filterBtn)filterBtn.addEventListener('click',()=>{onlyReject=!onlyReject;filterBtn.classList.toggle('active',onlyReject);render();});
  if(dirBtn)dirBtn.addEventListener('click',()=>{rev=!rev;dirBtn.innerHTML=window.RL_ICO.swap+(rev?' What it needs':' Who uses this');dirBtn.classList.toggle('active',rev);render();});
  render();
})();
"""


def render_dependency_tree(plan, options=None):
    """Render ONE package's dependency tree in the `dependency-tree` view — the report's
    dep-tree modal promoted to a standalone, self-contained page (same RL_DT renderer,
    same data builder, no second implementation).

    `options` mirrors the card request: `{schemaVersion:1, view:"dependency-tree",
    focus:{purl}, theme}`. Returns `{html, resolved_purl, view, found, theme,
    height_estimate}`; an absent purl returns `found: False` with a small notice page."""
    options = options or {}
    focus = options.get("focus") or {}
    want_purl = focus.get("purl") or options.get("purl") or ""
    theme = options.get("theme", "auto")
    theme = theme if theme in ("dark", "light", "auto") else "auto"

    analysis = plan.get("analysis", {})
    report   = analysis.get("report", {})
    packages = analysis.get("packages", [])
    manifests    = report.get("manifests", [])
    # Same project-root resolution and project-relative manifest label as the full report, so
    # the standalone dep-tree page names manifests exactly as the deck and dropdown do.
    project_root = _resolve_project_root(report, manifests)
    manifest_map = _manifest_label_map(manifests, project_root)

    want_base = _embed_norm_base(want_purl)
    pkg = (next((p for p in packages if p.get("purl") == want_purl), None)
           or next((p for p in packages if _embed_norm_base(p.get("purl")) == want_base), None))

    if theme == "auto":
        html_attrs = 'data-theme="light"'
        theme_script = (
            '<script>(function(){try{'
            'var t=sessionStorage.getItem("theme")||(matchMedia("(prefers-color-scheme:dark)").matches?"dark":"light");'
            'var h=document.documentElement;h.dataset.theme=t;h.style.colorScheme=t;'
            '}catch(e){}})();</script>\n')
    else:
        html_attrs = f'data-theme="{theme}" style="color-scheme:{theme}"'
        theme_script = ""

    def _page(title, body):
        return (
            f'<!DOCTYPE html>\n<html lang="en" {html_attrs}>\n<head>\n'
            f'<meta charset="utf-8">\n'
            f'{theme_script}'
            f'<meta name="viewport" content="width=device-width,initial-scale=1">\n'
            f'{_favicon_link()}'
            f'<title>{_esc(title)}</title>\n'
            f'<style>\n{_THEME_TOKENS}{_CSS}\n'
            f'body.rl-tree-only{{margin:0;background:transparent;}}'
            f'body.rl-tree-only .report{{max-width:1100px;margin:0 auto;padding:16px;}}'
            f'</style>\n</head>\n<body class="rl-tree-only">\n'
            f'{_sprite_defs()}\n'
            f'<div class="report">\n{body}\n</div>\n'
            f'</body>\n</html>\n'
        )

    if pkg is None:
        title = f"Dependency tree — package not found"
        body = (f'<div class="dt-standalone"><div class="dt-header">'
                f'<span class="dt-title">Dependency tree</span></div>'
                f'<div class="dt-body"><p>No package matching <code>{_esc(want_purl)}</code> '
                f'was found in this scan.</p></div></div>')
        return {"html": _page(title, body), "resolved_purl": None, "view": "dependency-tree",
                "found": False, "theme": theme, "height_estimate": 0}

    resolved = pkg.get("purl", "")
    mid = pkg.get("manifest_id", "")
    linked_purls = {p.get("purl", "") for p in packages}
    dt_all = _dep_tree_data(packages, manifest_map, linked_purls)
    dt_scoped = {mid: dt_all.get(mid, {"file": manifest_map.get(mid, mid), "packages": []})}

    meta_parts = []
    if pkg.get("published"):
        meta_parts.append(f'{_ICONS["calendar"]} Released {_esc(str(pkg.get("published"))[:10])}')
    if pkg.get("license"):
        meta_parts.append(f'{_ICONS["license"]} {_esc(pkg.get("license", ""))}')
    if pkg.get("removed"):
        meta_parts.append(f'{_ICONS["trash_red"]} Removed from registry')
    if pkg.get("quarantined"):
        meta_parts.append(f'{_ICONS["no_touch"]} Quarantined in Community')
    meta_html = "".join(f"<span>{part}</span>" for part in meta_parts)

    title = f"Dependency tree — {short_purl(resolved) or resolved}"
    body = (
        f'<div class="dt-standalone">'
        f'<div class="dt-header">'
        f'<span class="dt-title">{_ICONS["tree"]} Dependency tree</span>'
        f'<div class="dt-controls">'
        f'<button id="dt-filter" class="dt-ctrl-btn">&#x274C; Rejected only</button>'
        f'<button id="dt-dir" class="dt-ctrl-btn">&#x21C4; Who uses this</button>'
        f'</div></div>'
        f'<code class="dt-purl">{_esc(resolved)}</code>'
        f'<div class="dt-pkg-meta">{meta_html}</div>'
        f'<div class="dt-body"><div class="dt2-tree" id="dt-pre"></div></div>'
        f'</div>\n'
        f'{_dt_embed_scripts(dt_scoped)}'
        f'<script>window.__dtView={json.dumps({"mid": mid, "purl": resolved})};</script>\n'
        f'<script>{_TREE_ONLY_JS}</script>'
    )
    # Height: header chrome plus one 26px row per unique package in the manifest, bounded.
    rows = 1 + len(dt_scoped[mid].get("packages") or [])
    return {"html": _page(title, body), "resolved_purl": resolved, "view": "dependency-tree",
            "found": True, "theme": theme,
            "height_estimate": max(180, min(2400, 140 + 26 * rows))}


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--plan",     required=True, metavar="PATH")
    parser.add_argument("--output",   default=None,  metavar="PATH")
    parser.add_argument("--no-error-code", action="store_true", dest="no_error_code")
    parser.add_argument("--no-source-snippets", action="store_true", dest="no_source_snippets",
                        help="Do not embed source-code snippets in the reachability evidence "
                             "browser. Use for a shareable export so the report carries no user "
                             "code (call-site file:line references are still shown).")
    parser.add_argument("--bridge-port", type=int, default=_BRIDGE_PORT, metavar="N",
                        dest="bridge_port",
                        help="Port of the local bridge this report talks to (default "
                             f"{_BRIDGE_PORT}). Use a distinct port per project to keep "
                             "multiple reports/bridges from sharing one action queue.")
    # Card-only render mode (`package-card` view): emit ONE package's card in a minimal,
    # non-interactive HTML shell instead of the full report. For embedding in a chat reply.
    parser.add_argument("--package-card", default=None, metavar="PURL", dest="package_card",
                        help="Render only this package's card (non-interactive, minimal shell) "
                             "instead of the full report.")
    parser.add_argument("--theme", default="auto", choices=["auto", "light", "dark"],
                        help="Theme for --package-card / --dependency-tree output "
                             "(default auto = OS/sessionStorage).")
    # Standalone dependency-tree mode (`dependency-tree` view): the report's dep-tree
    # visualization for one package as its own self-contained page.
    parser.add_argument("--dependency-tree", default=None, metavar="PURL", dest="dependency_tree",
                        help="Render only this package's dependency tree (standalone page) "
                             "instead of the full report.")
    parser.add_argument("--render-request", default=None, metavar="JSON", dest="render_request",
                        help="Single-artifact render as a versioned JSON request "
                             "({schemaVersion,view,focus:{purl},theme,interactive}); view is "
                             "package-card or dependency-tree; a literal string or @path. Takes "
                             "precedence over --package-card/--dependency-tree.")
    # Scan diff: render the CURRENT plan against a previous run's finding capture, embedding
    # the run diff in the document (the Scan-diff bar + owned-voice annotations). ONE baseline
    # per document; no flag = byte-identical report. The app writes this render to the SIBLING
    # security-report-diff.html, never over the canonical report.
    parser.add_argument("--diff-baseline", default=None, metavar="PATH", dest="diff_baseline",
                        help="A previous run's findings.json capture to diff this render "
                             "against (the history store's per-finding capture). Absent = "
                             "no diff mode, byte-identical output.")
    parser.add_argument("--diff-baseline-meta", default=None, metavar="PATH", dest="diff_baseline_meta",
                        help="The baseline run's meta.json (runId/completedAt) for the "
                             "Scan-diff bar's comparison identity.")
    parser.add_argument("--diff-baseline-packages", default=None, metavar="PATH",
                        dest="diff_baseline_packages",
                        help="The baseline run's packages.json capture (full per-package "
                             "data). Enables the embedded 'Previous scan's card' panels; "
                             "absent = the diff renders without them.")
    args = parser.parse_args()

    global _SOURCE_SNIPPETS, _PLAN_ROOT
    _SOURCE_SNIPPETS = not args.no_source_snippets   # strip embedded source for a shareable export

    plan_path = Path(args.plan)
    _PLAN_ROOT = _plan_location_root(plan_path)
    plan      = _load(plan_path)

    # --- single-artifact mode: one package card OR one dependency tree, minimal shell,
    # machine-readable metadata to stderr ---
    if args.render_request or args.package_card or args.dependency_tree:
        if args.render_request:
            spec = args.render_request
            if spec.startswith("@"):
                spec = Path(spec[1:]).read_text(encoding="utf-8")
            options = json.loads(spec)
        elif args.dependency_tree:
            options = {"schemaVersion": 1, "view": "dependency-tree",
                       "focus": {"purl": args.dependency_tree}, "theme": args.theme}
        else:
            options = {"schemaVersion": 1, "view": "package-card",
                       "focus": {"purl": args.package_card}, "theme": args.theme,
                       "interactive": False}
        if options.get("view") == "dependency-tree":
            result = render_dependency_tree(plan, options)
        else:
            result = render_package_card(plan, options)
        if args.output:
            out_p = Path(args.output)
            tmp_p = out_p.with_name(f"{out_p.name}.tmp{os.getpid()}")
            tmp_p.write_text(result["html"] + "\n", encoding="utf-8")
            os.replace(tmp_p, out_p)
        else:
            print(result["html"])
        meta = {k: v for k, v in result.items() if k != "html"}
        meta["ok"] = True
        print(json.dumps(meta), file=sys.stderr)   # one-line machine-readable metadata
        sys.exit(0)

    policy_by_purl = _load_policy_violations(plan)

    # The bridge token lives beside the plan/queue in .rl-protect/plan/, so derive it from the
    # plan's directory (where the bridge also resolves it) — not from --output, which can differ.
    token = _bridge_token(plan_path.resolve().parent)
    diff_baseline = None
    diff_meta = None
    diff_packages = None
    if args.diff_baseline:
        try:
            document = json.loads(Path(args.diff_baseline).read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            print(f"Error: --diff-baseline: {exc}", file=sys.stderr)
            sys.exit(2)
        diff_baseline = document.get("findings") if isinstance(document, dict) else document
        if not isinstance(diff_baseline, list):
            print("Error: --diff-baseline: not a findings capture", file=sys.stderr)
            sys.exit(2)
        if args.diff_baseline_meta:
            try:
                diff_meta = json.loads(Path(args.diff_baseline_meta).read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError) as exc:
                print(f"Error: --diff-baseline-meta: {exc}", file=sys.stderr)
                sys.exit(2)
        if args.diff_baseline_packages:
            try:
                document = json.loads(Path(args.diff_baseline_packages).read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError) as exc:
                print(f"Error: --diff-baseline-packages: {exc}", file=sys.stderr)
                sys.exit(2)
            diff_packages = document.get("packages") if isinstance(document, dict) else document
            if not isinstance(diff_packages, list):
                print("Error: --diff-baseline-packages: not a packages capture", file=sys.stderr)
                sys.exit(2)
    html  = render_report(plan, policy_by_purl, bridge_port=args.bridge_port, bridge_token=token,
                          diff_baseline=diff_baseline, diff_meta=diff_meta,
                          diff_baseline_packages=diff_packages)

    if args.output:
        # Write atomically (temp in the same dir + os.replace) so a concurrent regenerate (the bridge
        # regenerates on a bridge-direct remove while the watch-loop may also regenerate) or a reader
        # serving the file never sees a half-written/empty report. PID-suffixed temp avoids two
        # concurrent writers colliding on the same temp name.
        out_p = Path(args.output)
        tmp_p = out_p.with_name(f"{out_p.name}.tmp{os.getpid()}")
        tmp_p.write_text(html + "\n", encoding="utf-8")
        os.replace(tmp_p, out_p)
        print(f"Report written to {args.output}", file=sys.stderr)
    else:
        print(html)

    packages = plan.get("analysis", {}).get("packages", [])
    unresolved = any(
        f.get("remediation") is None
        and (f.get("triage") or {}).get("verdict") not in ("FALSE_POSITIVE", "NOT_CVE", None)
        and "TRIAGED" not in ((f.get("assessment") or {}).get("exploit") or [])
        for pkg in packages
        for f in pkg.get("findings", [])
    )
    sys.exit(1 if unresolved and not args.no_error_code else 0)


if __name__ == "__main__":
    main()
