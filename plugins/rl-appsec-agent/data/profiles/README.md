# Embedded rl-protect preset profiles

These are copies of rl-protect's three predefined Open Source profiles, shipped so the
report's gear editor can offer them as "Start from a preset" when a project has no custom
`rl-profile.json` yet:

- `rl-oss-minimum.json`  -> "Open Source [minimum]"
- `rl-oss-baseline.json` -> "Open Source [baseline]"
- `rl-oss-hardened.json` -> "Open Source [hardened]"  (rl-protect's default)

Source of truth: the installed `rlprotect` package (`site-packages/rlprotect/rl-oss-*.json`).
These are embedded copies (the agent ships separately from rl-protect). **Refresh them when
rl-protect updates its bundled profiles**: copy the three `rl-oss-*.json` from the rlprotect
package dir over these files.
