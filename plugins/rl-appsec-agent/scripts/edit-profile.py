#!/usr/bin/env python3
"""edit-profile.py — apply the *deterministic* mechanics of an rl-profile edit, so the
watch-loop agent (and the report's "Ask an AI" profile assistant) doesn't hand-build the
JSON, the audit blocks, and the validate+save dance every time.

It can **add, update, or remove any rl-profile setting**:
  - generic dotted-path ops for scalars / objects / lists  (`set` verb)
  - audit-aware helpers for the structured, author-stamped parts:
        acceptance rules      (`accept` / `drop-acceptance`)
        scanner overrides     (`override` / `drop-override`)
        governance allow/block(`govern-add` / `govern-remove`)

Source of the profile to edit (in priority order):
  --from-action ID   the queued action's live, possibly-UNSAVED editor draft (built on)
  --profile PATH     a specific profile file
  (default)          the project's resolved rl-profile.json (or a fresh default if absent)

Every edit goes through the shared validator via `bridge.save_profile` — an invalid result
is refused and reported, never written. Prints a JSON `{summary, applied, ...}`; with
--answer ID it also answers the bridge `ask` so the editor reloads.

Examples:
  edit-profile.py set --from-action A1 --answer A1 --set governance.community.min_version_age=30
  edit-profile.py set --set assessments.malware.ignored=false
  edit-profile.py accept --category licenses --statement "Permissive licenses are fine" \\
                  --reason "Legal reviewed" --author me@x.com
  edit-profile.py override --code SQ14101 --blocker fail --reason "N/A on Linux" --author me@x.com
  edit-profile.py govern-add --list block --pattern 'pkg:npm/left-pad@*' --author me@x.com
"""
import argparse
import datetime
import json
import os
import sys
import urllib.parse
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import validator  # noqa: E402
import bridge      # noqa: E402

# Policy-level keys — a path that starts with one of these is assumed relative to
# configuration.policy, so callers can write the short `governance.community.min_version_age`
# instead of the full `configuration.policy.governance.community.min_version_age`.
_POLICY_KEYS = {
    "min_catalogue", "rl_scan_level", "rl_auto_approval",
    "assessments", "governance", "acceptance", "overrides", "modeling", "ai_code_intent",
}


def _now() -> str:
    return datetime.datetime.now().astimezone().isoformat(timespec="seconds")


def _unwrap(doc: dict) -> dict:
    return doc["rl-profile"] if isinstance(doc.get("rl-profile"), dict) else doc


def _read_json(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


def _load_source(args) -> dict:
    """Resolve the base profile (inner object, no rl-profile wrapper). The file is read
    through the SAME confined resolution `save_profile` writes to (`bridge.profile_path`),
    so read and write can never diverge — an out-of-project `--profile` is ignored for
    both, exactly as the bridge treats a client-supplied path."""
    if args.from_action:
        rec = bridge.load_state().get(args.from_action)
        if rec and isinstance(rec.get("profile"), dict):
            return _unwrap(rec["profile"])
        # no draft on the action -> fall through to the on-disk profile
    if args.base:
        try:
            return bridge.fork_base(args.base, bridge.project_dir())
        except ValueError as exc:
            raise SystemExit(str(exc))
    p = bridge.profile_path(args.profile)
    if p.exists():
        return _unwrap(_read_json(p))
    return bridge.default_profile()


# --- dotted-path helpers -----------------------------------------------------

def _norm(path: str) -> "list[str]":
    parts = [p for p in path.split(".") if p != ""]
    if parts and parts[0] in _POLICY_KEYS:
        return ["configuration", "policy"] + parts
    return parts


def _parse_val(raw: str):
    """JSON where possible (true/false/int/float/[]/{}), else the literal string."""
    try:
        return json.loads(raw)
    except (json.JSONDecodeError, ValueError):
        return raw


def _split_kv(spec: str) -> "tuple[str, str]":
    if "=" not in spec:
        raise ValueError(f"expected PATH=VALUE, got '{spec}'")
    k, v = spec.split("=", 1)
    return k.strip(), v


def _parent(inner: dict, parts: "list[str]", create: bool):
    node = inner
    for seg in parts[:-1]:
        nxt = node.get(seg)
        if not isinstance(nxt, dict):
            if not create:
                return None
            nxt = node[seg] = {}
        node = nxt
    return node


def _set_path(inner, path, value):
    parts = _norm(path)
    if not parts:
        raise ValueError("empty path")
    _parent(inner, parts, create=True)[parts[-1]] = value


def _unset_path(inner, path) -> bool:
    parts = _norm(path)
    par = _parent(inner, parts, create=False)
    if isinstance(par, dict) and parts[-1] in par:
        del par[parts[-1]]
        return True
    return False


def _append_path(inner, path, value):
    parts = _norm(path)
    par = _parent(inner, parts, create=True)
    lst = par.get(parts[-1])
    if lst is None:
        lst = par[parts[-1]] = []
    if not isinstance(lst, list):
        raise ValueError(f"{path} is not a list")
    lst.append(value)


def _remove_item(inner, path, value) -> int:
    parts = _norm(path)
    par = _parent(inner, parts, create=False)
    if not isinstance(par, dict) or not isinstance(par.get(parts[-1]), list):
        return 0
    lst = par[parts[-1]]
    kept = [x for x in lst if x != value]
    par[parts[-1]] = kept
    return len(lst) - len(kept)


def _policy(inner: dict) -> dict:
    return inner.setdefault("configuration", {}).setdefault("policy", {})


def _audit(author: str, reason: str) -> dict:
    return {"author": author, "timestamp": _now(), "reason": reason}


# --- verbs -------------------------------------------------------------------

def _do_set(inner, args) -> str:
    changes = []
    for spec in args.set:
        k, v = _split_kv(spec)
        _set_path(inner, k, _parse_val(v))
        changes.append(f"set `{k}` = {json.dumps(_parse_val(v))}")
    for k in args.unset:
        changes.append(f"removed `{k}`" if _unset_path(inner, k) else f"`{k}` was not present")
    for spec in args.append:
        k, v = _split_kv(spec)
        _append_path(inner, k, _parse_val(v))
        changes.append(f"appended to `{k}`")
    for spec in args.remove_item:
        k, v = _split_kv(spec)
        n = _remove_item(inner, k, _parse_val(v))
        changes.append(f"removed {n} item(s) from `{k}`")
    if not changes:
        raise ValueError("set needs at least one --set/--unset/--append/--remove-item")
    return "Profile updated: " + "; ".join(changes) + "."


def _do_accept(inner, args) -> str:
    lst = _policy(inner).setdefault("acceptance", {}).setdefault(args.category, [])
    lst.append({
        "enabled": not args.disabled,
        "statement": args.statement,
        "audit": _audit(args.author, args.reason),
    })
    return f"Added a **{args.category}** acceptance rule."


def _do_drop_acceptance(inner, args) -> str:
    acc = _policy(inner).get("acceptance", {})
    lst = acc.get(args.category, [])
    if args.match:
        kept = [r for r in lst if args.match.lower() not in str(r.get("statement", "")).lower()]
    else:
        kept = []
    removed = len(lst) - len(kept)
    if kept:
        acc[args.category] = kept
    else:
        acc.pop(args.category, None)
    return f"Removed {removed} **{args.category}** acceptance rule(s)."


def _do_override(inner, args) -> str:
    overrides = _policy(inner).setdefault("overrides", {})
    patterns = validator.merged_patterns(overrides.get(args.code), args.pattern)
    overrides[args.code] = {
        "enabled": bool(args.enabled),
        "blocker": args.blocker,
        "apply_to": ["any"],
        "audit": _audit(args.author, args.reason),
        **({"patterns": patterns} if patterns else {}),
    }
    state = "enabled" if args.enabled else "disabled"
    return f"Set override **{args.code}** ({state}, blocker {args.blocker})."


def _purl_key(pattern) -> str:
    return urllib.parse.unquote(str(pattern)).split("?", 1)[0]


def _unscoped(patterns, removed) -> list:
    exact = {_purl_key(p) for p in removed}
    return [p for p in patterns if _purl_key(p) not in exact]


def _do_drop_override(inner, args) -> str:
    overrides = _policy(inner).get("overrides", {})
    existing = overrides.get(args.code)
    if args.pattern and isinstance(existing, dict) and existing.get("patterns"):
        kept = _unscoped(existing["patterns"], args.pattern)
        if kept:
            removed = len(existing["patterns"]) - len(kept)
            existing["patterns"] = kept
            return f"Removed {removed} package pattern(s) from override **{args.code}**."
    existed = overrides.pop(args.code, None) is not None
    return f"Removed override **{args.code}**." if existed else f"Override {args.code} was not present."


def _do_govern_add(inner, args) -> str:
    comm = _policy(inner).setdefault("governance", {}).setdefault("community", {})
    rule = {"pattern": args.pattern, "audit": _audit(args.author, args.comment or "")}
    comm.setdefault(args.list, []).append(rule)
    return f"Added **{args.list}** governance rule for `{args.pattern}`."


def _do_govern_remove(inner, args) -> str:
    comm = _policy(inner).setdefault("governance", {}).setdefault("community", {})
    lst = comm.get(args.list, [])
    kept = [r for r in lst if str(r.get("pattern")) != args.pattern]
    comm[args.list] = kept
    return f"Removed {len(lst) - len(kept)} **{args.list}** rule(s) for `{args.pattern}`."


def _do_model_set(inner, args) -> str:
    """Set the project's threat model (free-text prose). General judgment context for the AI
    triager — the counterpart to acceptance's targeted rules."""
    text = (args.text or "").strip()
    if not text:
        raise ValueError("model-set needs non-empty --text (use model-clear to remove it)")
    _policy(inner)["modeling"] = text
    return "Set the project **threat model**."


def _do_model_clear(inner, args) -> str:
    existed = _policy(inner).pop("modeling", None)
    return "Cleared the project threat model." if existed else "No threat model was set."


_VERBS = {
    "set": _do_set,
    "accept": _do_accept,
    "drop-acceptance": _do_drop_acceptance,
    "override": _do_override,
    "drop-override": _do_drop_override,
    "govern-add": _do_govern_add,
    "govern-remove": _do_govern_remove,
    "model-set": _do_model_set,
    "model-clear": _do_model_clear,
}


def _build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(description="Add/update/remove any rl-profile setting.")
    sub = ap.add_subparsers(dest="verb", required=True)

    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--from-action", help="pull the editor's live draft from this queued action id")
    common.add_argument("--profile", help="profile file to read/write (default: the project's rl-profile.json)")
    common.add_argument("--base", help="the folder's profile choice the edit starts from (minimum/baseline/hardened, portal, folder, or an absolute profile path)")
    common.add_argument("--answer", metavar="ID", help="answer this bridge ask with {summary, applied} so the editor reloads")
    common.add_argument("--summary", help="override the auto-generated summary shown to the user")
    common.add_argument("--author", default=os.environ.get("RL_PROFILE_AUTHOR", "profile-editor"),
                        help="audit author for acceptance/override/governance rules")

    p = sub.add_parser("set", parents=[common], help="generic dotted-path edits")
    p.add_argument("--set", action="append", default=[], metavar="PATH=VALUE")
    p.add_argument("--unset", action="append", default=[], metavar="PATH")
    p.add_argument("--append", action="append", default=[], metavar="PATH=VALUE")
    p.add_argument("--remove-item", dest="remove_item", action="append", default=[], metavar="PATH=VALUE")

    p = sub.add_parser("accept", parents=[common], help="add an acceptance rule")
    p.add_argument("--category", required=True, choices=validator.ACCEPT_CATS)
    p.add_argument("--statement", required=True)
    p.add_argument("--reason", required=True)
    p.add_argument("--disabled", action="store_true", help="add the rule but leave it disabled")

    p = sub.add_parser("drop-acceptance", parents=[common], help="remove acceptance rule(s)")
    p.add_argument("--category", required=True, choices=validator.ACCEPT_CATS)
    p.add_argument("--match", help="only drop rules whose statement contains this text (else drop all in category)")

    p = sub.add_parser("override", parents=[common], help="add/update a scanner policy override")
    p.add_argument("--code", required=True, help="policy code, e.g. SQ14101")
    p.add_argument("--blocker", default="fail", choices=["pass", "fail"])
    p.add_argument("--reason", required=True)
    p.add_argument("--enabled", action="store_true", help="keep the policy enabled (default: disable its blocker)")
    p.add_argument("--pattern", action="append", default=[], help="scope the override to this package URL; repeatable")

    p = sub.add_parser("drop-override", parents=[common], help="remove a policy override")
    p.add_argument("--code", required=True)
    p.add_argument("--pattern", action="append", default=[], help="remove only this package URL from the override's scope; repeatable")

    p = sub.add_parser("govern-add", parents=[common], help="add a governance allow/block rule")
    p.add_argument("--list", required=True, choices=["allow", "block", "private"])
    p.add_argument("--pattern", required=True, help="package URL, e.g. pkg:pypi/requests@*")
    p.add_argument("--comment", help="audit reason/comment")

    p = sub.add_parser("govern-remove", parents=[common], help="remove a governance allow/block rule")
    p.add_argument("--list", required=True, choices=["allow", "block", "private"])
    p.add_argument("--pattern", required=True)

    p = sub.add_parser("model-set", parents=[common], help="set the project threat model (free-text prose)")
    p.add_argument("--text", required=True, help="the threat-model prose")

    sub.add_parser("model-clear", parents=[common], help="remove the project threat model")

    return ap


def main(argv=None) -> int:
    args = _build_parser().parse_args(argv)
    inner = _load_source(args)
    try:
        summary = _VERBS[args.verb](inner, args)
    except ValueError as exc:
        summary = f"Could not apply the change — {exc}"
        result = {"summary": args.summary or summary, "applied": False, "error": str(exc)}
        _emit(args, result)
        return 1

    ok, msg = bridge.save_profile(inner, args.profile)   # validate + stamp + atomic write
    if ok:
        result = {"summary": args.summary or summary, "applied": True, "path": msg}
    else:
        result = {"summary": (args.summary or summary) + f"\n\n**Not applied** — {msg}",
                  "applied": False, "error": msg}
    _emit(args, result)
    return 0 if ok else 1


def _emit(args, result: dict) -> None:
    if args.answer:
        bridge.answer_event(args.answer,
                            json.dumps({"summary": result["summary"], "applied": result["applied"]}),
                            answer_format="profile")   # typed: the editor reloads, no shape-guessing
    print(json.dumps(result, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    sys.exit(main())
