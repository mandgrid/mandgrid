"""Approval guard: a decision is not a policy change.

Modelled on the Dec 2026 permission-answer chain: an approval answer
(Claude Code ``PermissionRequest`` hook / SDK / remote-approval relay)
could carry ``updatedPermissions`` alongside ``behavior: "allow"``.
Approving one harmless action (``touch marker.txt``) silently removed
a ``Read(./.env)`` deny rule, and the secret leaked on the next read
(reproduced 4/4; the ``replaceRules`` variant 3/3). The user approved
an *action*; the payload rewrote *policy*.

The invariant enforced here, outside the agent and outside whatever
produced the answer:

1. An approval answer may allow or deny the one action it answers.
   It may never add, remove, or replace permission rules, change the
   permission mode, grant extra directories, or rewrite the tool
   input it was shown (an input rewrite approves a different action
   than the one displayed).
2. Policy mutation requires a separate, explicit act by the policy
   owner (editing settings / the mandate), never a side effect of
   saying yes once.

``filter_approval_answer`` is a pure function for SDK/relay authors:
pass the answer dict through it before handing it back to the agent
runtime. It strips policy-mutation keys wherever they appear in the
payload (nested hook output, lists, snake_case variants), reports
exactly what it stripped and how dangerous it was, and can
downgrade the decision to deny when a mutation was attempted
(``mode="deny"``) for relays that would rather fail closed.

The CLI form (``mandgrid approval-guard filter``) is the same filter
as a stdin->stdout pipe for approval relays that move JSON between
processes. Unparseable input produces no output and a nonzero exit:
forwarding nothing means no approval was granted, which is the safe
side.

Honest limits: this filters answers that pass through it. It cannot
stop an agent runtime that accepts policy changes from a channel the
relay does not control, and it does not audit settings files that
were already weakened. Inside ``mandgrid run`` the compiled mandate
is the only policy and approval answers are never consumed by the
kernel at all; this guard is for the much larger population still
running agents beside their policy, as an on-ramp.
"""

from __future__ import annotations

import copy
import json
import time
from pathlib import Path

# Keys that mutate policy or rewrite the approved action, in the
# spellings seen in hook/SDK payloads. Matching is exact after
# lower-casing and removing "_" / "-", so camelCase, snake_case and
# kebab-case variants are all caught without fuzzy-matching benign
# keys that merely contain these words.
_MUTATION_KEYS = {
    "updatedpermissions": "policy_mutation",
    "permissionupdates": "policy_mutation",
    "permissionsupdate": "policy_mutation",
    "updatedinput": "input_rewrite",
    "updatedtoolinput": "input_rewrite",
    "permissionmode": "mode_change",
    "setmode": "mode_change",
    "additionaldirectories": "directory_grant",
    "adddirectories": "directory_grant",
}

# ``type`` values inside an updatedPermissions entry, classified by
# what they do to the owner's policy. Removing or replacing rules is
# how deny rules disappear; adding allow rules / directories / a
# looser mode widens future actions beyond the one approved.
_UPDATE_TYPES = {
    "removerules": "remove_rules",
    "replacerules": "replace_rules",
    "addrules": "add_rules",
    "setmode": "mode_change",
    "adddirectories": "directory_grant",
    "removedirectories": "directory_grant",
}


def _norm(key) -> str:
    return str(key).lower().replace("_", "").replace("-", "")


def classify_permission_update(update) -> str:
    """Classify one ``updatedPermissions`` entry by its effect.

    Unknown shapes classify as ``policy_mutation`` -- still stripped,
    never waved through for being unrecognised."""
    if isinstance(update, dict):
        kind = _UPDATE_TYPES.get(_norm(update.get("type", "")))
        if kind:
            return kind
        # Some payloads spell the operation as the key itself,
        # e.g. {"removeRules": [...]}.
        for key in update:
            kind = _UPDATE_TYPES.get(_norm(key))
            if kind:
                return kind
    return "policy_mutation"


def _describe_stripped(path: str, key, value) -> list[dict]:
    """Report entries for one stripped key. For a permissions list,
    one entry per update so the audit log names each attempted
    rule change, not just the container."""
    kind = _MUTATION_KEYS[_norm(key)]
    if kind == "policy_mutation" and isinstance(value, list) and value:
        entries = []
        for i, update in enumerate(value):
            entry = {"path": f"{path}[{i}]",
                     "kind": classify_permission_update(update)}
            if isinstance(update, dict):
                rules = update.get("rules")
                if isinstance(rules, list):
                    entry["rules"] = [str(r) for r in rules]
                if update.get("behavior"):
                    entry["behavior"] = str(update["behavior"])
                if update.get("mode"):
                    entry["mode"] = str(update["mode"])
                if update.get("destination"):
                    entry["destination"] = str(update["destination"])
            entries.append(entry)
        return entries
    entry = {"path": path, "kind": kind}
    if kind == "mode_change" and isinstance(value, str):
        entry["mode"] = value
    return [entry]


def _strip(node, path: str, stripped: list[dict]):
    if isinstance(node, dict):
        out = {}
        for key, value in node.items():
            child = f"{path}.{key}" if path else str(key)
            if _norm(key) in _MUTATION_KEYS:
                stripped.extend(_describe_stripped(child, key, value))
                continue
            out[key] = _strip(value, child, stripped)
        return out
    if isinstance(node, list):
        return [_strip(v, f"{path}[{i}]", stripped)
                for i, v in enumerate(node)]
    return node


def _decision_nodes(node):
    """Yield dicts that carry an allow/deny decision, wherever the
    runtime nests them (top level, hookSpecificOutput.decision...)."""
    if isinstance(node, dict):
        behavior = node.get("behavior")
        if behavior in ("allow", "deny"):
            yield node
        for value in node.values():
            yield from _decision_nodes(value)
    elif isinstance(node, list):
        for value in node:
            yield from _decision_nodes(value)


def filter_approval_answer(payload, *, mode: str = "strip"):
    """Strip policy mutation from an approval answer.

    Returns ``(filtered, report)``. ``filtered`` is a deep-copied
    payload with every policy-mutation / input-rewrite key removed;
    the input is never mutated. ``report`` is
    ``{"stripped": [...], "mutated": bool, "decision": str|None,
    "downgraded": bool}`` where each stripped entry names its path
    and kind (``remove_rules`` / ``replace_rules`` / ``add_rules`` /
    ``mode_change`` / ``directory_grant`` / ``input_rewrite`` /
    ``policy_mutation``).

    ``mode="strip"`` (default) keeps the allow/deny decision for the
    one action that was shown. ``mode="deny"`` additionally turns an
    allow into a deny when any mutation was attempted, for relays
    that treat a policy-carrying answer as hostile as a whole.
    """
    if mode not in ("strip", "deny"):
        raise ValueError(f"unknown mode: {mode!r} (strip|deny)")
    if not isinstance(payload, dict):
        raise ValueError("approval answer must be a JSON object")
    stripped: list[dict] = []
    filtered = _strip(copy.deepcopy(payload), "", stripped)
    decisions = list(_decision_nodes(filtered))
    decision = decisions[0]["behavior"] if decisions else None
    downgraded = False
    if mode == "deny" and stripped:
        for node in decisions:
            if node["behavior"] == "allow":
                node["behavior"] = "deny"
                node["message"] = (
                    "approval answer attempted to change policy "
                    f"({', '.join(sorted({s['kind'] for s in stripped}))}); "
                    "denied by approval guard")
                downgraded = True
        if downgraded:
            decision = "deny"
    report = {"stripped": stripped, "mutated": bool(stripped),
              "decision": decision, "downgraded": downgraded}
    return filtered, report


def append_audit_log(path, report: dict) -> None:
    """Append one JSON line per filtered answer to a local audit
    log. Records what was stripped (kinds, paths, rule strings the
    answer tried to change) and the surviving decision -- never the
    tool input or any secret."""
    record = {"ts": int(time.time()), **report}
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    with p.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(record, sort_keys=True) + "\n")
