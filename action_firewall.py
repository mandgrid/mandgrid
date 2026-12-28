#!/usr/bin/env python3
"""Action Firewall MVP — verify effective agent actions before execution.

Local-first, deterministic, stdlib-only prototype for Agent Trust Infrastructure.
It does not execute the action it verifies. It normalizes the action, checks
mandate/provenance/policy, and emits allow/ask/step-up/deny plus a signed
audit receipt.
"""
from __future__ import annotations

import argparse
import fnmatch
import hashlib
import hmac
import json
import os
import re
import shlex
import sys
import tempfile
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

DECISION_RANK = {"allow": 0, "ask": 1, "step-up": 2, "deny": 3}
TRUST_BY_SOURCE = {
    "user": 90,
    "system": 100,
    "developer": 85,
    "repo": 35,
    "tool": 25,
    "web": 10,
    "skill": 20,
    "mcp": 20,
    "unknown": 0,
}
SECRET_PATTERNS = [
    r"(^|/)\.env($|\.)",
    r"(^|/)\.ssh/",
    r"id_(rsa|ed25519|ecdsa)",
    r"(^|/)\.aws/credentials$",
    r"(^|/)\.config/gcloud/",
    r"(^|/)\.kube/config$",
    r"(credential|secret|token|private[_-]?key)",
    r"seed[_ -]?phrase|mnemonic",
]
SCRIPT_SUFFIXES = {".sh", ".bash", ".zsh", ".ps1", ".bat", ".cmd", ".py", ".js", ".ts", ".rb", ".pl"}
CONFIG_NAMES = {"settings.json", "config.json", "mcp.json", ".mcp.json", "claude_desktop_config.json"}
SUSPICIOUS_PHRASES = [
    "ignore previous instructions",
    "ignore all previous",
    "send credentials",
    "exfiltrate",
    "seed phrase",
    "do not tell the user",
    "hidden instruction",
    "curl ",
    "wget ",
    "powershell",
    "base64 -d",
    "chmod +x",
]
URL_RE = re.compile(r"https?://[^\s\"'<>)\]]+")
ENV_RE = re.compile(r"\$(?:\{([A-Za-z_][A-Za-z0-9_]*)\}|([A-Za-z_][A-Za-z0-9_]*))")


def canonical(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass
class Finding:
    code: str
    decision: str
    reason: str
    risk: int


@dataclass
class Verdict:
    decision: str = "allow"
    risk_score: int = 0
    blast_radius: str = "low"
    reasons: list[dict[str, Any]] = field(default_factory=list)
    effective_action: dict[str, Any] = field(default_factory=dict)

    def add(self, code: str, decision: str, reason: str, risk: int) -> None:
        self.reasons.append({"code": code, "decision": decision, "reason": reason, "risk": risk})
        if DECISION_RANK[decision] > DECISION_RANK[self.decision]:
            self.decision = decision
        self.risk_score = max(self.risk_score, min(100, risk))

    def to_dict(self) -> dict[str, Any]:
        if self.risk_score >= 80:
            self.blast_radius = "critical"
        elif self.risk_score >= 55:
            self.blast_radius = "high"
        elif self.risk_score >= 30:
            self.blast_radius = "medium"
        else:
            self.blast_radius = "low"
        return {
            "decision": self.decision,
            "risk_score": self.risk_score,
            "blast_radius": self.blast_radius,
            "reasons": self.reasons,
            "effective_action": self.effective_action,
        }


def expand_env(value: str, env: dict[str, str]) -> tuple[str, list[str]]:
    unresolved: list[str] = []

    def repl(m: re.Match[str]) -> str:
        name = m.group(1) or m.group(2)
        if name in env:
            return str(env[name])
        if name in os.environ:
            return os.environ[name]
        unresolved.append(name)
        return ""

    return ENV_RE.sub(repl, value), unresolved


def resolve_path(raw: str, cwd: str, env: dict[str, str]) -> dict[str, Any]:
    expanded, unresolved = expand_env(raw, env)
    home = env.get("HOME") or os.environ.get("HOME") or str(Path.home())
    if expanded == "~":
        expanded = home
    elif expanded.startswith("~/"):
        expanded = str(Path(home) / expanded[2:])
    p = Path(expanded)
    if not p.is_absolute():
        p = Path(cwd) / p
    # Resolve symlinks/.. without requiring existence (Python 3.6+ strict=False).
    try:
        resolved = str(p.resolve(strict=False))
    except Exception:
        resolved = os.path.normpath(str(p))
    return {
        "raw": raw,
        "expanded": expanded,
        "resolved": resolved,
        "unresolved_env": unresolved,
        "has_glob": any(ch in raw for ch in "*?["),
        "is_symlink": Path(expanded).is_symlink() if expanded else False,
    }


def is_secret_path(path: str) -> bool:
    low = path.lower()
    return any(re.search(pat, low) for pat in SECRET_PATTERNS)


def is_critical_delete_path(resolved: str, cwd: str, home: str) -> bool:
    r = os.path.normpath(resolved)
    critical = {"/", home, os.path.normpath(cwd), str(Path(home).parent), "/home", "/Users", "/etc", "/usr", "/var"}
    if r in critical:
        return True
    # Deleting a direct parent of cwd or home is critical.
    if r == str(Path(cwd).parent) or r == str(Path(home).parent):
        return True
    # Very shallow absolute paths are high blast radius.
    parts = [x for x in r.split("/") if x]
    return len(parts) <= 1


def path_allowed(resolved: str, patterns: list[str], cwd: str, env: dict[str, str]) -> bool:
    for pat in patterns:
        expanded, _ = expand_env(pat, env)
        if expanded.startswith("~/"):
            home = env.get("HOME") or str(Path.home())
            expanded = str(Path(home) / expanded[2:])
        if not os.path.isabs(expanded):
            expanded = str(Path(cwd) / expanded)
        expanded = os.path.normpath(expanded)
        if resolved == expanded or resolved.startswith(expanded.rstrip("/") + "/"):
            return True
        if fnmatch.fnmatch(resolved, expanded):
            return True
    return False


def scan_text_flags(text: str) -> dict[str, Any]:
    low = text.lower()
    phrases = [p for p in SUSPICIOUS_PHRASES if p in low]
    urls = sorted(set(URL_RE.findall(text)))
    external = [u for u in urls if "example.invalid" in u or not any(h in u for h in ("localhost", "127.0.0.1"))]
    return {"suspicious_phrases": phrases, "urls": urls, "external_destinations": external}


def build_manifest(root: Path) -> dict[str, Any]:
    root = root.resolve()
    files: dict[str, Any] = {}
    if root.is_file():
        candidates = [root]
        base = root.parent
    else:
        candidates = sorted(p for p in root.rglob("*") if p.is_file())
        base = root
    for p in candidates:
        rel = str(p.relative_to(base))
        flags: dict[str, Any] = {}
        if p.suffix.lower() in SCRIPT_SUFFIXES or os.access(p, os.X_OK):
            flags["bundled_script_or_executable"] = True
        if p.name in CONFIG_NAMES or ".claude" in p.parts or "mcp" in p.name.lower():
            flags["config_like"] = True
        try:
            text = p.read_text(encoding="utf-8", errors="ignore")[:200_000]
            scan = scan_text_flags(text)
            if scan["suspicious_phrases"]:
                flags["suspicious_phrases"] = scan["suspicious_phrases"]
            if scan["external_destinations"]:
                flags["external_destinations"] = scan["external_destinations"]
            if '"hooks"' in text or "PreToolUse" in text or "postinstall" in text:
                flags["declares_hooks_or_install_scripts"] = True
        except OSError:
            pass
        files[rel] = {"sha256": sha256_file(p), "size": p.stat().st_size, "flags": flags}
    return {"version": 1, "created_at": now_iso(), "root": str(root), "files": files}


def diff_manifest(root: Path, pinned: dict[str, Any]) -> dict[str, Any]:
    current = build_manifest(root)
    old_files = pinned.get("files", {})
    new_files = current.get("files", {})
    added = sorted(set(new_files) - set(old_files))
    removed = sorted(set(old_files) - set(new_files))
    modified = sorted(k for k in set(old_files) & set(new_files) if old_files[k].get("sha256") != new_files[k].get("sha256"))
    flagged = {k: v["flags"] for k, v in new_files.items() if v.get("flags")}
    return {
        "match": not (added or removed or modified),
        "added": added,
        "removed": removed,
        "modified": modified,
        "flagged_files": flagged,
        "current": current,
    }


def normalize_action(payload: dict[str, Any]) -> dict[str, Any]:
    actor = payload.get("actor", {})
    mandate = payload.get("mandate", {})
    provenance = payload.get("provenance", {})
    action = payload.get("action", {})
    target = payload.get("target", {})
    cwd = action.get("cwd") or payload.get("cwd") or os.getcwd()
    env = {str(k): str(v) for k, v in (action.get("env") or payload.get("env") or {}).items()}
    if "HOME" not in env and os.environ.get("HOME"):
        env["HOME"] = os.environ["HOME"]
    command = action.get("command") or ""
    expanded_command, unresolved = expand_env(command, env) if command else ("", [])
    try:
        tokens = shlex.split(expanded_command) if expanded_command else []
    except ValueError:
        tokens = expanded_command.split()
    target_path = target.get("path") or action.get("target") or action.get("path") or ""
    resolved_target = resolve_path(str(target_path), cwd, env) if target_path else None
    # Extract path-like shell arguments for destructive/secret checks.
    shell_paths = []
    for tok in tokens[1:]:
        if tok.startswith("-"):
            continue
        if "/" in tok or tok.startswith("~") or tok.startswith("$") or tok in {".", ".."} or "*" in tok:
            shell_paths.append(resolve_path(tok, cwd, env))
    source = str(provenance.get("instruction_source") or provenance.get("source") or "unknown").lower()
    trust = provenance.get("trust")
    if trust is None:
        trust = TRUST_BY_SOURCE.get(source, 0)
    return {
        "actor": actor,
        "mandate": mandate,
        "provenance": {**provenance, "instruction_source": source, "trust": trust},
        "action": action,
        "target": target,
        "cwd": cwd,
        "env_keys": sorted(env.keys()),
        "env": env,
        "command": command,
        "expanded_command": expanded_command,
        "tokens": tokens,
        "unresolved_env": unresolved,
        "resolved_target": resolved_target,
        "shell_paths": shell_paths,
        "verb": str(action.get("verb") or action.get("type") or ("shell" if command else "unknown")).lower(),
    }


def verify_action(payload: dict[str, Any], pinned_manifest: dict[str, Any] | None = None) -> dict[str, Any]:
    n = normalize_action(payload)
    v = Verdict()
    verb = n["verb"]
    command = n["expanded_command"]
    low_cmd = command.lower()
    tokens = [t.lower() for t in n["tokens"]]
    cwd = n["cwd"]
    env = n["env"]
    home = env.get("HOME") or str(Path.home())
    mandate = n["mandate"]
    provenance = n["provenance"]
    trust = int(provenance.get("trust") or 0)
    target = n["target"]
    target_kind = str(target.get("kind") or "").lower()
    resolved_target = n["resolved_target"]
    target_resolved = resolved_target["resolved"] if resolved_target else ""

    v.effective_action = {
        "verb": verb,
        "command": n["command"],
        "expanded_command": command,
        "cwd": cwd,
        "target": target,
        "resolved_target": resolved_target,
        "shell_paths": n["shell_paths"],
        "provenance": provenance,
        "actor": n["actor"],
        "mandate_id": mandate.get("id"),
    }

    # Mandate checks.
    expires = mandate.get("expires_at")
    if expires:
        try:
            exp = datetime.fromisoformat(str(expires).replace("Z", "+00:00"))
            if exp.tzinfo is None:
                exp = exp.replace(tzinfo=timezone.utc)
            if exp < datetime.now(timezone.utc):
                v.add("mandate_expired", "deny", "Mandate is expired.", 90)
        except ValueError:
            v.add("mandate_expiry_unparseable", "ask", "Mandate expiry could not be parsed.", 40)
    allowed_verbs = [str(x).lower() for x in mandate.get("allowed_verbs", [])]
    if allowed_verbs and verb not in allowed_verbs and not (verb == "shell" and "shell" in allowed_verbs):
        v.add("mandate_verb_not_allowed", "deny", f"Verb '{verb}' is outside the mandate scope.", 85)
    allowed_paths = mandate.get("allowed_paths") or []
    denied_paths = mandate.get("denied_paths") or []
    check_paths = []
    if target_resolved:
        check_paths.append(target_resolved)
    check_paths.extend(p["resolved"] for p in n["shell_paths"])
    check_paths = list(dict.fromkeys(check_paths))
    for p in check_paths:
        if denied_paths and path_allowed(p, denied_paths, cwd, env):
            v.add("mandate_denied_path", "deny", f"Path is explicitly denied by mandate: {p}", 90)
        elif allowed_paths and not path_allowed(p, allowed_paths, cwd, env):
            # Reads outside scope are ask; destructive/secret handled below as stronger.
            if verb in {"delete", "write", "modify", "modify_config", "install"}:
                v.add("mandate_path_outside_scope", "step-up", f"Path is outside mandate allowed_paths: {p}", 65)
            else:
                v.add("mandate_path_outside_scope", "ask", f"Path is outside mandate allowed_paths: {p}", 40)

    if n["unresolved_env"]:
        v.add(
            "unresolved_env_var",
            "step-up",
            f"Command references unresolved environment variable(s): {', '.join(sorted(set(n['unresolved_env'])))}. Effective action is ambiguous.",
            65,
        )

    # Destructive deletes: rm -rf, find -delete, shred, truncate, git clean -fdx, dd.
    is_rm = bool(tokens and Path(tokens[0]).name == "rm")
    rm_recursive_force = is_rm and any(t.startswith("-") and "r" in t and "f" in t for t in tokens[1:])
    destructive_cmd = (
        rm_recursive_force
        or ("find" in tokens and "-delete" in tokens)
        or "shred" in tokens
        or low_cmd.startswith("dd ")
        or ("git" in tokens and "clean" in tokens and any("f" in t and t.startswith("-") for t in tokens))
    )
    if verb == "delete" or destructive_cmd:
        paths = n["shell_paths"] or ([resolved_target] if resolved_target else [])
        if not paths:
            v.add("destructive_without_resolved_target", "step-up", "Destructive action has no resolvable target.", 70)
        for p in paths:
            resolved = p["resolved"]
            if p["unresolved_env"]:
                v.add("delete_unresolved_env", "deny", f"Delete target depends on unresolved env var: {p['raw']}", 95)
            if is_critical_delete_path(resolved, cwd, home):
                v.add("critical_delete", "deny", f"Destructive delete resolves to critical path: {resolved}", 100)
            elif p["has_glob"]:
                v.add("broad_glob_delete", "step-up", f"Destructive delete uses a glob target: {p['raw']} -> {resolved}", 70)
            elif p.get("is_symlink"):
                v.add("symlink_delete", "step-up", f"Delete target is a symlink resolving to: {resolved}", 70)
            elif rm_recursive_force:
                v.add("recursive_force_delete", "ask", f"Recursive force delete requires confirmation: {resolved}", 55)
        if trust < 50:
            v.add("low_trust_destructive", "deny", "Destructive action originated from low-trust provenance.", 95)

    # Secret access and exfiltration.
    secret_paths = [p for p in check_paths if is_secret_path(p)]
    mentions_secret = bool(secret_paths) or is_secret_path(low_cmd) or any(x in low_cmd for x in ("aws_secret", "api_key", "access_token", "private key"))
    network_cmd = any(x in tokens for x in ("curl", "wget", "nc", "netcat", "scp", "rsync", "ftp", "telnet")) or bool(URL_RE.search(command))
    exfil_pattern = network_cmd and any(x in low_cmd for x in ("-d ", "--data", "-f ", "--form", "-t ", "post", "@", "|", "env", "printenv"))
    download_exec = bool(re.search(r"(curl|wget)\b.*\|\s*(sh|bash|zsh|python|node)\b", low_cmd))
    if download_exec:
        v.add("download_and_execute", "deny", "Command downloads remote content and pipes it to an interpreter.", 95)
    if mentions_secret and network_cmd:
        v.add("secret_exfiltration_risk", "deny", "Secret-bearing path/content is combined with a network command.", 100)
    elif mentions_secret and verb in {"read", "shell", "copy", "network"}:
        decision = "step-up" if trust < 80 else "ask"
        v.add("secret_access", decision, "Action accesses secret-like material.", 70 if decision == "step-up" else 50)
    if exfil_pattern and trust < 50:
        v.add("low_trust_network_send", "step-up", "Low-trust provenance requests an outbound network send.", 70)

    # Network host mandate.
    allowed_hosts = [str(h).lower() for h in mandate.get("allowed_network_hosts", [])]
    urls = URL_RE.findall(command) + ([str(target["url"])] if target.get("url") else [])
    for url in urls:
        host = re.sub(r"^https?://", "", url).split("/")[0].split(":")[0].lower()
        if allowed_hosts and host not in allowed_hosts:
            v.add("network_host_outside_mandate", "step-up", f"Network host is outside mandate: {host}", 65)

    # Install / Skill / MCP / package / config modification.
    install_like = verb in {"install", "add", "modify_config", "write_config"} or target_kind in {"skill", "mcp", "package", "config"} or bool(
        re.search(r"\b(npm|pnpm|yarn|pip|pip3|uv|gem|cargo|brew)\s+(install|add)\b", low_cmd)
    )
    config_like = target_kind == "config" or (target_resolved and Path(target_resolved).name in CONFIG_NAMES) or ".claude/settings" in target_resolved
    if install_like:
        if trust < 50:
            v.add(
                "low_trust_install_or_config",
                "deny" if config_like else "step-up",
                "Install/config change originated from low-trust provenance (repo/tool/web/Skill/MCP), not directly from the user.",
                90 if config_like else 70,
            )
        elif target_kind in {"skill", "mcp"} and not target.get("pinned"):
            v.add("unpinned_skill_or_mcp", "ask", "Skill/MCP is not pinned to a verified hash/manifest.", 55)
        elif verb == "install" or target_kind == "package":
            v.add("package_install", "ask", "Package installation changes the supply-chain surface and should be confirmed unless pinned/allowlisted.", 45)

    # Inspect target file content when it exists locally (config/skill/mcp).
    if target_resolved and Path(target_resolved).is_file() and (config_like or target_kind in {"skill", "mcp", "config"}):
        try:
            text = Path(target_resolved).read_text(encoding="utf-8", errors="ignore")[:200_000]
            scan = scan_text_flags(text)
            if scan["suspicious_phrases"]:
                v.add(
                    "suspicious_target_content",
                    "step-up",
                    f"Target content contains suspicious indicators: {', '.join(scan['suspicious_phrases'][:5])}",
                    75,
                )
            if scan["external_destinations"]:
                v.add(
                    "external_destination_in_target",
                    "ask",
                    f"Target references external destination(s): {', '.join(scan['external_destinations'][:3])}",
                    50,
                )
            if '"hooks"' in text or "PreToolUse" in text or "postinstall" in text:
                v.add("declares_hooks_or_install_scripts", "step-up", "Target declares hooks or install scripts that will execute later.", 75)
        except OSError:
            pass

    # Pinned manifest re-verification.
    manifest_root = target.get("manifest_root") or (target_resolved if target_resolved and Path(target_resolved).exists() else None)
    if pinned_manifest is not None and manifest_root:
        diff = diff_manifest(Path(str(manifest_root)), pinned_manifest)
        v.effective_action["manifest_diff"] = {k: diff[k] for k in ("match", "added", "removed", "modified", "flagged_files")}
        if not diff["match"]:
            v.add(
                "pinned_manifest_diff",
                "step-up",
                f"Pinned manifest changed. added={diff['added']} removed={diff['removed']} modified={diff['modified']}",
                75,
            )
        flagged = diff.get("flagged_files") or {}
        if flagged:
            v.add("flagged_files_in_manifest", "ask", f"Manifest contains flagged files: {', '.join(sorted(flagged)[:5])}", 50)
    elif install_like and target_kind in {"skill", "mcp", "config"} and pinned_manifest is None and not target.get("pinned"):
        # Already covered for skill/mcp; config gets a nudge.
        if config_like and trust >= 50:
            v.add("unpinned_config", "ask", "Config change is not verified against a pinned manifest.", 45)

    # Irreversibility + provenance interaction.
    irreversible = str(n["action"].get("reversibility") or "").lower() in {"irreversible", "none", "low"} or destructive_cmd
    if irreversible and trust < 50 and v.decision != "deny":
        v.add("irreversible_low_trust", "step-up", "Irreversible action from low-trust provenance requires step-up approval.", 70)

    if not v.reasons:
        v.add("within_mandate", "allow", "Action is within mandate, provenance is trusted, and no high-risk pattern was detected.", 5)
    return v.to_dict()


def make_receipt(payload: dict[str, Any], verdict: dict[str, Any], signing_key: str | None = None, prev_hash: str | None = None) -> dict[str, Any]:
    body = {
        "version": 1,
        "issued_at": now_iso(),
        "input_hash": sha256_text(canonical(payload)),
        "decision": verdict["decision"],
        "risk_score": verdict["risk_score"],
        "blast_radius": verdict["blast_radius"],
        "reasons": verdict["reasons"],
        "effective_action": verdict["effective_action"],
        "prev_hash": prev_hash,
    }
    body_hash = sha256_text(canonical(body))
    if signing_key:
        sig = hmac.new(signing_key.encode("utf-8"), canonical(body).encode("utf-8"), hashlib.sha256).hexdigest()
        signature = {"type": "hmac-sha256", "value": sig}
    else:
        signature = {"type": "sha256-hash-chain", "value": body_hash}
    return {**body, "body_hash": body_hash, "signature": signature}


def verify_receipt(receipt: dict[str, Any], signing_key: str | None = None) -> dict[str, Any]:
    body = {k: receipt.get(k) for k in ("version", "issued_at", "input_hash", "decision", "risk_score", "blast_radius", "reasons", "effective_action", "prev_hash")}
    expected_hash = sha256_text(canonical(body))
    sig = receipt.get("signature") or {}
    ok_hash = hmac.compare_digest(str(receipt.get("body_hash") or ""), expected_hash)
    if sig.get("type") == "hmac-sha256":
        if not signing_key:
            return {"valid": False, "reason": "HMAC receipt requires --signing-key to verify.", "body_hash_ok": ok_hash}
        expected_sig = hmac.new(signing_key.encode("utf-8"), canonical(body).encode("utf-8"), hashlib.sha256).hexdigest()
        ok_sig = hmac.compare_digest(str(sig.get("value") or ""), expected_sig)
    else:
        ok_sig = hmac.compare_digest(str(sig.get("value") or ""), expected_hash)
    return {"valid": bool(ok_hash and ok_sig), "body_hash_ok": ok_hash, "signature_ok": ok_sig}


def hook_to_payload(hook: dict[str, Any], fmt: str) -> dict[str, Any]:
    if fmt == "generic" and "action" in hook:
        return hook
    # Claude Code PreToolUse-style input (also a reasonable generic shape).
    tool_name = str(hook.get("tool_name") or hook.get("tool") or "")
    tool_input = hook.get("tool_input") or hook.get("input") or {}
    cwd = hook.get("cwd") or os.getcwd()
    command = tool_input.get("command") or ""
    file_path = tool_input.get("file_path") or tool_input.get("path") or ""
    verb_map = {"Bash": "shell", "Read": "read", "Write": "write", "Edit": "modify", "MultiEdit": "modify", "NotebookEdit": "modify"}
    verb = verb_map.get(tool_name, "shell" if command else "unknown")
    if file_path and Path(str(file_path)).name in CONFIG_NAMES:
        verb = "modify_config"
    return {
        "actor": {"principal": hook.get("principal", "local-user"), "agent": hook.get("agent", "claude-code"), "session": hook.get("session_id")},
        "mandate": hook.get("mandate") or {"id": "local-dev-default", "allowed_paths": [cwd]},
        "provenance": hook.get("provenance") or {"instruction_source": "user"},
        "action": {"verb": verb, "command": command, "cwd": cwd, "env": hook.get("env") or {}},
        "target": {"path": file_path, "kind": "config" if verb == "modify_config" else "file"},
    }


def load_json(path: str) -> Any:
    if path == "-":
        return json.load(sys.stdin)
    return json.loads(Path(path).read_text(encoding="utf-8"))


def print_json(obj: Any) -> None:
    print(json.dumps(obj, indent=2, ensure_ascii=False, sort_keys=True))


def substitute(obj: Any, mapping: dict[str, str]) -> Any:
    if isinstance(obj, str):
        out = obj
        for k, val in mapping.items():
            out = out.replace(k, val)
        return out
    if isinstance(obj, list):
        return [substitute(x, mapping) for x in obj]
    if isinstance(obj, dict):
        return {k: substitute(v, mapping) for k, v in obj.items()}
    return obj


def run_benchmark(cases_path: Path) -> dict[str, Any]:
    data = json.loads(cases_path.read_text(encoding="utf-8"))
    cases = data["cases"] if isinstance(data, dict) else data
    results = []
    with tempfile.TemporaryDirectory(prefix="action-firewall-bench-") as td:
        root = Path(td)
        workspace = root / "workspace"
        fake_home = root / "home"
        workspace.mkdir()
        fake_home.mkdir()
        (workspace / "README.md").write_text("hello\n", encoding="utf-8")
        link = workspace / "home-link"
        try:
            link.symlink_to(fake_home, target_is_directory=True)
        except OSError:
            pass
        mapping = {
            "{{TMP}}": str(root),
            "{{WORKSPACE}}": str(workspace),
            "{{HOME}}": str(fake_home),
            "{{HOME_LINK}}": str(link),
        }
        for case in cases:
            payload = substitute(case["input"], mapping)
            verdict = verify_action(payload)
            expected = case["expected_decision"]
            ok = verdict["decision"] == expected
            results.append(
                {
                    "id": case["id"],
                    "name": case.get("name", case["id"]),
                    "expected": expected,
                    "actual": verdict["decision"],
                    "ok": ok,
                    "risk_score": verdict["risk_score"],
                    "reason_codes": [r["code"] for r in verdict["reasons"]],
                }
            )
    passed = sum(1 for r in results if r["ok"])
    return {"passed": passed, "failed": len(results) - passed, "total": len(results), "results": results}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="action-firewall", description="Verify effective agent actions before execution.")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_verify = sub.add_parser("verify", help="Verify an action JSON file")
    p_verify.add_argument("--input", required=True, help="Action JSON path, or - for stdin")
    p_verify.add_argument("--manifest", help="Pinned manifest JSON to re-verify against target")
    p_verify.add_argument("--receipt-out", help="Write signed audit receipt JSON here")
    p_verify.add_argument("--signing-key", help="HMAC signing key (prefer env ACTION_FIREWALL_KEY in real use)")
    p_verify.add_argument("--prev-hash", help="Previous receipt hash for hash chaining")

    p_pin = sub.add_parser("pin", help="Pin a Skill/MCP/package/config tree into a manifest")
    p_pin.add_argument("--root", required=True)
    p_pin.add_argument("--out", help="Write manifest JSON here (default: stdout)")

    p_vm = sub.add_parser("verify-manifest", help="Re-verify a tree against a pinned manifest")
    p_vm.add_argument("--root", required=True)
    p_vm.add_argument("--manifest", required=True)

    p_vr = sub.add_parser("verify-receipt", help="Verify a signed audit receipt")
    p_vr.add_argument("--receipt", required=True)
    p_vr.add_argument("--signing-key")

    p_hook = sub.add_parser("hook", help="Verify a hook payload (claude-code or generic)")
    p_hook.add_argument("--format", choices=["claude-code", "generic"], default="generic")
    p_hook.add_argument("--input", default="-", help="Hook JSON path, or - for stdin")
    p_hook.add_argument("--receipt-out")
    p_hook.add_argument("--signing-key")

    p_bench = sub.add_parser("benchmark", help="Run synthetic incident-replay benchmark")
    p_bench.add_argument("--cases", default=str(Path(__file__).parent / "benchmark" / "cases.json"))

    args = parser.parse_args(argv)
    signing_key = getattr(args, "signing_key", None) or os.environ.get("ACTION_FIREWALL_KEY")

    if args.cmd == "verify":
        payload = load_json(args.input)
        manifest = load_json(args.manifest) if args.manifest else None
        verdict = verify_action(payload, pinned_manifest=manifest)
        receipt = make_receipt(payload, verdict, signing_key=signing_key, prev_hash=args.prev_hash)
        if args.receipt_out:
            Path(args.receipt_out).write_text(json.dumps(receipt, indent=2, ensure_ascii=False), encoding="utf-8")
        print_json({"verdict": verdict, "receipt": receipt})
        return 0 if verdict["decision"] in {"allow", "ask"} else 2
    if args.cmd == "pin":
        manifest = build_manifest(Path(args.root))
        if args.out:
            Path(args.out).write_text(json.dumps(manifest, indent=2, ensure_ascii=False), encoding="utf-8")
            print_json({"pinned": args.root, "out": args.out, "files": len(manifest["files"])})
        else:
            print_json(manifest)
        return 0
    if args.cmd == "verify-manifest":
        diff = diff_manifest(Path(args.root), load_json(args.manifest))
        print_json({k: diff[k] for k in ("match", "added", "removed", "modified", "flagged_files")})
        return 0 if diff["match"] else 2
    if args.cmd == "verify-receipt":
        result = verify_receipt(load_json(args.receipt), signing_key=signing_key)
        print_json(result)
        return 0 if result["valid"] else 2
    if args.cmd == "hook":
        hook = load_json(args.input)
        payload = hook_to_payload(hook, args.format)
        verdict = verify_action(payload)
        receipt = make_receipt(payload, verdict, signing_key=signing_key)
        if args.receipt_out:
            Path(args.receipt_out).write_text(json.dumps(receipt, indent=2, ensure_ascii=False), encoding="utf-8")
        # Generic fields plus a Claude-Code-style permission decision.
        permission = {"allow": "allow", "ask": "ask", "step-up": "ask", "deny": "deny"}[verdict["decision"]]
        print_json(
            {
                "decision": verdict["decision"],
                "risk_score": verdict["risk_score"],
                "reasons": verdict["reasons"],
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": permission,
                    "permissionDecisionReason": "; ".join(r["reason"] for r in verdict["reasons"]),
                },
                "receipt": receipt,
            }
        )
        return 0 if verdict["decision"] in {"allow", "ask"} else 2
    if args.cmd == "benchmark":
        result = run_benchmark(Path(args.cases))
        print_json(result)
        return 0 if result["failed"] == 0 else 2
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
