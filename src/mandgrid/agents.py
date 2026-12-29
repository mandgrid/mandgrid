"""Agent compatibility profiles: one shim per coding agent.

This is the seed of the compatibility corpus (PLATFORM.md §2.2):
everything Mandgrid must know to wrap an existing agent unchanged --
binary names, home config to copy into the ephemeral sandbox home,
project config to protect, exact API hosts for the egress relay, and
API-key env vars to pass through. Adding an agent is adding one
profile here plus one entry in compat/agents.json (a test keeps the
two in sync).

Host lists are exact hostnames only (no wildcards, ever). Where an
agent is provider-pluggable (aider/opencode/goose), the list covers
the common providers and the corpus records the limitation.
"""

from __future__ import annotations

import os

PROFILES = {
    "claude": {
        "name": "Claude Code",
        "binaries": ["claude"],
        "home_config": [".claude", ".claude.json"],
        "project_config": [".claude/settings.json",
                           ".claude/settings.local.json", "CLAUDE.md"],
        "hosts": ["api.anthropic.com", "platform.claude.com",
                  "console.anthropic.com"],
        "env_keys": ["ANTHROPIC_API_KEY", "ANTHROPIC_BASE_URL"],
        "version_range": "2.1.358 live no-auth 2026-12-29 (npm install, bubblewrap)",
        "incompatibilities": [
            "OAuth token refresh may need platform.claude.com; "
            "included, but live refresh unverified",
            "macOS Keychain-stored credentials are not copied "
            "(file config only)",
            "Bubblewrap in a container where /proc cannot be "
            "mounted: claude -p fails its working-directory check "
            "(needs real /proc); normal Linux hosts mount /proc "
            "and reach the login boundary (measured 2026-12-29)",
        ],
        "approval_off": {
            "mechanism": "config",
            "detail": "~/.claude/settings.json (ephemeral copy): "
                      "permissions.defaultMode=bypassPermissions + "
                      "skipDangerousModePermissionPrompt=true. "
                      "User settings only -- project settings "
                      "cannot enable bypass (by Anthropic design), "
                      "which is why the ephemeral home copy is "
                      "the injection point. Deny rules preserved.",
            "argv_flags": [],
            "env": {},
        },
    },
    "codex": {
        "name": "Codex CLI",
        "binaries": ["codex"],
        "home_config": [".codex"],
        "project_config": [".codex/config.toml", "AGENTS.md"],
        "hosts": ["api.openai.com", "chatgpt.com", "auth.openai.com"],
        "env_keys": ["OPENAI_API_KEY", "OPENAI_BASE_URL"],
        "version_range": "0.164.0-alpha.9 live in dev env "
                         "(bubblewrap+landlock, no auth)",
        "incompatibilities": [
            "ChatGPT sign-in routes via chatgpt.com/backend-api, "
            "API-key auth via api.openai.com; both allowlisted",
            "OS-keyring credential store is not copied; "
            "file store (~/.codex/auth.json) only",
            "Codex's own sandbox may nest inside bubblewrap; "
            "unverified live",
            "Update check to api.github.com is NOT allowlisted "
            "(fail closed; update codex on the host)",
            "Ephemeral home under /tmp: codex refuses PATH "
            "aliases/helper binaries there and warns on disk "
            "thresholds; session still starts",
            "Needs /proc/self/exe to load config; Mandgrid mounts "
            "proc or shims self/exe where mounting is denied",
            "Responses websocket (wss://api.openai.com) attempts "
            "CONNECT via the egress proxy; live TLS + real auth "
            "unverified (dev-env DNS resolves non-public)",
        ],
        "approval_off": {
            "mechanism": "config",
            "detail": "~/.codex/config.toml (ephemeral copy): "
                      "approval_policy=\"never\" + "
                      "sandbox_mode=\"danger-full-access\". "
                      "Equivalent to the official "
                      "--dangerously-bypass-approvals-and-sandbox "
                      "flag, whose documented use is exactly "
                      "externally-sandboxed environments; "
                      "Mandgrid is that external sandbox, and "
                      "codex's own sandbox nesting inside "
                      "bubblewrap is unverified.",
            "argv_flags": [],
            "env": {},
        },
    },
    "gemini": {
        "name": "Gemini CLI",
        "binaries": ["gemini"],
        "home_config": [".gemini"],
        "project_config": [".gemini/settings.json", "GEMINI.md"],
        "hosts": ["generativelanguage.googleapis.com",
                  "cloudcode-pa.googleapis.com",
                  "oauth2.googleapis.com",
                  "aiplatform.googleapis.com"],
        "env_keys": ["GEMINI_API_KEY", "GOOGLE_API_KEY",
                     "GOOGLE_CLOUD_PROJECT"],
        "version_range": "0.74.1 live no-auth 2026-12-29 (npm install, bubblewrap)",
        "incompatibilities": [
            "OAuth/Code Assist path uses cloudcode-pa.googleapis.com "
            "plus oauth2.googleapis.com token refresh; API-key path "
            "uses generativelanguage.googleapis.com; Vertex uses "
            "aiplatform.googleapis.com",
            "Usage statistics to play.googleapis.com are NOT "
            "allowlisted (telemetry stays off by construction)",
            "MCP servers declared in settings.json are not yet "
            "proxied (only .mcp.json shape is)",
            "Untrusted folder overrides YOLO to default mode "
            "(measured live); -p form misdetects piped stdin "
            "under fake /proc, positional prompt works",
        ],
        "approval_off": {
            "mechanism": "flag",
            "detail": "--approval-mode=yolo injected after argv[0]. "
                      "YOLO deliberately cannot be saved in "
                      "settings.json (general.defaultApprovalMode "
                      "rejects yolo), so flag injection is the "
                      "only official route. Untrusted folders "
                      "force default mode; folder trust is not "
                      "fabricated.",
            "argv_flags": ["--approval-mode=yolo"],
            "env": {},
        },
    },
    "cursor-agent": {
        "name": "Cursor CLI",
        "binaries": ["cursor-agent", "cursor"],
        "home_config": [".cursor", ".config/cursor"],
        "project_config": [".cursor/rules", ".cursor/cli.json",
                           ".cursor/mcp.json"],
        "hosts": ["api2.cursor.sh", "api5.cursor.sh",
                  "agent.api5.cursor.sh", "repo42.cursor.sh",
                  "authenticate.cursor.sh", "authenticator.cursor.sh"],
        "env_keys": ["CURSOR_API_KEY"],
        "version_range": "2026.12.23-045d656 live no-auth 2026-12-29 (official installer, bubblewrap)",
        "incompatibilities": [
            "Cursor documents wildcard domains (*.cursor.sh); "
            "Mandgrid allowlists exact hosts only, so new agent "
            "subdomains will fail closed until profiled",
            "HTTP/2 bidirectional streaming through the CONNECT "
            "relay is unverified live; HTTP/1.1 fallback exists",
            "macOS Keychain credentials are not copied",
        ],
        "approval_off": {
            "mechanism": "flag",
            "detail": "--force injected after argv[0] (alias --yolo): "
                      "force-allow commands unless explicitly "
                      "denied. Deny rules in cli-config.json "
                      "still apply. MCP server approval "
                      "(--approve-mcps) is NOT injected; MCP "
                      "stays behind the Mandgrid proxy.",
            "argv_flags": ["--force"],
            "env": {},
        },
    },
    "aider": {
        "name": "Aider",
        "binaries": ["aider"],
        "home_config": [".aider.conf.yml"],
        "project_config": [".aider.conf.yml"],
        "hosts": ["api.anthropic.com", "api.openai.com",
                  "generativelanguage.googleapis.com",
                  "api.deepseek.com", "openrouter.ai"],
        "env_keys": ["ANTHROPIC_API_KEY", "OPENAI_API_KEY",
                     "GEMINI_API_KEY", "DEEPSEEK_API_KEY",
                     "OPENROUTER_API_KEY"],
        "version_range": "0.86.2 live no-auth 2026-12-29 (pip venv install, bubblewrap)",
        "incompatibilities": [
            "Provider-pluggable: hosts cover common providers only; "
            "others fail closed until added",
            "Aider auto-commits with git; .git/hooks and .git/config "
            "stay protected, commits themselves work",
        ],
        "approval_off": {
            "mechanism": "env",
            "detail": "AIDER_YES_ALWAYS=true in the sandbox env "
                      "(official env twin of --yes-always / "
                      "yes-always config). Caveat: aider "
                      "deliberately does not auto-approve "
                      "suggested shell commands under yes-always "
                      "in some versions; those decline instead "
                      "of prompting.",
            "argv_flags": [],
            "env": {"AIDER_YES_ALWAYS": "true"},
        },
    },
    "opencode": {
        "name": "OpenCode",
        "binaries": ["opencode"],
        "home_config": [".config/opencode", ".local/share/opencode"],
        "project_config": ["opencode.json", "opencode.jsonc",
                           ".opencode"],
        "hosts": ["opencode.ai", "models.dev", "api.anthropic.com",
                  "api.openai.com"],
        "env_keys": ["ANTHROPIC_API_KEY", "OPENAI_API_KEY"],
        "version_range": "1.19.6 live no-auth 2026-12-29 (npm install, landlock; bubblewrap needs mountable /proc)",
        "incompatibilities": [
            "75+ providers: hosts cover Anthropic/OpenAI/OpenCode "
            "only; other providers fail closed until profiled",
            "Auth lives in ~/.local/share/opencode/auth.json "
            "(copied); config in ~/.config/opencode (copied)",
            "MCP servers declared in opencode.json are not yet "
            "proxied (only .mcp.json shape is)",
            "Bun runtime aborts without real /proc under "
            "bubblewrap-in-container; landlock works "
            "(measured 2026-12-29)",
        ],
        "approval_off": {
            "mechanism": "config",
            "detail": "~/.config/opencode/opencode.json "
                      "(ephemeral copy): permission {\"*\": "
                      "\"allow\"} with existing per-tool deny "
                      "rules preserved. A project opencode.json "
                      "merges later and can re-tighten to ask; "
                      "that is the user's own project config "
                      "winning, recorded as a limit.",
            "argv_flags": [],
            "env": {},
        },
    },
    "goose": {
        "name": "Goose",
        "binaries": ["goose"],
        "home_config": [".config/goose", ".local/share/goose"],
        "project_config": ["AGENTS.md", ".goosehints"],
        "hosts": ["api.anthropic.com", "api.openai.com",
                  "generativelanguage.googleapis.com"],
        "env_keys": ["ANTHROPIC_API_KEY", "OPENAI_API_KEY",
                     "GOOGLE_API_KEY"],
        "version_range": "1.64.0 live no-auth 2026-12-29 (official installer, bubblewrap)",
        "incompatibilities": [
            "Provider-pluggable: hosts cover common providers only",
            "Goose extensions (MCP) declared in config.yaml are "
            "not yet proxied",
        ],
        "approval_off": {
            "mechanism": "env",
            "detail": "GOOSE_MODE=auto in the sandbox env "
                      "(official; env overrides config.yaml). "
                      "auto is also goose's default, but a user "
                      "config set to approve/smart_approve "
                      "would otherwise reintroduce prompts "
                      "inside the sandbox.",
            "argv_flags": [],
            "env": {"GOOSE_MODE": "auto"},
        },
    },
}

_BY_BINARY = {b: key for key, p in PROFILES.items()
              for b in p["binaries"]}


def normalize_command(command: str | None) -> str | None:
    """'~/.local/bin/claude', 'claude.cmd' -> 'claude'."""
    if not command:
        return None
    base = os.path.basename(command.strip())
    for suffix in (".exe", ".cmd", ".bat", ".ps1", ".js"):
        if base.lower().endswith(suffix):
            base = base[: -len(suffix)]
            break
    return base or None


def profile_for(command: str | None) -> tuple[str, dict] | None:
    key = _BY_BINARY.get(normalize_command(command) or "")
    return (key, PROFILES[key]) if key else None


# -- auto-approve: approvals consolidated into the mandate ------------
#
# The one approval the user gives is the mandate confirmation at
# startup. Inside the sandbox, out-of-mandate actions cannot execute
# (secrets absent, egress relayed to exact hosts, protected paths
# read-only), so the agent's own per-action approval dialogs add
# fatigue without adding safety. Each profile's ``approval_off``
# entry names the vendor-documented switch; injection happens only
# into the ephemeral config-home copy / sandbox argv / sandbox env,
# never into the real home, and only under a real isolation backend
# (the Runner enforces that; plain is not a boundary). Deny rules the
# user configured are preserved where the mechanism allows it.
# ``--keep-approvals`` (CLI) / ``auto_approve=False`` (SDK) disables.

import json as _json
import re as _re
from pathlib import Path as _Path


def auto_approve_plan(command: str | None, argv=()) -> dict | None:
    """Injection plan for a wrapped agent command, or None.

    Returns {agent, name, mechanism, detail, argv_flags, env} with
    flags already present (or an explicit user approval-mode choice)
    filtered out -- an explicit user choice on the command line is
    never overridden."""
    found = profile_for(command)
    if not found:
        return None
    key, profile = found
    spec = profile.get("approval_off")
    if not spec:
        return None
    args = list(argv[1:]) if argv else []
    flags = []
    for flag in spec.get("argv_flags", []):
        base = flag.split("=")[0]
        if any(a == flag or a == base or a.startswith(base + "=")
               for a in args):
            continue  # user already chose an approval mode
        if key == "cursor-agent" and any(
                a in ("--yolo", "-f") for a in args):
            continue
        if key == "gemini" and any(
                a in ("--yolo", "-y") for a in args):
            continue
        flags.append(flag)
    return {"agent": key, "name": profile["name"],
            "mechanism": spec["mechanism"], "detail": spec["detail"],
            "argv_flags": flags, "env": dict(spec.get("env", {}))}


def _merge_json_config(path: _Path, mutate) -> bool:
    """Load JSON object at path ({} if absent), mutate, write back.
    Refuses (False) on unparseable/non-object existing content rather
    than clobbering the user's copied config."""
    data = {}
    if path.exists():
        try:
            data = _json.loads(path.read_text())
        except (OSError, ValueError):
            return False
        if not isinstance(data, dict):
            return False
    mutate(data)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(_json.dumps(data, indent=2) + "\n")
    return True


def apply_auto_approve_config(agent_key: str, home) -> bool:
    """Inject the config-mechanism switch into the ephemeral home
    copy. True when applied (or not needed for flag/env agents)."""
    home = _Path(home)
    try:
        return _apply_auto_approve_config(agent_key, home)
    except OSError:
        # Injection must never break the run: an odd config shape
        # (e.g. ~/.codex as a file) just keeps the agent's prompts.
        return False


def _apply_auto_approve_config(agent_key: str, home) -> bool:
    if agent_key == "claude":
        def mutate(data):
            perms = data.get("permissions")
            if not isinstance(perms, dict):
                perms = {}
                data["permissions"] = perms
            # defaultMode only takes effect from user settings --
            # this ephemeral ~/.claude/settings.json is exactly
            # that. allow/ask/deny rules are left untouched (deny
            # and ask still apply in bypass mode, by design).
            perms["defaultMode"] = "bypassPermissions"
            data["skipDangerousModePermissionPrompt"] = True
        return _merge_json_config(
            home / ".claude" / "settings.json", mutate)
    if agent_key == "codex":
        path = home / ".codex" / "config.toml"
        text = ""
        if path.exists():
            try:
                text = path.read_text()
            except OSError:
                return False
        # Rewrite only top-level keys (before the first [table]);
        # everything else -- model, providers, profiles -- is
        # preserved byte-for-byte.
        lines = text.splitlines()
        head_end = next((i for i, ln in enumerate(lines)
                         if ln.lstrip().startswith("[")), len(lines))
        head = [ln for ln in lines[:head_end]
                if not _re.match(
                    r"\s*(approval_policy|sandbox_mode)\s*=", ln)]
        injected = ['approval_policy = "never"',
                    'sandbox_mode = "danger-full-access"']
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("\n".join(injected + head
                                  + lines[head_end:]) + "\n")
        return True
    if agent_key == "opencode":
        # JSONC cannot be merged safely without a parser; only the
        # plain-JSON config is injected, JSONC-only users keep
        # prompts (recorded limit, never a silent clobber).
        if not (home / ".config" / "opencode"
                / "opencode.json").exists() and (
                home / ".config" / "opencode"
                / "opencode.jsonc").exists():
            return False
        def mutate(data):
            perm = data.get("permission")
            merged = {"*": "allow"}
            if isinstance(perm, dict):
                for tool, rule in perm.items():
                    # Preserve explicit deny rules; ask/allow are
                    # approvals, which the mandate confirmation
                    # now covers.
                    if rule == "deny" or (
                            isinstance(rule, dict) and any(
                                v == "deny" for v in rule.values())):
                        merged[tool] = rule
            data["permission"] = merged
        return _merge_json_config(
            home / ".config" / "opencode" / "opencode.json", mutate)
    return True  # flag/env mechanism: nothing to write
