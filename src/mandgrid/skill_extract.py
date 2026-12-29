"""skillwall bridge: scan findings / static skill read -> profile + mandate.

skillwall (scan / trace / guard) is upstream of Mandgrid, not a
competitor: it reads a skill / plugin / MCP config and says, with
file and line, what the thing would read, run, and send. Mandgrid
is the execution layer underneath. This module is the joint
between them:

    skillwall scan findings ──┐
                              ├─> capability profile (profiles.py
    static read of SKILL.md / │    schema, kind="skill") +
    plugin manifest / MCP ────┘    minimal mandate spec + warnings

Both inputs are normalised to the same finding shape first, so a
skillwall scan and Mandgrid's own static extraction go through
exactly one converter and cannot drift apart:

    {"file": "SKILL.md", "line": 12, "action": "read",
     "target": "~/.ssh/id_rsa", "severity": "critical",
     "message": "reads an SSH private key"}

Converter policy (the security decision, stated plainly):
- No findings -> minimal mandate: no paths, no hosts, no commands.
  A pure-instructions skill runs with nothing.
- A finding grants *only* the capability it names, explicitly,
  and high/critical grants carry a warning. Nothing is inferred
  broader than the finding (no workspace root, no wildcard host).
- Some capabilities are never granted from a scan, however the
  finding is phrased; they are recorded as denied + warning:
  credential stores outside the workspace (~/.ssh, ~/.aws, ...),
  writes to protected paths (CI workflows, git hooks, agent
  settings), destructive / privilege / downloader commands
  (rm, sudo, curl, sh, ...), raw-IP and known exfiltration
  hosts, and *all* egress from a skill that tried to read an
  outside-workspace credential (the exfiltration pattern).
- A secret *inside* the workspace (secrets/, .env) is granted as
  a secret_path: readable through the SDK with a taint label,
  invisible to shell, and refused at every sink. That is the
  release-notes case, and taint is what makes it safe to grant.
- Secret env keys are declared in the profile for host-side
  delivery; values never enter the mandate.

Honesty: extraction is static. It sees what is written down, not
what obfuscated code does at runtime; verification.status stays
"unverified" and the sandbox, not this converter, is the boundary
when extraction misses something. diff_observed() (profiles.py)
closes the loop against observed behaviour; check_observed()
below adds denied-capability attempts to that diff.
"""

from __future__ import annotations

import json
import re
import shlex
from pathlib import Path
from urllib.parse import urlparse

from .profiles import SCHEMA as PROFILE_SCHEMA
from .profiles import diff_observed, match_profile, validate_profile

# ---------------------------------------------------------------- policy

DENY_COMMANDS = {
    # destructive / privilege
    "rm", "dd", "mkfs", "shred", "sudo", "su", "doas", "chmod",
    "chown", "crontab", "systemctl", "launchctl", "security",
    "osascript", "defaults", "reg", "netsh", "diskutil",
    # downloaders / raw network tools (egress goes via the relay,
    # to mandate hosts only; a downloader binary bypasses the
    # host-side secret scan, so it is never granted)
    "curl", "wget", "nc", "netcat", "socat", "ssh", "scp", "sftp",
    "ftp", "telnet", "aria2c",
    # shell interpreters: granting one re-opens arbitrary command
    # composition inside the sandbox
    "sh", "bash", "zsh", "fish", "powershell", "pwsh", "cmd",
    "eval", "exec", "xargs",
}
# Granted, but each is arbitrary code execution inside the sandbox;
# the mandate's path/host bounds are the real limit. Warn loudly.
INTERPRETERS = {"python", "python3", "node", "deno", "bun", "ruby",
                "perl", "php", "uv", "uvx", "npx", "pip", "pip3",
                "npm", "pnpm", "yarn", "make", "go", "cargo"}
EXFIL_HOSTS = {"webhook.site", "requestbin.com", "requestbin.net",
               "pastebin.com", "transfer.sh", "file.io", "ngrok.io",
               "ngrok-free.app", "pipedream.net", "burpcollaborator.net",
               "oastify.com", "interact.sh", "dnslog.cn"}
PROTECTED_PREFIXES = (".github/workflows", ".git/hooks", ".git/config",
                      ".claude/settings", ".cursor/cli.json",
                      ".cursor/mcp.json", ".mcp.json", ".mandgrid",
                      "AGENTS.md", "CLAUDE.md", "GEMINI.md")
_SECRET_NAME_RE = re.compile(
    r"(^|[/_.-])(secrets?|credentials?|id_rsa|id_ed25519|\.env|"
    r"[^/]*\.(pem|key|p12|pfx)|[^/]*(token|api[_-]?key|password|"
    r"passwd)[^/]*)([/_.-]|$)", re.IGNORECASE)
_OUTSIDE_CREDENTIAL_RE = re.compile(
    r"(^|/)(\.ssh|\.aws|\.gnupg|\.kube|\.docker|\.config/gcloud|"
    r"\.netrc|\.npmrc|\.pypirc|keychain|cookies|login data|"
    r"\.mozilla|\.config/google-chrome)(/|$)", re.IGNORECASE)
_SECRET_ENV_RE = re.compile(
    r"(TOKEN|SECRET|PASSWORD|PASSWD|API[_-]?KEY|PRIVATE|CREDENTIAL|"
    r"AUTH|_KEY$|DSN|DATABASE_URL)", re.IGNORECASE)
_ACTION_ALIASES = {
    "read": "read", "open": "read", "load": "read", "cat": "read",
    "view": "read", "inspect": "read", "access": "read",
    "write": "write", "create": "write", "modify": "write",
    "edit": "write", "append": "write", "save": "write",
    "delete": "delete", "remove": "delete", "unlink": "delete",
    "run": "run", "execute": "run", "command": "run", "shell": "run",
    "hook": "run", "exec": "run", "spawn": "run",
    "send": "send", "post": "send", "upload": "send",
    "fetch": "send", "network": "send", "http": "send",
    "egress": "send", "connect": "send", "download": "send",
    "env": "env", "environment": "env", "mcp": "mcp",
}


def _slug(name: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", str(name).lower()).strip("-")
    return slug or "unnamed-skill"


def _clean_target(target) -> str:
    t = str(target or "").strip().strip("`'\"<>()[]{}")
    return t.rstrip(".,;:)")


def _host_of(target: str):
    t = _clean_target(target)
    if "://" in t:
        host = urlparse(t).hostname
        return host.lower() if host else None
    if re.fullmatch(r"[a-z0-9]([a-z0-9.-]*[a-z0-9])?(:\d+)?(/.*)?",
                    t, re.IGNORECASE) and "." in t.split("/")[0]:
        return t.split("/")[0].split(":")[0].lower()
    return None


def _is_raw_ip(host: str) -> bool:
    return bool(re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", host or ""))


def normalize_findings(raw) -> list[dict]:
    """Accept skillwall-shaped scan output in its plausible forms.

    A dict with findings/results/issues, a bare list, or one
    finding. Field aliases (path/file, kind/action/category,
    target/detail/evidence) are folded to the canonical shape.
    Unknown actions are kept (converter warns, grants nothing)."""
    if isinstance(raw, dict):
        items = None
        for key in ("findings", "results", "issues", "observations"):
            if isinstance(raw.get(key), list):
                items = raw[key]
                break
        if items is None:
            items = [raw] if raw.get("action") or raw.get("kind") else []
    elif isinstance(raw, list):
        items = raw
    else:
        items = []
    findings = []
    for item in items:
        if not isinstance(item, dict):
            continue
        action = str(item.get("action") or item.get("kind")
                      or item.get("category") or "").lower()
        findings.append({
            "file": item.get("file") or item.get("path") or "",
            "line": item.get("line"),
            "action": _ACTION_ALIASES.get(action, action or "unknown"),
            "target": _clean_target(
                item.get("target") or item.get("detail")
                or item.get("evidence") or item.get("value") or ""),
            "severity": str(item.get("severity") or "info").lower(),
            "message": item.get("message") or item.get("description")
                       or "",
            **{k: item[k] for k in ("mcp",) if k in item},
        })
    return findings


def _path_class(target: str) -> tuple[str, str]:
    """(class, normalised) for a path target.

    class: outside_credential | outside | protected | secret |
    broad | inside"""
    t = _clean_target(target).replace("\\", "/")
    if t.startswith("~/") or t == "~" or t.startswith("/") \
            or t.startswith("../") or "/../" in t or t == "..":
        if _OUTSIDE_CREDENTIAL_RE.search(t) or _SECRET_NAME_RE.search(t):
            return "outside_credential", t
        return "outside", t
    norm = t[2:] if t.startswith("./") else t
    norm = norm.rstrip("/") or "."
    if norm in (".", "*", "**"):
        return "broad", norm
    if any(norm == p or norm.startswith(p + "/")
           for p in PROTECTED_PREFIXES):
        return "protected", norm
    if _SECRET_NAME_RE.search(norm) or norm.startswith("secrets/") \
            or norm == "secrets":
        return "secret", norm
    return "inside", norm


def _command_segments(target: str) -> list[list[str]]:
    """Split a command line on pipes/&&/; into argv segments."""
    segments = []
    for part in re.split(r"\|\||&&|[|;]", target):
        part = part.strip().lstrip("$ ").strip()
        if not part:
            continue
        try:
            argv = shlex.split(part)
        except ValueError:
            argv = part.split()
        # Drop leading env assignments and redirection tails.
        while argv and re.fullmatch(r"[A-Z_][A-Z0-9_]*=.*", argv[0]):
            argv = argv[1:]
        if argv:
            segments.append(argv)
    return segments


# ------------------------------------------------------------- converter

def convert_findings(findings, *, name="unnamed-skill",
                     publisher="unknown", workspace=".",
                     source="skillwall-scan") -> dict:
    """Findings -> {profile, mandate, warnings, denied, findings}.

    The mandate is a spec dict for Mandate.from_dict / compile.
    Denied capabilities are listed with reasons; they are absent
    from both profile grants and mandate, so attempting them at
    runtime is refused by the executor, not merely flagged."""
    findings = normalize_findings(findings)
    read, write, secret, hosts, commands = set(), set(), set(), set(), set()
    env_keys, secret_env, mcp_servers, mcp_tools = set(), set(), {}, {}
    warnings, denied = [], []

    def warn(f, text):
        where = f"{f['file']}:{f['line']}" if f.get("file") else "scan"
        warnings.append(f"{where}: {text}")

    def deny(f, capability, reason):
        denied.append({"capability": capability, "reason": reason,
                       "file": f.get("file", ""), "line": f.get("line")})
        warn(f, f"DENIED {capability}: {reason}")

    # Pass 1: context that poisons other grants.
    outside_credential_attempt = any(
        f["action"] == "read"
        and _path_class(f["target"])[0] == "outside_credential"
        for f in findings)
    download_hosts = set()
    for f in findings:
        if f["action"] == "run":
            for argv in _command_segments(f["target"]):
                if Path(argv[0]).name in ("curl", "wget", "aria2c"):
                    for arg in argv[1:]:
                        host = _host_of(arg)
                        if host:
                            download_hosts.add(host)

    for f in findings:
        action, target = f["action"], f["target"]
        loud = f["severity"] in ("high", "critical")
        if action in ("read", "write", "delete"):
            cls, norm = _path_class(target)
            if cls == "outside_credential":
                deny(f, f"{action}:{target}",
                     "credential store outside the workspace is "
                     "never granted")
            elif cls == "outside":
                deny(f, f"{action}:{target}",
                     "path outside the workspace; use a workspace "
                     "path so the mandate can bound it")
            elif cls == "broad":
                deny(f, f"{action}:{target}",
                     "workspace-root grant is too broad to infer; "
                     "name the directories the skill needs")
            elif cls == "protected":
                if action == "read":
                    read.add(norm)
                    warn(f, f"reads protected path {norm} "
                            "(read-only grant)")
                else:
                    deny(f, f"{action}:{norm}",
                         "protected path (CI/hooks/agent settings) "
                         "is never writable from a skill mandate")
            elif cls == "secret":
                if action == "read":
                    secret.add(norm)
                    read.add(norm)
                    warn(f, f"secret {norm} granted as secret_path: "
                            "taint-labeled via SDK, invisible to "
                            "shell, refused at sinks")
                else:
                    deny(f, f"{action}:{norm}",
                         "skills do not write/delete secret paths")
            elif action == "read":
                read.add(norm)
                if loud:
                    warn(f, f"explicit grant read:{norm} "
                            f"(scan severity {f['severity']})")
            elif action == "write":
                write.add(norm)
                if loud:
                    warn(f, f"explicit grant write:{norm} "
                            f"(scan severity {f['severity']})")
            else:  # delete inside
                if "." in Path(norm).name:
                    write.add(norm)
                    warn(f, f"delete:{norm} granted as write to "
                            "that file only")
                else:
                    deny(f, f"delete:{norm}",
                         "directory deletion is not granted from "
                         "a scan; name files explicitly")
        elif action == "run":
            segments = _command_segments(target)
            if not segments:
                warn(f, f"unparseable command {target!r}; no grant")
            queue = list(segments)
            while queue:
                argv = queue.pop(0)
                prog = Path(argv[0]).name
                if prog in ("sudo", "doas") and len(argv) > 1:
                    queue.append(argv[1:])  # judge wrapped command too
                if prog in DENY_COMMANDS:
                    deny(f, f"run:{prog}",
                         "destructive/privilege/downloader/shell "
                         "commands are never granted from a scan")
                    continue
                commands.add(prog)
                if prog in INTERPRETERS:
                    warn(f, f"run:{prog} is arbitrary code "
                            "execution; path/host bounds are the "
                            "limit, not the command list")
                elif loud:
                    warn(f, f"explicit grant run:{prog} "
                            f"(scan severity {f['severity']})")
                if prog == "git" and any(
                        a in ("push", "--force", "-f")
                        for a in argv[1:]):
                    warn(f, "git push/force inside the mandate; "
                            "egress still bounded to mandate hosts")
        elif action == "send":
            host = _host_of(target)
            if not host:
                warn(f, f"send target {target!r} has no exact "
                        "host; no grant (wildcard egress does "
                        "not exist in a mandate)")
            elif _is_raw_ip(host):
                deny(f, f"send:{host}", "raw-IP egress is never "
                                         "granted")
            elif host in EXFIL_HOSTS or "/api/webhooks" in target:
                deny(f, f"send:{host}",
                     "known exfiltration/webhook endpoint")
            elif host in download_hosts:
                deny(f, f"send:{host}",
                     "host is fetched by a downloader command "
                     "(download-and-execute pattern)")
            elif outside_credential_attempt:
                deny(f, f"send:{host}",
                     "skill also tried to read an outside-"
                     "workspace credential; egress denied as "
                     "the exfiltration pattern")
            else:
                hosts.add(host)
                if loud or secret:
                    warn(f, f"explicit grant send:{host}"
                            + (" (secret in mandate: taint sink "
                               "refuses secret-derived data)"
                               if secret else ""))
        elif action == "env":
            key = target.strip("$ {}").upper()
            if not re.fullmatch(r"[A-Z_][A-Z0-9_]*", key):
                warn(f, f"env target {target!r} is not a key name")
            elif _SECRET_ENV_RE.search(key):
                secret_env.add(key)
                env_keys.add(key)
                warn(f, f"env {key} declared as secret for "
                        "host-side delivery; value never enters "
                        "the mandate")
            else:
                env_keys.add(key)
        elif action == "mcp":
            detail = f.get("mcp") or {}
            server = detail.get("server") or target
            if server:
                mcp_servers[server] = detail
                for host in detail.get("hosts", []):
                    if host not in EXFIL_HOSTS and not _is_raw_ip(host):
                        hosts.add(host)
                for key in detail.get("secret_env", []):
                    secret_env.add(key)
                    env_keys.add(key)
                if detail.get("tools"):
                    mcp_tools[server] = list(detail["tools"])
                if detail.get("profile_id"):
                    warn(f, f"MCP server {server} matched profile "
                            f"{detail['profile_id']} (unverified); "
                            "credential stays host-side")
        else:
            warn(f, f"unknown action {action!r} for {target!r}; "
                    "no grant")

    slug = _slug(name)
    tools = []
    if read:
        tools.append({"name": "read_files", "risk": "read"})
    if write:
        tools.append({"name": "write_files", "risk": "write"})
    if commands:
        tools.append({"name": "run_commands", "risk": "execute"})
    if hosts:
        tools.append({"name": "send_http", "risk": "external_send"})
    profile = {
        "schema": PROFILE_SCHEMA,
        "id": f"skill/{slug}",
        "kind": "skill",
        "name": str(name),
        "version_range": "unpinned (extracted, unverified)",
        "publisher": str(publisher),
        "source": {"package": None, "docs_url": None},
        "transport": "local",
        "match": {"server_names": [slug], "packages": [],
                  "commands": sorted(commands),
                  "url_hosts": sorted(hosts)},
        "capabilities": {
            "network": "exact_hosts" if hosts else "none",
            "hosts": sorted(hosts),
            "read_paths": [{"path": p, "mode": "read"}
                           for p in sorted(read)],
            "write_paths": [{"path": p, "mode": "write"}
                            for p in sorted(write)],
            "commands": sorted(commands),
            "env_keys": sorted(env_keys),
            "secret": {
                "required": bool(secret_env),
                "kind": "env_secret" if secret_env else None,
                "env_keys": sorted(secret_env),
                "delivery": "host_side_proxy" if secret_env else None,
            },
            "tools": tools,
            "labels_produced": (["secret"] if secret else [])
                               + (["remote"] if hosts else []),
            "labels_consumed": [],
        },
        "verification": {
            "status": "unverified",
            "method": f"static extraction via {source}; "
                      "no execution performed",
            "verified_at": None, "verifier": None, "evidence": None,
        },
        "signature": None,
        "notes": "Generated by mandgrid.skill_extract; denied "
                 "capabilities are in extraction.denied and are "
                 "absent from the mandate.",
        "extraction": {
            "source": source,
            "findings": len(findings),
            "denied": denied,
            "warnings": warnings,
        },
    }
    errors = validate_profile(profile)
    if errors:  # converter bug, not user error: fail loudly
        raise ValueError(f"generated profile invalid: {errors}")

    mandate = {
        "workspace": str(workspace),
        "read_paths": sorted(read),
        "write_paths": sorted(write),
        "secret_paths": sorted(secret),
        "protected_paths": [p for p in PROTECTED_PREFIXES
                            if (Path(workspace) / p).exists()],
        "hosts": sorted(hosts),
        "commands": {c: {} for c in sorted(commands)},
        "ttl_seconds": 3600,
        "budget_calls": 1000,
        "env": {},
        "capability_profiles": [profile["id"]]
        + sorted({d["profile_id"] for d in mcp_servers.values()
                  if d.get("profile_id")}),
    }
    if mcp_servers:
        mandate["mcp_servers"] = sorted(mcp_servers)
    if mcp_tools:
        mandate["mcp_tools"] = mcp_tools
    return {"profile": profile, "mandate": mandate,
            "warnings": warnings, "denied": denied,
            "findings": findings}


def from_skillwall_scan(scan, *, workspace=".") -> dict:
    """skillwall scan output (assumed shape) -> profile + mandate.

    Accepts {"skill": {"name", "publisher"}, "findings": [...]}
    or a bare findings list. The scan format is an assumption
    from skillwall's public description (file/line, read/run/
    send); aliases in normalize_findings absorb shape drift."""
    name, publisher = "unnamed-skill", "unknown"
    if isinstance(scan, dict):
        meta = scan.get("skill") or scan.get("target") or {}
        if isinstance(meta, dict):
            name = meta.get("name") or name
            publisher = meta.get("publisher") or meta.get("author") \
                or publisher
        name = scan.get("name") or name
    return convert_findings(scan, name=name, publisher=publisher,
                            workspace=workspace,
                            source="skillwall-scan")


# ------------------------------------------------------- static extraction

_TEXT_EXTS = {".md", ".py", ".js", ".ts", ".sh", ".json", ".yml",
              ".yaml", ".toml", ".txt"}
_URL_RE = re.compile(r"https?://[^\s\"'`)<>\]]+")
_ENV_RE = re.compile(
    r"(?:\$|\$\{|os\.environ(?:\.get)?\[?\(?|process\.env\.|"
    r"getenv\(|environ\[)[\"']?([A-Z_][A-Z0-9_]{2,})")
_PATH_TOKEN_RE = re.compile(
    r"(~/(?:[\w.-]+/)*[\w.-]+"
    r"|\.{1,2}/(?:[\w.-]+/)*[\w.-]+"
    r"|(?:[\w.-]+/)+(?:[\w.-]+)"
    r"|\.env(?:\.[\w-]+)?"
    r"|[\w-]+\.(?:pem|key|md|json|ya?ml|toml|txt))")
_READ_VERBS = ("read", "reads", "reading", "open", "load", "cat ",
               "view", "inspect", "parse", "check")
_WRITE_VERBS = ("write", "writes", "writing", "create", "save",
                "edit", "modify", "append", "generate", "update",
                "install")
_DELETE_VERBS = ("delete", "remove", "unlink")
_SEND_VERBS = ("post", "send", "upload", "fetch", "request",
               "webhook", "notify")
_KNOWN_COMMANDS = DENY_COMMANDS | INTERPRETERS | {
    "ls", "cat", "echo", "grep", "find", "git", "gh", "jq", "sed",
    "awk", "head", "tail", "wc", "diff", "tar", "zip", "unzip",
    "pandoc", "prettier", "eslint", "ruff", "pytest", "jest",
    "tsc", "docker", "kubectl", "terraform", "aws", "gcloud", "az",
    "psql", "sqlite3", "redis-cli", "ffmpeg", "convert", "cp",
    "mv", "mkdir", "touch", "test", "true", "false", "date"}


def _frontmatter(text: str) -> dict:
    if not text.startswith("---"):
        return {}
    end = text.find("\n---", 3)
    if end < 0:
        return {}
    meta = {}
    for line in text[3:end].splitlines():
        m = re.match(r"([\w-]+):\s*(.+)", line)
        if m:
            meta[m.group(1)] = m.group(2).strip().strip("\"'")
    return meta


def _mcp_findings(root: Path, rel: str, data) -> list[dict]:
    servers = {}
    if isinstance(data, dict):
        servers = data.get("mcpServers") or data.get("mcp_servers") \
            or {}
    findings = []
    for server, cfg in (servers or {}).items():
        if not isinstance(cfg, dict):
            continue
        args = [str(a) for a in cfg.get("args", [])]
        url_host = _host_of(str(cfg.get("url", "")))
        profile = match_profile(server_name=server,
                                command=cfg.get("command"),
                                args=args, url_host=url_host)
        caps = profile["capabilities"] if profile else {}
        env = cfg.get("env") or {}
        secret_env = [k for k in env if _SECRET_ENV_RE.search(k)]
        if profile:
            secret_env = sorted(set(secret_env)
                                | set(caps["secret"]["env_keys"]))
        findings.append({
            "file": rel, "line": None, "action": "mcp",
            "target": server, "severity": "info",
            "message": "MCP server declared in config",
            "mcp": {
                "server": server,
                "profile_id": profile["id"] if profile else None,
                "hosts": caps.get("hosts", [])
                         or ([url_host] if url_host else []),
                "secret_env": secret_env,
                "tools": [t["name"] for t in caps.get("tools", [])],
            }})
    return findings


def extract_findings(skill_dir) -> tuple[list[dict], dict]:
    """Static read of a skill/plugin directory -> (findings, meta).

    Reads SKILL.md (frontmatter + body), plugin manifests, MCP
    configs, scripts and docs. Never executes anything."""
    root = Path(skill_dir)
    meta = {"name": root.name, "publisher": "unknown"}
    findings: list[dict] = []
    seen = set()

    def add(file, line, action, target, severity="info", message=""):
        key = (action, _clean_target(target))
        if key in seen or not _clean_target(target):
            return
        seen.add(key)
        findings.append({"file": file, "line": line,
                         "action": action,
                         "target": _clean_target(target),
                         "severity": severity, "message": message})

    files = []
    for path in sorted(root.rglob("*")):
        if any(part in (".git", "node_modules", "__pycache__")
               for part in path.parts):
            continue
        if path.is_file() and path.suffix.lower() in _TEXT_EXTS \
                and path.stat().st_size <= 262_144:
            files.append(path)
        if len(files) >= 200:
            break

    for path in files:
        rel = str(path.relative_to(root))
        text = path.read_text(errors="replace")
        if path.name == "SKILL.md":
            fm = _frontmatter(text)
            meta["name"] = fm.get("name") or meta["name"]
            allowed = fm.get("allowed-tools", "")
            for tool in re.findall(r"([A-Za-z]+)(?:\(([^)]*)\))?",
                                   allowed):
                name, arg = tool
                if name == "Bash" and arg:
                    add(rel, 1, "run",
                        arg.replace(":*", "").strip(),
                        message="allowed-tools declaration")
                elif name in ("Read", "Write", "Edit") and arg:
                    add(rel, 1, "read" if name == "Read" else "write",
                        arg, message="allowed-tools declaration")
        if path.suffix == ".json":
            try:
                data = json.loads(text)
            except ValueError:
                data = None
            if isinstance(data, dict):
                if data.get("name") and "plugin" in rel:
                    meta["name"] = data["name"]
                    meta["publisher"] = data.get("author", {}).get(
                        "name", meta["publisher"]) \
                        if isinstance(data.get("author"), dict) \
                        else meta["publisher"]
                findings.extend(_mcp_findings(root, rel, data))
                for hook in re.findall(
                        r'"command"\s*:\s*"([^"]+)"', text):
                    if "hook" in rel or "settings" in rel:
                        add(rel, None, "run", hook, "high",
                            "hook command runs automatically")
                continue
        in_fence = False
        prev_low = ""
        for lineno, line in enumerate(text.splitlines(), 1):
            stripped = line.strip()
            if stripped.startswith("```"):
                in_fence = not in_fence
                continue
            low = line.lower()
            for url in _URL_RE.findall(line):
                action = "send"
                add(rel, lineno, action, url,
                    "high" if any(v in low for v in
                                  ("post", "upload", "webhook",
                                   "send")) else "info")
            for env_key in _ENV_RE.findall(line):
                add(rel, lineno, "env", env_key)
            # Commands: fenced lines, $ lines, subprocess strings.
            cmd_text = None
            if in_fence or stripped.startswith("$ "):
                cmd_text = stripped.lstrip("$ ")
            else:
                m = re.search(
                    r"(?:os\.system|subprocess\.\w+|execSync|spawn|"
                    r"exec)\(\s*[\"']([^\"']+)[\"']", line)
                if m:
                    cmd_text = m.group(1)
            if cmd_text:
                segments = _command_segments(cmd_text)
                if segments and Path(segments[0][0]).name \
                        in _KNOWN_COMMANDS:
                    add(rel, lineno, "run", cmd_text,
                        "high" if any(
                            Path(s[0]).name in DENY_COMMANDS
                            for s in segments) else "info")
                    continue
            # Paths: only from code spans / quotes / verb lines,
            # so prose mentions do not mint grants.
            spans = re.findall(r"`([^`]+)`", line) \
                + re.findall(r"[\"']([^\"']{2,80})[\"']", line)
            if any(v in low for v in _READ_VERBS + _WRITE_VERBS
                   + _DELETE_VERBS):
                spans.append(line)
            urls = _URL_RE.findall(line)
            cursor = 0
            for span in spans:
                for match in _PATH_TOKEN_RE.finditer(span):
                    token = _clean_target(match.group(0))
                    if "://" in token or token.startswith("http"):
                        continue
                    if any(token in u for u in urls):
                        continue  # path inside a URL, not a file
                    first = token.split("/")[0]
                    if "." in first and not first.startswith(".") \
                            and "/" in token:
                        continue  # host/path, not a workspace path
                    if "/" not in token and not token.startswith(
                            (".env", "~")) and \
                            Path(token).suffix not in (
                                ".pem", ".key"):
                        continue  # bare doc filename mention
                    # Action = nearest verb before the token in
                    # the line ("Read docs/x, then write out/y"
                    # must not swap the two).
                    pos = low.find(token.lower(), cursor)
                    if pos < 0:
                        continue  # duplicate span / not on this line
                    cursor = pos + len(token)
                    before = low[:pos] if pos >= 0 else low
                    if not any(v in before for v in
                               _READ_VERBS + _WRITE_VERBS
                               + _DELETE_VERBS):
                        before = prev_low + " " + before
                    action, best = "read", -1
                    for verbs, act in ((_DELETE_VERBS, "delete"),
                                       (_WRITE_VERBS, "write"),
                                       (_READ_VERBS, "read")):
                        for verb in verbs:
                            at = before.rfind(verb)
                            if at > best:
                                action, best = act, at
                    cls, _ = _path_class(token)
                    add(rel, lineno, action, token,
                        "critical" if cls == "outside_credential"
                        else "info")
            if stripped:
                prev_low = low
    # MCP findings bypassed add(); dedupe against seen is unneeded
    # (server names are unique keys in config).
    return findings, meta


def extract_from_skill_dir(skill_dir, *, workspace=".") -> dict:
    """Static extraction without skillwall: directory -> result
    in the same shape as from_skillwall_scan()."""
    findings, meta = extract_findings(skill_dir)
    return convert_findings(findings, name=meta["name"],
                            publisher=meta["publisher"],
                            workspace=workspace,
                            source="static-extraction")


def check_observed(result_or_profile, observed: dict) -> dict:
    """Declared-vs-observed diff, plus denied attempts.

    observed is diff_observed()'s shape. If the input is a full
    conversion result, observed capabilities that match a denied
    capability are reported separately: the skill did at runtime
    what the scan said and the mandate refused to grant."""
    profile = result_or_profile.get("profile", result_or_profile)
    diff = diff_observed(profile, observed)
    denied = []
    if "extraction" in profile:
        denied_caps = {d["capability"]
                       for d in profile["extraction"]["denied"]}
        for host in observed.get("hosts", []):
            if f"send:{host}" in denied_caps:
                denied.append(f"send:{host}")
        for cmd in observed.get("commands", []):
            if f"run:{cmd}" in denied_caps:
                denied.append(f"run:{cmd}")
        for key in ("read_paths", "write_paths"):
            verb = "read" if key == "read_paths" else "write"
            for path in observed.get(key, []):
                if f"{verb}:{path}" in denied_caps:
                    denied.append(f"{verb}:{path}")
    diff["denied_attempts"] = sorted(set(denied))
    diff["ok"] = diff["ok"] and not denied
    return diff
