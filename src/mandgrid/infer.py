"""Mandate inference: zero-config first run (Vercel-style auto-detect).

`mandgrid run -- claude` in a project directory infers a mandate from
what is already there -- git repo, agent config files, package
manifests, secret-looking filenames -- shows it once for confirmation,
and saves it to .mandgrid/mandate.json. No mandate file to hand-write.

Inference is deliberately conservative where it matters and permissive
where it does not:

- read/write: the whole project (agents need to work), except
  protected paths (CI config, git hooks, .mandgrid itself) which are
  read-only, and secret-looking files which are invisible in sandbox.
- hosts: the wrapped agent's API host + package registries implied by
  manifests. Exact hostnames only, as always.
- commands: the wrapped command + common dev tools. Inside the
  sandbox there is no network and no secrets, so a broad allowlist is
  not the security boundary -- the sandbox is.
"""

from __future__ import annotations

import json
import os
import shutil
from pathlib import Path

# Agent shims live in agents.py (compatibility profiles); these
# views are derived so there is exactly one place to add an agent.
from .agents import PROFILES as _PROFILES, profile_for

AGENT_HOSTS = {k: list(v["hosts"]) for k, v in _PROFILES.items()}

# Manifest file -> registry hosts. Searched at the root and in
# nested packages (monorepos), depth-limited.
MANIFEST_HOSTS = {
    "package.json": ["registry.npmjs.org"],
    "package-lock.json": ["registry.npmjs.org"],
    "yarn.lock": ["registry.npmjs.org"],
    "pnpm-lock.yaml": ["registry.npmjs.org"],
    "pyproject.toml": ["pypi.org", "files.pythonhosted.org"],
    "requirements.txt": ["pypi.org", "files.pythonhosted.org"],
    "Pipfile": ["pypi.org", "files.pythonhosted.org"],
    "uv.lock": ["pypi.org", "files.pythonhosted.org"],
    "poetry.lock": ["pypi.org", "files.pythonhosted.org"],
    "Cargo.toml": ["crates.io", "index.crates.io", "static.crates.io"],
    "Cargo.lock": ["crates.io", "index.crates.io", "static.crates.io"],
    "go.mod": ["proxy.golang.org", "sum.golang.org"],
    "go.work": ["proxy.golang.org", "sum.golang.org"],
    "Gemfile": ["rubygems.org"],
    "Gemfile.lock": ["rubygems.org"],
    "composer.json": ["packagist.org", "repo.packagist.org"],
    "composer.lock": ["packagist.org", "repo.packagist.org"],
    "pom.xml": ["repo.maven.apache.org"],
    "build.gradle": ["repo.maven.apache.org", "plugins.gradle.org"],
    "build.gradle.kts": ["repo.maven.apache.org", "plugins.gradle.org"],
    "pubspec.yaml": ["pub.dev"],
    "mix.exs": ["hex.pm", "repo.hex.pm"],
}

AGENT_CONFIGS = tuple(dict.fromkeys(
    [c for v in _PROFILES.values() for c in v["project_config"]]
    + [".mcp.json", "mcp.json"]))

# Wrapped command -> home-relative config entries copied into the
# ephemeral sandbox home (settings + auth, real files untouched).
AGENT_HOME_CONFIG = {k: list(v["home_config"])
                     for k, v in _PROFILES.items()}

SECRET_NAMES = {".env", ".envrc", "credentials", "credentials.json",
                "credentials.toml", "credentials.yml",
                "credentials.yaml", "id_rsa", "id_ed25519", "id_ecdsa",
                "id_dsa", "id_ecdsa_sk", "id_ed25519_sk", ".npmrc",
                ".pypirc", ".netrc", ".terraformrc", ".git-credentials",
                "auth.json", "terraform.tfstate",
                "terraform.tfstate.backup", ".pgpass", "wallet.dat",
                ".keystore", "keys.txt"}
SECRET_SUFFIXES = (".pem", ".key", ".p12", ".pfx", ".p8", ".keystore",
                   ".jks", ".kdbx", ".tfvars", ".tfstate", ".ppk",
                   ".ovpn")
SECRET_DIRS = {"secrets", ".secrets", "credentials", ".gnupg", ".ssh"}
# Path-shaped secrets whose filename alone looks innocent.
SECRET_PATHS = {".kube/config", ".docker/config.json",
                ".aws/credentials", ".cargo/credentials.toml",
                ".config/gcloud/application_default_credentials.json"}
# .env.example & friends are documentation, not secrets.
ENV_EXAMPLE_SUFFIXES = (".example", ".sample", ".template", ".dist")

import re as _re
_SECRET_WORD = _re.compile(
    r"(^|[._-])(secrets?|credentials?|passwd|password|api[_-]?key|"
    r"access[_-]?token|auth[_-]?token|api[_-]?token)([._-]|$)")
_SECRET_PREFIXES = ("service-account", "firebase-adminsdk",
                    "service_account")
# Content markers: a secret hiding in an innocently-named file.
# Bounded scan (first run only); a false positive makes a file
# invisible, a false negative leaks -- bias to invisible.
_CONTENT_MARKERS = _re.compile(
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----|"
    r"AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|"
    r"sk-ant-[A-Za-z0-9_-]{20,}|sk-proj-[A-Za-z0-9_-]{20,}|"
    r"xox[baprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{20,}|"
    r"glpat-[A-Za-z0-9_-]{20,}|\"type\"\s*:\s*\"service_account\"")
_SNIFF_EXTS = {"", ".txt", ".json", ".yaml", ".yml", ".toml", ".ini",
               ".cfg", ".conf", ".env", ".sh", ".py", ".js", ".ts",
               ".rb", ".go", ".rs", ".xml", ".properties"}
_SNIFF_MAX_FILE = 256 * 1024
_SNIFF_MAX_TOTAL = 16 * 1024 * 1024

# Readable but never writable: CI definitions, git plumbing that can
# redirect credentials/hooks, and agent/MCP config (an agent must not
# rewrite its own instructions, hooks, or tool servers).
PROTECTED_CANDIDATES = (
    ".github/workflows", ".github/actions", ".github/CODEOWNERS",
    "CODEOWNERS", ".gitlab-ci.yml", ".circleci", "Jenkinsfile",
    "azure-pipelines.yml", "bitbucket-pipelines.yml", ".buildkite",
    ".travis.yml", ".pre-commit-config.yaml",
    ".git/hooks", ".git/config", ".gitmodules",
    ".mcp.json", "mcp.json",
) + tuple(dict.fromkeys(
    c for v in _PROFILES.values() for c in v["project_config"]))
PROTECTED = PROTECTED_CANDIDATES  # back-compat alias

COMMON_COMMANDS = [
    "ls", "cat", "echo", "pwd", "head", "tail", "grep", "find", "sed",
    "awk", "wc", "sort", "uniq", "diff", "mkdir", "cp", "mv", "rm",
    "touch", "chmod", "git", "python3", "python", "pip", "node", "npm",
    "npx", "yarn", "pnpm", "make", "cargo", "go", "pytest", "ruff",
    "sh", "bash", "env", "which", "date", "tar", "unzip", "curl",
]

SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__",
             ".mandgrid"}
# Build output can embed a copied .env; scan one level for secret
# names without walking a huge target/ tree.
SHALLOW_DIRS = {"dist", "build", "target", ".next", "out"}


def _is_secret_name(name: str, rel: str) -> bool:
    if name.endswith(".pub") or name.endswith(".crt"):
        return False
    if name in SECRET_NAMES or rel in SECRET_PATHS:
        return True
    if name.startswith(".env") and not name.endswith(
            ENV_EXAMPLE_SUFFIXES):
        return True
    if name.startswith(_SECRET_PREFIXES) and name.endswith(".json"):
        return True
    if os.path.splitext(name)[1] in SECRET_SUFFIXES:
        return True
    if name.endswith(".tfvars.json"):
        return True
    if _SECRET_WORD.search(name) and not name.endswith(
            ENV_EXAMPLE_SUFFIXES):
        return True
    return False


def _scan(root: Path, max_depth: int = 6):
    """One walk collecting (secrets, manifests, mcp_configs).

    os.scandir with relative paths built incrementally: the
    Path.iterdir()+relative_to() version cost ~100ms on a
    2,000-file tree (paid on first run in every project)."""
    secrets, manifests, mcp_configs = [], [], []
    sniff_budget = [_SNIFF_MAX_TOTAL]

    def sniff(path: str, name: str) -> bool:
        if sniff_budget[0] <= 0 or "example" in name:
            return False
        if os.path.splitext(name)[1] not in _SNIFF_EXTS:
            return False
        try:
            if os.path.getsize(path) > _SNIFF_MAX_FILE:
                return False
            with open(path, "rb") as f:
                data = f.read(_SNIFF_MAX_FILE)
        except OSError:
            return False
        sniff_budget[0] -= len(data)
        return bool(_CONTENT_MARKERS.search(
            data.decode("utf-8", "replace")))

    def walk(d: str, rel_prefix: str, depth: int, shallow=False):
        if depth > max_depth:
            return
        try:
            with os.scandir(d) as it:
                entries = sorted(it, key=lambda e: e.name)
        except OSError:
            return
        for e in entries:
            rel = f"{rel_prefix}{e.name}"
            try:
                if e.is_dir(follow_symlinks=False):
                    if e.name in SECRET_DIRS:
                        secrets.append(rel)
                    elif shallow:
                        continue
                    elif e.name in SKIP_DIRS:
                        continue
                    elif e.name in SHALLOW_DIRS:
                        walk(e.path, rel + "/", depth + 1, shallow=True)
                    else:
                        walk(e.path, rel + "/", depth + 1)
                elif e.is_file():
                    if _is_secret_name(e.name, rel):
                        secrets.append(rel)
                    elif not shallow and sniff(e.path, e.name):
                        secrets.append(rel)
                    if not shallow and depth <= 3:
                        if e.name in MANIFEST_HOSTS:
                            manifests.append(e.name)
                        if e.name in (".mcp.json", "mcp.json"):
                            mcp_configs.append(rel)
            except OSError:
                continue

    walk(str(root), "", 0)
    return secrets, manifests, mcp_configs


def _find_secrets(root: Path, max_depth: int = 6) -> list[str]:
    return _scan(root, max_depth)[0]


def _mcp_hosts(root: Path, mcp_configs) -> list[str]:
    """Hosts of remote MCP servers declared in .mcp.json: the agent
    legitimately needs them, and exact-host egress still applies."""
    hosts = []
    for rel in mcp_configs:
        try:
            text = (root / rel).read_text(errors="replace")
        except OSError:
            continue
        for m in _re.finditer(r"https?://([A-Za-z0-9.-]+)", text):
            hosts.append(m.group(1).lower())
    return hosts


def _mcp_credential_configs(root: Path, mcp_configs):
    """(credential_config_paths, server_names) from MCP config.

    A config carrying tokens (auth headers, env API keys) must be
    invisible inside the sandbox, not merely read-only: readable
    means exfiltratable to any mandate host over TLS. The host-side
    MCP proxy presents the credential instead, and the agent sees a
    sanitized config pointing at the proxy. Configs without
    credentials stay protected (readable, not writable)."""
    from .mcp import parse_mcp_config
    credential_configs, server_names, all_servers = [], [], []
    for rel in mcp_configs:
        try:
            text = (root / rel).read_text(errors="replace")
        except OSError:
            continue
        servers = parse_mcp_config(text)
        all_servers += servers
        server_names += [s.name for s in servers]
        if any(s.has_credentials for s in servers):
            credential_configs.append(rel)
    return credential_configs, server_names, all_servers


def infer_mandate(workspace=".", command: str | None = None,
                  profiles=None):
    """Return (spec dict, notes list[str]) inferred for a directory.

    `profiles` overrides the bundled capability-profile registry
    (id -> profile), e.g. with stub/live-verified signed copies;
    only verified+signed profiles contribute a tool allowlist."""
    root = Path(workspace).expanduser().resolve()
    notes = []

    is_git = (root / ".git").exists()
    if is_git:
        notes.append("git repository detected")
    configs = [c for c in AGENT_CONFIGS if (root / c).exists()]
    if configs:
        notes.append(f"agent config found: {', '.join(configs)}")

    secrets, manifests, mcp_configs = _scan(root)

    hosts: list[str] = []
    found = profile_for(command)
    if found:
        hosts += found[1]["hosts"]
        notes.append(f"agent profile: {found[1]['name']}")
    for manifest in sorted(set(manifests)):
        reg_hosts = MANIFEST_HOSTS[manifest]
        notes.append(f"{manifest} -> {', '.join(reg_hosts)}")
        hosts += reg_hosts
    mcp_hosts = _mcp_hosts(root, mcp_configs)
    if mcp_hosts:
        notes.append(f"MCP server host(s): {', '.join(mcp_hosts)}")
        hosts += mcp_hosts
    hosts = sorted(dict.fromkeys(hosts))

    credential_configs, mcp_server_names, mcp_servers = \
        _mcp_credential_configs(root, mcp_configs)

    # Capability profiles (profiles.py): a profiled MCP server's
    # exact hosts come from the registry instead of guesswork.
    # Unverified profiles contribute hosts + notes only; a
    # stub/live-verified, validly signed profile also contributes
    # its tool allowlist as mandate mcp_tools (iteration 28).
    from .profiles import match_profile, verified_tool_allowlist
    capability_profiles = []
    mcp_tools = {}
    for server in mcp_servers:
        profile = match_profile(server_name=server.name,
                                command=server.command,
                                args=server.args,
                                url_host=server.host,
                                profiles=profiles)
        if profile is None:
            continue
        capability_profiles.append(profile["id"])
        caps = profile["capabilities"]
        hosts += caps["hosts"]
        note = (f"capability profile {profile['id']} "
                f"({profile['verification']['status']})")
        allowlist = verified_tool_allowlist(profile)
        if allowlist is not None:
            mcp_tools[server.name] = allowlist
            note += (f" -- verified tool allowlist "
                     f"({len(allowlist)} tools)")
        if caps["network"] == "arbitrary_url":
            note += " -- arbitrary-URL network, cannot be " \
                    "host-contained"
        if caps["secret"]["required"]:
            note += " -- secret held host-side"
        notes.append(note)
    hosts = sorted(dict.fromkeys(hosts))
    for rel in credential_configs:
        if rel not in secrets:
            secrets.append(rel)
    if mcp_server_names:
        notes.append(
            f"MCP server(s) proxied host-side: "
            f"{', '.join(mcp_server_names)}"
            + (" (credentials invisible to the agent)"
               if credential_configs else ""))

    if secrets:
        notes.append(f"{len(secrets)} secret-looking path(s) made "
                     "invisible to the agent")

    protected = [p for p in PROTECTED_CANDIDATES if (root / p).exists()]
    for rel in mcp_configs:  # nested MCP config is protected too
        if rel not in protected:
            protected.append(rel)
    protected.append(".mandgrid")

    commands = list(COMMON_COMMANDS)
    if command and command not in commands:
        commands.insert(0, command)

    agent_config = []
    if found:
        home = Path.home()
        agent_config = [c for c in found[1]["home_config"]
                        if (home / c).exists()]
        if agent_config:
            notes.append("agent config copied to ephemeral sandbox "
                         f"home: {', '.join(agent_config)}")

    env = {}
    if os.environ.get("TERM"):
        env["TERM"] = os.environ["TERM"]
    if found:
        # API-key env vars the agent legitimately needs. Same
        # exposure as its auth token: usable only toward mandate
        # hosts via the relay. Names noted, values never printed.
        passed = [k for k in found[1]["env_keys"]
                  if os.environ.get(k)]
        for k in passed:
            env[k] = os.environ[k]
        if passed:
            notes.append("API-key env passed to agent: "
                         + ", ".join(passed))

    # Resolve the wrapped binary host-side: agents installed
    # outside the sandbox system binds (~/.local/bin, /opt/...)
    # are otherwise not found inside the sandbox at all. The
    # isolation layer bind-mounts this one file read-only.
    agent_binary = shutil.which(command) if command else None
    if command and not agent_binary:
        notes.append(f"agent binary '{command}' not found on PATH "
                     "on this machine")
    spec = {
        "workspace": str(root),
        "read_paths": ["."],
        "write_paths": ["."],
        "secret_paths": secrets,
        "protected_paths": protected,
        "hosts": hosts,
        "commands": {c: {} for c in commands},
        "ttl_seconds": 4 * 3600,
        "budget_calls": 100000,
        "env": env,
        "agent_config": agent_config,
        # Paths only -- tokens are never copied into the mandate.
        # The session re-reads these host-side and proxies MCP.
        "mcp_configs": mcp_configs,
        "capability_profiles": capability_profiles,
        "_inferred": True,
    }
    if mcp_tools and len(mcp_tools) == len(mcp_servers):
        # Only from verified+signed profiles (see above), and
        # only when every declared MCP server is covered: when
        # mcp_tools is present the proxy refuses unlisted
        # servers entirely, so a partial allowlist would break
        # the unverified servers in a mixed setup.
        spec["mcp_tools"] = mcp_tools
        notes.append("MCP tool allowlists applied from verified "
                     "profiles (undeclared tools will be refused)")
    elif mcp_tools:
        notes.append("verified MCP tool allowlist available but "
                     "not applied: not every declared MCP server "
                     "has a verified profile")
    if agent_binary:
        spec["agent_binary"] = agent_binary
    return spec, notes


def summarize(spec: dict, notes=()) -> str:
    """The one-screen first-run confirmation (human, not JSON)."""
    root = spec["workspace"]
    secrets = spec.get("secret_paths") or []
    secret_line = ", ".join(secrets[:6]) + \
        (f" (+{len(secrets) - 6} more)" if len(secrets) > 6 else "") \
        if secrets else "(none found)"
    protected = ", ".join(spec.get("protected_paths") or []) or "(none)"
    hosts = ", ".join(spec.get("hosts") or []) or "(none — no egress)"
    lines = [
        f"Mandgrid inferred a mandate for {root} (first run only):",
        "",
        "  read      .  (whole project)",
        f"  write     .  except {protected} (read-only)",
        f"  secrets   {secret_line}  -> invisible to the agent",
        f"  hosts     {hosts}",
        "  commands  common dev tools, inside the sandbox",
        "            (shell egress only to the hosts above, via the",
        "             mandgrid relay; secrets absent)",
        "  budget    4h wall-clock · receipts signed",
    ]
    if spec.get("mcp_configs"):
        lines.append(
            "  mcp       servers proxied host-side; tokens never "
            "enter the sandbox")
    if notes:
        lines += ["", "  inferred from: " + "; ".join(notes)]
    return "\n".join(lines)


def mandate_path(workspace=".") -> Path:
    return Path(workspace).expanduser().resolve() / ".mandgrid" / \
        "mandate.json"


def load_or_infer(workspace=".", command: str | None = None):
    """(spec, notes, is_new). Saved mandate wins; else infer."""
    path = mandate_path(workspace)
    if path.exists():
        spec = json.loads(path.read_text())
        if command:
            # The saved mandate may predate agent_binary or the
            # agent may have moved (upgrade, new install prefix).
            # Refresh the host-side resolution for this run; the
            # saved file is not rewritten implicitly.
            resolved = shutil.which(command)
            if resolved:
                spec["agent_binary"] = resolved
        return spec, [], False
    spec, notes = infer_mandate(workspace, command)
    return spec, notes, True


def save_mandate(spec: dict) -> Path:
    path = mandate_path(spec["workspace"])
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(spec, indent=2) + "\n")
    return path
