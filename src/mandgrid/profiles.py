"""Capability profiles: the driver-ecosystem registry (PLATFORM §2.3).

A capability profile declares, for one tool / MCP server / API /
skill, exactly what it needs: hosts, paths, commands, env keys,
whether it requires a secret, and which tools it exposes at what
risk. This is Mandgrid's analogue of Windows driver signing plus
the application-compatibility database: authors declare, Mandgrid
verifies against observed behaviour, users pin a signed profile,
and mandate inference stops guessing for profiled targets.

Honesty rules, enforced by validate_profile():
- verification.status is one of unverified / declared /
  stub_verified / live_verified. The bundled registry ships
  `unverified` profiles written from public documentation; no
  live connection was made and none is claimed. Iteration 28
  added the probe -> diff -> promote -> sign pipeline against
  Mandgrid reference servers (reference_mcp.py); those promotions
  are `stub_verified` with the stub named in the evidence, and
  the bundled registry itself stays unverified until real
  upstream servers are probed (`live_verified`).
- hosts are exact hostnames (no wildcards), matching mandate
  semantics. A server that fetches arbitrary URLs must say so
  (network="arbitrary_url") instead of pretending a host list.
- secret requirements name env keys, never values.
- a signature, when present, is Ed25519 over the canonical
  profile body (signature field excluded), so tampering with a
  pinned profile is detectable offline.
"""

from __future__ import annotations

import hashlib
import json
import re
import subprocess

SCHEMA = "mandgrid-capability-profile/1"
REGISTRY_SCHEMA = "mandgrid-capability-registry/1"
KINDS = {"mcp_server", "tool", "api", "skill"}
RISKS = {"read", "write", "destructive", "external_send", "execute"}
STATUSES = {"unverified", "declared", "stub_verified", "live_verified"}
NETWORKS = {"none", "exact_hosts", "arbitrary_url"}
_HOST_RE = re.compile(r"^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$")
_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._/-]*$")


def _p(id, name, publisher, package, transport, *, hosts=(),
       network=None, read=(), write=(), commands=(), env=(),
       secret_env=(), secret_kind=None, tools=(), match_names=(),
       match_packages=(), notes=""):
    """Compact constructor for the bundled registry entries."""
    return {
        "schema": SCHEMA,
        "id": id,
        "kind": "mcp_server",
        "name": name,
        "version_range": "unpinned (docs-derived, unverified)",
        "publisher": publisher,
        "source": {"package": package, "docs_url": None},
        "transport": transport,
        "match": {
            "server_names": list(match_names) or [id.split("/")[-1]],
            "packages": list(match_packages) or ([package] if package else []),
            "commands": [],
            "url_hosts": list(hosts) if transport in ("http", "sse") else [],
        },
        "capabilities": {
            "network": network or ("exact_hosts" if hosts else "none"),
            "hosts": list(hosts),
            "read_paths": [{"path": p, "mode": "read"} for p in read],
            "write_paths": [{"path": p, "mode": "write"} for p in write],
            "commands": list(commands),
            "env_keys": list(env),
            "secret": {
                "required": bool(secret_env),
                "kind": secret_kind,
                "env_keys": list(secret_env),
                "delivery": "host_side_proxy" if secret_env else None,
            },
            "tools": [{"name": t, "risk": r} for t, r in tools],
            "labels_produced": ["remote"] if hosts else [],
            "labels_consumed": [],
        },
        "verification": {
            "status": "unverified",
            "method": "public documentation only; no live connection",
            "verified_at": None,
            "verifier": None,
            "evidence": None,
        },
        "signature": None,
        "notes": notes,
    }


_R = "read"; _W = "write"; _D = "destructive"; _X = "external_send"
_E = "execute"

# 20 popular MCP servers, from public documentation (reference
# servers: github.com/modelcontextprotocol/servers). All unverified.
PROFILES = {p["id"]: p for p in [
    _p("mcp/filesystem", "Filesystem", "modelcontextprotocol",
       "@modelcontextprotocol/server-filesystem", "stdio",
       read=["{arg:allowed_dirs}"], write=["{arg:allowed_dirs}"],
       tools=[("read_file", _R), ("read_multiple_files", _R),
              ("list_directory", _R), ("search_files", _R),
              ("get_file_info", _R), ("write_file", _W),
              ("edit_file", _W), ("create_directory", _W),
              ("move_file", _W), ("directory_tree", _R)],
       notes="Access scope is the startup-arg directory list; "
             "profile paths are that argument, not the workspace."),
    _p("mcp/git", "Git", "modelcontextprotocol", "mcp-server-git",
       "stdio", read=["{arg:repository}"], write=["{arg:repository}"],
       commands=["git"],
       tools=[("git_status", _R), ("git_diff", _R), ("git_log", _R),
              ("git_show", _R), ("git_add", _W), ("git_commit", _W),
              ("git_create_branch", _W), ("git_checkout", _W),
              ("git_reset", _D), ("git_merge", _W)]),
    _p("mcp/memory", "Memory", "modelcontextprotocol",
       "@modelcontextprotocol/server-memory", "stdio",
       write=["{env:MEMORY_FILE_PATH}"],
       env=["MEMORY_FILE_PATH"],
       tools=[("create_entities", _W), ("create_relations", _W),
              ("add_observations", _W), ("read_graph", _R),
              ("search_nodes", _R), ("delete_entities", _D)]),
    _p("mcp/sequential-thinking", "Sequential Thinking",
       "modelcontextprotocol",
       "@modelcontextprotocol/server-sequential-thinking", "stdio",
       tools=[("sequentialthinking", _R)],
       match_names=["sequential-thinking", "sequentialthinking"]),
    _p("mcp/time", "Time", "modelcontextprotocol", "mcp-server-time",
       "stdio", tools=[("get_current_time", _R),
                       ("convert_time", _R)]),
    _p("mcp/fetch", "Fetch", "modelcontextprotocol",
       "mcp-server-fetch", "stdio", network="arbitrary_url",
       tools=[("fetch", _R)],
       notes="Fetches caller-supplied URLs: no exact-host mandate "
             "can contain it; treat as untrusted-content source."),
    _p("mcp/github", "GitHub", "github", "github-mcp-server", "stdio",
       hosts=["api.github.com"], env=["GITHUB_PERSONAL_ACCESS_TOKEN"],
       secret_env=["GITHUB_PERSONAL_ACCESS_TOKEN"],
       secret_kind="personal_access_token",
       tools=[("get_file_contents", _R), ("search_code", _R),
              ("list_issues", _R), ("create_issue", _X),
              ("create_pull_request", _X), ("push_files", _X),
              ("merge_pull_request", _X), ("delete_file", _D)]),
    _p("mcp/gitlab", "GitLab", "modelcontextprotocol",
       "@modelcontextprotocol/server-gitlab", "stdio",
       hosts=["gitlab.com"], env=["GITLAB_PERSONAL_ACCESS_TOKEN"],
       secret_env=["GITLAB_PERSONAL_ACCESS_TOKEN"],
       secret_kind="personal_access_token",
       tools=[("get_file_contents", _R), ("search_repositories", _R),
              ("create_issue", _X), ("create_merge_request", _X),
              ("push_files", _X)]),
    _p("mcp/slack", "Slack", "modelcontextprotocol",
       "@modelcontextprotocol/server-slack", "stdio",
       hosts=["slack.com"], env=["SLACK_BOT_TOKEN", "SLACK_TEAM_ID"],
       secret_env=["SLACK_BOT_TOKEN"], secret_kind="bot_token",
       tools=[("slack_list_channels", _R),
              ("slack_get_channel_history", _R),
              ("slack_post_message", _X), ("slack_reply_to_thread", _X),
              ("slack_add_reaction", _X)]),
    _p("mcp/postgres", "PostgreSQL", "modelcontextprotocol",
       "@modelcontextprotocol/server-postgres", "stdio",
       env=["DATABASE_URL"], secret_env=["DATABASE_URL"],
       secret_kind="connection_string",
       tools=[("query", _R)],
       notes="Archived reference server; read-only by design. "
             "DB host comes from the connection string, so no "
             "exact host can be declared."),
    _p("mcp/sqlite", "SQLite", "modelcontextprotocol",
       "@modelcontextprotocol/server-sqlite", "stdio",
       read=["{arg:db_path}"], write=["{arg:db_path}"],
       tools=[("read_query", _R), ("write_query", _W),
              ("create_table", _W), ("list_tables", _R),
              ("describe_table", _R)]),
    _p("mcp/brave-search", "Brave Search", "brave",
       "@brave/brave-search-mcp-server", "stdio",
       hosts=["api.search.brave.com"], env=["BRAVE_API_KEY"],
       secret_env=["BRAVE_API_KEY"], secret_kind="api_key",
       match_names=["brave-search", "brave"],
       tools=[("brave_web_search", _R), ("brave_local_search", _R)]),
    _p("mcp/playwright", "Playwright", "microsoft",
       "@playwright/mcp", "stdio", network="arbitrary_url",
       commands=["npx"], write=["{tmp}"],
       tools=[("browser_navigate", _R), ("browser_snapshot", _R),
              ("browser_click", _X), ("browser_type", _X),
              ("browser_evaluate", _E), ("browser_take_screenshot", _R)],
       notes="Browser automation: arbitrary navigation plus JS "
             "evaluation; highest-risk profile class."),
    _p("mcp/notion", "Notion", "notion",
       "@notionhq/notion-mcp-server", "stdio",
       hosts=["api.notion.com"], env=["NOTION_TOKEN"],
       secret_env=["NOTION_TOKEN"], secret_kind="integration_token",
       tools=[("search", _R), ("retrieve_page", _R),
              ("create_page", _X), ("update_page", _X),
              ("query_database", _R)]),
    _p("mcp/linear", "Linear", "linear", None, "http",
       hosts=["mcp.linear.app"], secret_kind="oauth",
       tools=[("list_issues", _R), ("get_issue", _R),
              ("create_issue", _X), ("update_issue", _X),
              ("list_projects", _R)],
       notes="Hosted remote server, OAuth; secret_env empty "
             "because the credential is not an env var."),
    _p("mcp/sentry", "Sentry", "sentry", "@sentry/mcp-server", "stdio",
       hosts=["sentry.io"], env=["SENTRY_ACCESS_TOKEN"],
       secret_env=["SENTRY_ACCESS_TOKEN"], secret_kind="auth_token",
       tools=[("search_issues", _R), ("get_issue_details", _R),
              ("list_projects", _R), ("update_issue", _X)]),
    _p("mcp/google-drive", "Google Drive", "modelcontextprotocol",
       "@modelcontextprotocol/server-gdrive", "stdio",
       hosts=["www.googleapis.com", "oauth2.googleapis.com"],
       env=["GDRIVE_CREDENTIALS_PATH"],
       secret_env=["GDRIVE_CREDENTIALS_PATH"],
       secret_kind="oauth_credentials_file",
       match_names=["google-drive", "gdrive"],
       tools=[("search", _R), ("read_file", _R)]),
    _p("mcp/google-maps", "Google Maps", "modelcontextprotocol",
       "@modelcontextprotocol/server-google-maps", "stdio",
       hosts=["maps.googleapis.com"], env=["GOOGLE_MAPS_API_KEY"],
       secret_env=["GOOGLE_MAPS_API_KEY"], secret_kind="api_key",
       match_names=["google-maps", "maps"],
       tools=[("maps_geocode", _R), ("maps_place_details", _R),
              ("maps_directions", _R), ("maps_search_places", _R)]),
    _p("mcp/supabase", "Supabase", "supabase",
       "@supabase/mcp-server-supabase", "stdio",
       hosts=["api.supabase.com"], env=["SUPABASE_ACCESS_TOKEN"],
       secret_env=["SUPABASE_ACCESS_TOKEN"],
       secret_kind="access_token",
       tools=[("list_tables", _R), ("execute_sql", _D),
              ("list_projects", _R), ("apply_migration", _D),
              ("get_logs", _R)],
       notes="execute_sql/apply_migration can destroy data; "
             "risk class is destructive, not write."),
    _p("mcp/stripe", "Stripe", "stripe", "@stripe/mcp", "stdio",
       hosts=["api.stripe.com"], env=["STRIPE_SECRET_KEY"],
       secret_env=["STRIPE_SECRET_KEY"], secret_kind="secret_key",
       tools=[("list_customers", _R), ("create_customer", _X),
              ("create_payment_link", _X), ("create_invoice", _X),
              ("list_products", _R)],
       notes="Money movement adjacent: external_send tools need "
             "spending-mandate treatment, not just host allowlist."),
]}


# ------------------------------------------------------------ validation

def validate_profile(p) -> list[str]:
    """Return schema errors ([] = valid). Never raises on bad input."""
    errs = []
    if not isinstance(p, dict):
        return ["profile must be an object"]
    if p.get("schema") != SCHEMA:
        errs.append(f"schema must be {SCHEMA}")
    if not _ID_RE.match(str(p.get("id", ""))):
        errs.append("id must be a lowercase slug like mcp/github")
    if p.get("kind") not in KINDS:
        errs.append(f"kind must be one of {sorted(KINDS)}")
    for key in ("name", "publisher", "transport"):
        if not isinstance(p.get(key), str) or not p[key]:
            errs.append(f"{key} is required")
    caps = p.get("capabilities")
    if not isinstance(caps, dict):
        return errs + ["capabilities object is required"]
    if caps.get("network") not in NETWORKS:
        errs.append(f"capabilities.network must be one of {sorted(NETWORKS)}")
    hosts = caps.get("hosts", [])
    if not isinstance(hosts, list) or not all(
            isinstance(h, str) and _HOST_RE.match(h) and "*" not in h
            for h in hosts):
        errs.append("hosts must be exact hostnames (no wildcards)")
    if caps.get("network") == "exact_hosts" and not hosts:
        errs.append("network=exact_hosts requires a non-empty hosts list")
    if caps.get("network") == "none" and hosts:
        errs.append("network=none contradicts a non-empty hosts list")
    for key in ("read_paths", "write_paths"):
        for entry in caps.get(key, []):
            if not isinstance(entry, dict) or not entry.get("path"):
                errs.append(f"{key} entries need a path")
    for tool in caps.get("tools", []):
        if not isinstance(tool, dict) or not tool.get("name"):
            errs.append("tools entries need a name")
        elif tool.get("risk") not in RISKS:
            errs.append(f"tool {tool['name']}: risk must be one of "
                        f"{sorted(RISKS)}")
    secret = caps.get("secret", {})
    if secret.get("required") and not (
            secret.get("env_keys") or secret.get("kind")):
        errs.append("secret.required needs env_keys or a kind")
    ver = p.get("verification", {})
    if ver.get("status") not in STATUSES:
        errs.append(f"verification.status must be one of {sorted(STATUSES)}")
    if ver.get("status") in ("stub_verified", "live_verified") and not (
            ver.get("verified_at") and ver.get("method")):
        errs.append("verified status requires verified_at and method")
    return errs


def profile_digest(p: dict) -> str:
    body = {k: v for k, v in p.items() if k != "signature"}
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode()).hexdigest()


def sign_profile(p: dict, identity) -> dict:
    """Return a copy signed by an Identity (delegation.Identity)."""
    signed = json.loads(json.dumps(p))
    signed["signature"] = {
        "algorithm": "ed25519",
        "public_key": identity.public_key_hex,
        "signer": identity.id,
        "digest": profile_digest(p),
        "signature": identity.sign(
            bytes.fromhex(profile_digest(p))).hex(),
    }
    return signed


def verify_profile_signature(p: dict) -> bool:
    sig = p.get("signature")
    if not isinstance(sig, dict) or sig.get("algorithm") != "ed25519":
        return False
    if sig.get("digest") != profile_digest(p):
        return False
    from . import ed25519
    try:
        return ed25519.verify(bytes.fromhex(sig["public_key"]),
                              bytes.fromhex(sig["digest"]),
                              bytes.fromhex(sig["signature"]))
    except (ValueError, KeyError, TypeError):
        return False


# ------------------------------------------------------------ registry

def registry_document() -> dict:
    return {
        "schema": REGISTRY_SCHEMA,
        "generated_from": "src/mandgrid/profiles.py PROFILES "
                          "(test_profiles keeps in sync)",
        "profile_schema": SCHEMA,
        "count": len(PROFILES),
        "profiles": [PROFILES[k] for k in sorted(PROFILES)],
    }


def match_profile(*, server_name=None, command=None, args=(),
                  url_host=None, profiles=None):
    """Find the profile for an MCP server declaration, or None.

    Match order: package string in args (strongest), server name,
    remote url host. Ambiguity returns None rather than guessing."""
    profiles = PROFILES if profiles is None else profiles
    arg_text = " ".join(args or ())
    by_package = [p for p in profiles.values()
                  if any(pkg and pkg in arg_text
                         for pkg in p["match"]["packages"])]
    if len(by_package) == 1:
        return by_package[0]
    if server_name:
        by_name = [p for p in profiles.values()
                   if server_name.lower() in
                   [n.lower() for n in p["match"]["server_names"]]]
        if len(by_name) == 1:
            return by_name[0]
    if url_host:
        by_host = [p for p in profiles.values()
                   if url_host.lower() in p["match"]["url_hosts"]]
        if len(by_host) == 1:
            return by_host[0]
    return None


# ------------------------------------------------- behaviour verification

def diff_observed(profile: dict, observed: dict) -> dict:
    """Declared vs observed behaviour.

    observed: {hosts, read_paths, write_paths, commands, env_keys,
    tools} as actually seen (egress relay, FS trace, tools/list).
    Undeclared = observed but not in the profile (the dangerous
    direction: the profile under-states authority). Missing =
    declared but not observed (over-broad profile / dead grant)."""
    caps = profile["capabilities"]
    declared = {
        "hosts": set(caps.get("hosts", [])),
        "read_paths": {e["path"] for e in caps.get("read_paths", [])},
        "write_paths": {e["path"] for e in caps.get("write_paths", [])},
        "commands": set(caps.get("commands", [])),
        "env_keys": set(caps.get("env_keys", []))
        | set(caps.get("secret", {}).get("env_keys", [])),
        "tools": {t["name"] for t in caps.get("tools", [])},
    }
    diff = {}
    for key, decl in declared.items():
        obs = set(observed.get(key, []))
        diff[f"undeclared_{key}"] = sorted(obs - decl)
        diff[f"missing_{key}"] = sorted(decl - obs)
    diff["ok"] = not any(v for k, v in diff.items()
                         if k.startswith("undeclared_"))
    return diff


def promote_profile(profile: dict, observed: dict, identity, *,
                    method: str, verified_at: str | None = None,
                    status: str = "stub_verified",
                    probe_argv=None) -> dict:
    """Promote a profile to verified status, signed, or refuse.

    Promotion is refused (ValueError) when observed behaviour
    contains anything undeclared -- the dangerous direction --
    or when the profile itself is invalid. Declared-but-unobserved
    entries are recorded in the evidence as `missing_*` (an
    over-broad profile is safe-direction, but it is not hidden).

    `status` is stub_verified when the probe ran against a
    reference/stub implementation and live_verified only when it
    ran against the real upstream server; the caller must not
    claim live for a stub. The returned copy is Ed25519-signed by
    `identity`; consumers must pin the signer they trust --
    a valid signature from an unknown key proves integrity,
    not authority."""
    if status not in ("stub_verified", "live_verified"):
        raise ValueError(f"cannot promote to {status!r}")
    errors = validate_profile(profile)
    if errors:
        raise ValueError(f"invalid profile: {errors}")
    diff = diff_observed(profile, observed)
    if not diff["ok"]:
        undeclared = {k: v for k, v in diff.items()
                      if k.startswith("undeclared_") and v}
        raise ValueError(
            f"refusing to promote {profile['id']}: undeclared "
            f"observed behaviour {undeclared}")
    if not observed.get("tools"):
        raise ValueError(
            f"refusing to promote {profile['id']}: probe observed "
            "no tools (server did not answer tools/list)")
    from datetime import datetime, timezone
    promoted = json.loads(json.dumps(profile))
    promoted["verification"] = {
        "status": status,
        "method": method,
        "verified_at": verified_at or datetime.now(
            timezone.utc).date().isoformat(),
        "verifier": identity.id,
        "evidence": {
            "observed": {k: sorted(v) for k, v in observed.items()
                         if isinstance(v, (list, tuple, set))},
            "diff": diff,
            # Basenames only: probe argv may contain local paths.
            "probe_argv": [str(a).rsplit("/", 1)[-1]
                           for a in (probe_argv or [])],
        },
    }
    promoted["signature"] = None
    signed = sign_profile(promoted, identity)
    errors = validate_profile(signed)
    if errors:  # pragma: no cover - construction guarantees this
        raise ValueError(f"promoted profile invalid: {errors}")
    return signed


def verified_tool_allowlist(profile: dict):
    """Tool allowlist from a profile, or None if not trustworthy.

    Only a stub/live-verified profile with a valid signature may
    constrain tools: an unverified (docs-derived, possibly
    incomplete) list would break the server, and an unsigned or
    tampered verified claim must not constrain anything."""
    if profile.get("verification", {}).get("status") not in (
            "stub_verified", "live_verified"):
        return None
    if not verify_profile_signature(profile):
        return None
    return [t["name"] for t in
            profile["capabilities"].get("tools", [])]


def probe_mcp_stdio(argv, *, timeout=5.0) -> dict:
    """Ask a stdio MCP server for tools/list; return observed tools.

    Sends initialize + tools/list as JSON-RPC lines and parses the
    responses. This executes the given command -- callers must run
    it inside a mandate sandbox for untrusted servers. Iteration
    28 probes Mandgrid's reference servers (reference_mcp.py);
    probing real upstream servers is live_verified work."""
    requests = "\n".join(json.dumps(r) for r in [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize",
         "params": {"protocolVersion": "2024-11-05",
                    "capabilities": {}, "clientInfo":
                    {"name": "mandgrid-profile-probe",
                     "version": "0.1"}}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list",
         "params": {}},
    ]) + "\n"
    proc = subprocess.run(argv, input=requests, capture_output=True,
                          text=True, timeout=timeout)
    tools = []
    for line in proc.stdout.splitlines():
        try:
            msg = json.loads(line)
        except ValueError:
            continue
        result = msg.get("result") or {}
        for tool in result.get("tools", []) or []:
            if isinstance(tool, dict) and tool.get("name"):
                tools.append(tool["name"])
    return {"tools": tools, "returncode": proc.returncode}


CAPABILITY_PROFILES = PROFILES
