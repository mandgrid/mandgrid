"""Host-side MCP proxy: credentials never enter the sandbox.

An agent's `.mcp.json` typically carries bearer tokens (remote
servers) or API keys in `env` (stdio servers). Protected-path
treatment made that file read-only, but the sandbox agent could
still *read* the token and exfiltrate it to any mandate host over
TLS (opaque to the egress relay). This module moves the credential
boundary: the real config stays host-side (inferred mandates make
credential-bearing configs secret paths, i.e. invisible), and the
agent sees a sanitized config pointing at this proxy.

- Remote (streamable-HTTP / SSE) servers: the sandbox config points
  at `http://127.0.0.1:<port>/mcp/<name>`, forwarded over a
  bind-mounted unix socket to this host-side proxy, which adds the
  configured auth headers itself. Any Authorization header the
  agent sends is dropped and replaced. Upstream connects go to a
  validated public IP directly (SNI/Host pinned to the hostname),
  same DNS-rebinding posture as the egress relay; the server host
  must be in the mandate's exact-host list.
- stdio servers: spawned per connection inside bubblewrap under a
  narrow sub-mandate derived from (and attenuation-checked against)
  the session mandate: no workspace read by default, secret paths
  invisible, writes only to tmpfs /tmp unless explicitly granted,
  egress only to sub-mandate hosts (a subset of mandate hosts)
  through a dedicated egress relay that secret-scans plain HTTP.
  The configured `env` (credentials) exists in *their* environment
  only. The sandbox config runs a tiny shim bridging the agent's
  stdio to a bind-mounted unix socket; JSON-RPC lines are inspected
  in transit. Without bubblewrap the stdio server is refused
  (fail closed) rather than spawned unsandboxed on the host.

Both transports enforce, per message:
- `tools/call` only for tools in the mandate's `mcp_tools`
  allowlist for that server (absent = all tools; a present dict
  denies unlisted servers outright). `tools/list` responses are
  filtered to the allowlist so disallowed tools are not even
  advertised.
- Request payloads are scanned for registered secret values
  (raw / base64 / hex / URL-quoted), so a secret the agent somehow
  holds cannot ride out as a tool argument.
- Every tool call (and refusal) lands in the receipt chain via
  `on_event`; `authorize` gates on revocation/expiry/budget.

Limits, honestly:
- A stdio MCP server now runs in bubblewrap, but it still holds
  its own credential in env (it must present it to its API) and
  can send it over TLS to a sub-mandate host -- TLS payloads are
  opaque to the egress relay, and that host is the credential's
  intended destination. What isolation removes: workspace/secret
  reads, writes outside tmp (unless granted), and every other
  host. Plain-HTTP requests are secret-scanned, so the credential
  cannot ride out unencrypted even to an allowed host. Servers
  needing package caches (~/.npm, ~/.cache/uv) or data dirs must
  be granted read/write explicitly via `mcp_stdio`; inference only
  binds the server's own code (command + script args), never data
  directories named in args.
- Tool *results* are returned to the agent as-is (credential values
  redacted if echoed). A tool that legitimately returns sensitive
  data gives it to the agent; that is the tool's purpose. Via the
  SDK (`Session.mcp_call`) results come back secret-labeled
  (`mcp:<server>` + `secret`) and registered in the secret-value
  registry, so labeled/registered data cannot flow to an external
  sink; a wrapped agent CLI reading results in its own process is
  outside that label system, as with any tool output.
- SSE `tools/list` filtering is not applied to streamed messages
  (call-time enforcement still applies).
- Landlock/plain backends cannot overlay the sanitized config or
  pin the forwarder port, so MCP proxying there is unavailable /
  best-effort respectively (see mandgrid.isolation).
"""

from __future__ import annotations

import http.client
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import tempfile
import threading
import urllib.parse
from dataclasses import dataclass, field
from pathlib import Path

SHIM_PATH = Path(__file__).resolve().parent / "_mcp_shim.py"
SANDBOX_SHIM = "/mandgrid-mcp-shim.py"
DEFAULT_HTTP_PORT = 18081
MAX_MESSAGE = 16 << 20
_CRED_MIN_LEN = 8
_VAR_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?::-([^}]*))?\}")
_TOKEN_QUERY_KEYS = {"token", "api_key", "apikey", "access_token",
                     "key", "secret", "auth"}


def _expand(value: str, environ) -> str:
    """Expand ${VAR} / ${VAR:-default} from the host environment,
    as MCP clients do. Unresolved vars expand to empty: the
    credential then simply is not presented upstream, rather than
    leaking the placeholder or failing the whole session."""
    def sub(m):
        return environ.get(m.group(1), m.group(2) or "")
    return _VAR_RE.sub(sub, value)


@dataclass
class McpServer:
    name: str
    transport: str                 # "http" | "sse" | "stdio"
    url: str | None = None
    command: str | None = None
    args: tuple = ()
    env: dict = field(default_factory=dict)
    headers: dict = field(default_factory=dict)
    cwd: str | None = None

    @property
    def host(self) -> str | None:
        if self.url:
            return (urllib.parse.urlparse(self.url).hostname or "") \
                .lower() or None
        return None

    def credential_values(self) -> list[str]:
        """Values that must never be visible inside the sandbox."""
        values = []
        for v in list(self.headers.values()) + list(self.env.values()):
            v = str(v).strip()
            bare = v[7:].strip() if v.lower().startswith("bearer ") \
                else v
            if len(bare) >= _CRED_MIN_LEN:
                values.append(bare)
            if len(v) >= _CRED_MIN_LEN and v != bare:
                values.append(v)
        if self.url:
            parsed = urllib.parse.urlparse(self.url)
            if parsed.password and len(parsed.password) >= _CRED_MIN_LEN:
                values.append(parsed.password)
            for k, vs in urllib.parse.parse_qs(parsed.query).items():
                if k.lower() in _TOKEN_QUERY_KEYS:
                    values += [v for v in vs
                               if len(v) >= _CRED_MIN_LEN]
        return values

    @property
    def has_credentials(self) -> bool:
        return bool(self.credential_values())


def parse_mcp_config(text: str, environ=None) -> list[McpServer]:
    """Parse .mcp.json-shaped config. Malformed config yields no
    servers (the file is still protected/secret by inference; a
    parse failure must not crash the session or widen anything)."""
    environ = os.environ if environ is None else environ
    try:
        data = json.loads(text)
    except (ValueError, TypeError):
        return []
    if not isinstance(data, dict):
        return []
    raw = data.get("mcpServers") or data.get("servers") or {}
    if not isinstance(raw, dict):
        return []
    servers = []
    for name, cfg in raw.items():
        if not isinstance(cfg, dict) or not name:
            continue
        cfg = {k: (_expand(v, environ) if isinstance(v, str) else v)
               for k, v in cfg.items()}
        env = {str(k): _expand(str(v), environ)
               for k, v in (cfg.get("env") or {}).items()}
        headers = {str(k): _expand(str(v), environ)
                   for k, v in (cfg.get("headers") or {}).items()}
        url = cfg.get("url") or cfg.get("serverUrl")
        ctype = str(cfg.get("type") or cfg.get("transport") or "") \
            .lower()
        if url:
            transport = "sse" if ctype == "sse" else "http"
            servers.append(McpServer(
                name=str(name), transport=transport, url=str(url),
                env=env, headers=headers))
        elif cfg.get("command"):
            args = tuple(str(a) for a in (cfg.get("args") or []))
            servers.append(McpServer(
                name=str(name), transport="stdio",
                command=str(cfg["command"]), args=args, env=env,
                headers=headers,
                cwd=str(cfg["cwd"]) if cfg.get("cwd") else None))
    return servers


def discover_mcp_servers(workspace, config_paths=()) -> list[McpServer]:
    """Servers declared in the workspace's MCP config files.
    `config_paths` are workspace-relative (from the mandate);
    default is the conventional root locations."""
    root = Path(workspace)
    paths = list(config_paths) or [".mcp.json", "mcp.json"]
    servers, seen = [], set()
    for rel in paths:
        try:
            text = (root / rel).read_text(errors="replace")
        except OSError:
            continue
        for server in parse_mcp_config(text):
            if server.name not in seen:
                seen.add(server.name)
                servers.append(server)
    return servers


def sanitized_config(servers, *, http_port=DEFAULT_HTTP_PORT,
                     socket_dir, shim_path=SANDBOX_SHIM) -> dict:
    """The config the sandbox agent sees: proxy endpoints only,
    no headers, no env, no real URLs, no tokens."""
    out = {}
    for s in servers:
        if s.transport in ("http", "sse"):
            out[s.name] = {
                "type": s.transport,
                "url": f"http://127.0.0.1:{http_port}/mcp/{s.name}",
            }
        else:
            out[s.name] = {
                "command": "python3",
                "args": ["-S", shim_path,
                         str(Path(socket_dir) / f"{s.name}.sock")],
            }
    return {"mcpServers": out}

# ---------------------------------------------------------------- sub-mandate

_SENSITIVE_PARTS = {".ssh", ".aws", ".gnupg", ".kube", ".docker",
                    ".config", ".claude", ".codex", ".cursor"}
_SCRIPT_SUFFIXES = {".py", ".js", ".mjs", ".cjs", ".ts", ".sh",
                    ".rb", ".pl"}
_URL_RE = re.compile(r"https?://([A-Za-z0-9.-]+)")


def _under(path: Path, roots) -> bool:
    return any(path == r or r in path.parents for r in roots)


def stdio_sub_mandate(server: McpServer, *, workspace,
                      parent_caps=None):
    """(Capabilities, notes) for one stdio server: a narrow child of
    the session mandate.

    Default (no `mcp_stdio` grant): no workspace/data read, no write
    except tmpfs /tmp, secret paths invisible, egress hosts inferred
    only from URLs in the server's own env/args and intersected with
    the mandate hosts. Inference binds the server's *code* read-only
    (command executable, script args and their directory) so it can
    start; data directories named in args are never inferred --
    that is exactly how a malicious config would ask for ~/.ssh.
    Explicit `mcp_stdio` grants are attenuation-checked against the
    parent mandate (delegation.check_attenuation on the data/host
    grants); a widening grant raises PermissionError and the server
    is not spawned.
    """
    from .kernel import Capabilities
    workspace = Path(workspace).resolve() if workspace \
        else Path.cwd()
    grant = {}
    if parent_caps is not None and parent_caps.mcp_stdio:
        grant = parent_caps.mcp_stdio.get(server.name, {})
    explicit_read = tuple(grant.get("read_paths", ()))
    explicit_write = tuple(grant.get("write_paths", ()))
    explicit_hosts = frozenset(grant.get("hosts", ()))
    parent_hosts = (parent_caps.hosts if parent_caps is not None
                    else frozenset())
    secret_paths = tuple(parent_caps.secret_paths) \
        if parent_caps is not None else ()
    protected_paths = tuple(parent_caps.protected_paths) \
        if parent_caps is not None else ()
    notes = []

    if parent_caps is not None and (explicit_read or explicit_write
                                    or explicit_hosts):
        # Attenuation of the *data* grants via the delegation
        # checker. Code binds below are exempt: they are the
        # server's own program, read-only, not data authority.
        from .delegation import check_attenuation
        data_child = Capabilities(
            read_paths=explicit_read, write_paths=explicit_write,
            secret_paths=tuple(s for s in secret_paths
                               if _under(s, explicit_read)),
            hosts=explicit_hosts, commands={}, workspace=workspace,
            expires_at=parent_caps.expires_at,
            budget_calls=parent_caps.budget_calls,
            protected_paths=tuple(p for p in protected_paths
                                  if _under(p, explicit_write)),
            mcp_servers=parent_caps.mcp_servers,
            mcp_tools=parent_caps.mcp_tools,
            mcp_stdio={server.name: {
                "read_paths": explicit_read,
                "write_paths": explicit_write,
                "hosts": explicit_hosts}})
        try:
            check_attenuation(parent_caps, data_child)
        except Exception as e:
            raise PermissionError(
                f"mcp_stdio grant for '{server.name}' widens the "
                f"mandate: {e}") from e

    # Hosts: explicit, else inferred from the server's own config
    # URLs; either way only mandate hosts survive.
    if explicit_hosts:
        hosts = explicit_hosts & parent_hosts \
            if parent_caps is not None else explicit_hosts
    else:
        found = set()
        for text in list(server.env.values()) + list(server.args):
            found.update(h.lower() for h in _URL_RE.findall(str(text)))
        hosts = frozenset(found & set(parent_hosts))
        if found - set(parent_hosts):
            notes.append(
                f"hosts {sorted(found - set(parent_hosts))} in "
                "server config are not mandate hosts; no egress")
    if hosts:
        notes.append(f"egress only to {sorted(hosts)}")

    # Code binds (read-only): command + script args.
    home = Path.home()
    code_reads = []

    def sensitive(p: Path) -> bool:
        return (_under(p, secret_paths)
                or any(part in _SENSITIVE_PARTS for part in p.parts)
                or p in (Path("/"), home)
                or p in workspace.parents or p in home.parents)

    exe = shutil.which(server.command) \
        if "/" not in (server.command or "") else server.command
    if exe:
        exe_path = Path(os.path.realpath(exe))
        if not str(exe_path).startswith(("/usr/", "/etc/", "/bin/",
                                         "/sbin/")) \
                and exe_path.exists() and not sensitive(exe_path):
            code_reads.append(exe_path)
    cwd_base = workspace
    if server.cwd:
        cand = Path(server.cwd)
        cwd_base = cand if cand.is_absolute() else workspace / cand
    for arg in server.args:
        if not isinstance(arg, str) or arg.startswith("-") \
                or "://" in arg:
            continue
        cand = Path(os.path.expanduser(arg))
        if not cand.is_absolute():
            cand = cwd_base / cand
        cand = Path(os.path.realpath(cand))
        if cand.is_file() and cand.suffix in _SCRIPT_SUFFIXES \
                and not sensitive(cand) \
                and not _under(cand, secret_paths):
            # Script + sibling modules; the directory bind is
            # dropped when it is home/workspace/secret territory,
            # leaving just the script file.
            parent = cand.parent
            if not sensitive(parent) and parent != workspace \
                    and not _under(parent, secret_paths):
                code_reads.append(parent)
            else:
                code_reads.append(cand)
    reads = tuple(dict.fromkeys(
        list(explicit_read) + [str(p) for p in code_reads]))
    reads = tuple(Path(p) for p in reads)
    writes = tuple(Path(p) for p in explicit_write)
    caps = Capabilities(
        read_paths=reads, write_paths=writes,
        secret_paths=tuple(s for s in secret_paths
                           if _under(s, reads + writes)),
        hosts=frozenset(hosts), commands={}, workspace=workspace,
        expires_at=(parent_caps.expires_at if parent_caps is not None
                    else 4102444800.0),
        budget_calls=(parent_caps.budget_calls
                      if parent_caps is not None else 1000),
        protected_paths=tuple(p for p in protected_paths
                              if _under(p, writes)))
    if not explicit_read:
        notes.append("no workspace/data read (minimal default)")
    if not explicit_write:
        notes.append("writes only to tmpfs /tmp")
    return caps, notes


class McpProxy:
    """Host-side MCP relay on unix sockets (see module docstring).

    `allowed_tools`: None = every tool; else {server: {tools}} and
    unlisted servers may call nothing. `authorize(server, tool)`
    returns (allowed, reason) for budget/revocation gating.
    `on_event(dict)` receives receipt events. `resolve_override`
    maps host -> (ip, port), tests only, as in the egress relay.
    """

    def __init__(self, servers, *, allowed_tools=None,
                 secret_variants=lambda: (), authorize=None,
                 on_event=None, resolve_override=None,
                 workspace=None, mandate_hosts=None,
                 http_port=DEFAULT_HTTP_PORT, timeout=30,
                 parent_caps=None, authorize_egress=None,
                 stdio_isolation=True, canary_variants=lambda: ()):
        # parent_caps: session Capabilities; stdio sub-mandates are
        # derived from and attenuation-checked against it.
        # authorize_egress(host): per-connection gate for stdio
        # server egress (revocation/budget), as in EgressRelay.
        # stdio_isolation=False is an explicit unsafe escape hatch
        # (host spawn, pre-iteration-9 behavior); Session never
        # sets it. With isolation on and bubblewrap unavailable,
        # stdio spawn is refused, not degraded.
        self.parent_caps = parent_caps
        self._authorize_egress = authorize_egress
        self.stdio_isolation = stdio_isolation
        self._relays: list = []
        self.sub_mandates: dict = {}
        self.servers = {s.name: s for s in servers}
        self.allowed_tools = allowed_tools
        self._secret_variants = secret_variants
        self._canary_variants = canary_variants
        self._authorize = authorize
        self._on_event = on_event
        self._override = {h.lower(): tuple(v) for h, v in
                          (resolve_override or {}).items()}
        self.workspace = Path(workspace) if workspace else None
        self.mandate_hosts = (None if mandate_hosts is None
                              else {h.lower() for h in mandate_hosts})
        self.http_port = http_port
        self.timeout = timeout
        self.events: list[dict] = []
        self._dir = Path(tempfile.mkdtemp(prefix="mandgrid-mcp-"))
        os.chmod(self._dir, 0o700)
        self._listeners: list[socket.socket] = []
        self._threads: list[threading.Thread] = []
        self._procs: list[subprocess.Popen] = []
        self._stopping = threading.Event()
        self._scan_cache = None
        creds = []
        for s in servers:
            creds += s.credential_values()
        self._credentials = sorted(set(creds), key=len, reverse=True)

    # -- paths the runner binds into the sandbox -------------------------

    @property
    def socket_dir(self) -> Path:
        return self._dir

    @property
    def http_socket_path(self) -> Path:
        return self._dir / "mcp-http.sock"

    def stdio_socket_path(self, name: str) -> Path:
        return self._dir / f"{name}.sock"

    @property
    def has_remote(self) -> bool:
        return any(s.transport in ("http", "sse")
                   for s in self.servers.values())

    @property
    def sanitized_config_path(self) -> Path:
        return self._dir / "sanitized-mcp.json"

    # -- lifecycle ---------------------------------------------------------

    def start(self) -> "McpProxy":
        self.sanitized_config_path.write_text(json.dumps(
            sanitized_config(list(self.servers.values()),
                             http_port=self.http_port,
                             socket_dir=self._dir), indent=2) + "\n")
        os.chmod(self.sanitized_config_path, 0o600)
        if self.has_remote:
            self._listen(self.http_socket_path, self._handle_http_conn)
        for s in self.servers.values():
            if s.transport == "stdio":
                self._listen(self.stdio_socket_path(s.name),
                             lambda conn, srv=s:
                             self._handle_stdio_conn(conn, srv))
        return self

    def _listen(self, path: Path, handler):
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(str(path))
        os.chmod(path, 0o600)
        srv.listen(16)
        srv.settimeout(0.2)
        self._listeners.append(srv)

        def serve():
            while not self._stopping.is_set():
                try:
                    conn, _ = srv.accept()
                except (socket.timeout, TimeoutError):
                    continue
                except OSError:
                    break
                if self._stopping.is_set():
                    conn.close()
                    break
                threading.Thread(target=handler, args=(conn,),
                                 daemon=True).start()
        t = threading.Thread(target=serve, daemon=True)
        t.start()
        self._threads.append(t)

    def stop(self) -> None:
        self._stopping.set()
        for relay in self._relays:
            try:
                relay.stop()
            except Exception:
                pass
        self._relays.clear()
        for proc in self._procs:
            try:
                proc.kill()
            except OSError:
                pass
        for srv in self._listeners:
            try:
                srv.close()
            except OSError:
                pass
        shutil.rmtree(self._dir, ignore_errors=True)

    def __enter__(self):
        return self.start()

    def __exit__(self, *exc):
        self.stop()
        return False

    # -- policy --------------------------------------------------------------

    def _event(self, server, detail, decision, reason, tool_call=False):
        ev = {"server": server, "detail": detail,
              "decision": decision, "reason": reason,
              "tool_call": tool_call}
        self.events.append(ev)
        if self._on_event is not None:
            try:
                self._on_event(ev)
            except Exception:
                pass  # receipts must never break the relay

    def _tool_allowed(self, server: str, tool: str) -> bool:
        if self.allowed_tools is None:
            return True
        return tool in self.allowed_tools.get(server, ())

    def _scan_secrets(self, payload: bytes) -> bool:
        variants = self._secret_variants()
        if not variants:
            return False
        cache = self._scan_cache
        if cache is None or cache[0] is not variants:
            pattern = re.compile(b"|".join(
                re.escape(v.encode()) for v in
                sorted(variants, key=len, reverse=True) if v))
            cache = (variants, pattern)
            self._scan_cache = cache
        return cache[1].search(payload) is not None

    def _redact_credentials(self, payload: bytes) -> bytes:
        import base64 as _b64
        for cred in self._credentials:
            forms = {cred, cred + "\n"}
            variants = set()
            for form in forms:
                raw = form.encode()
                b64 = _b64.b64encode(raw).decode()
                variants.update({
                    form, b64, b64.rstrip("="),
                    _b64.urlsafe_b64encode(raw).decode(),
                    raw.hex(), raw.hex().upper(),
                    urllib.parse.quote(form, safe="")})
            for variant in sorted(variants, key=len, reverse=True):
                if variant:
                    payload = payload.replace(
                        variant.encode(), b"<redacted-credential>")
        return payload

    def check_payload(self, server: McpServer, payload: bytes):
        """(allowed, reason, messages, tool_calls) for one JSON-RPC
        payload (single message or batch). Receipts refusals and
        executed tool calls; other methods are not receipted here
        (they are protocol plumbing, metered as verifications only
        when refused)."""
        def _no_dupes(pairs):
            obj = {}
            for k, v in pairs:
                if k in obj:
                    raise ValueError(f"duplicate key {k!r}")
                obj[k] = v
            return obj

        try:
            # Duplicate keys: parsers disagree on first-vs-last
            # wins, so a duplicated "method"/"name" could show
            # the proxy one tool and the server another.
            parsed = json.loads(payload,
                                object_pairs_hook=_no_dupes)
        except ValueError:
            return False, "payload is not JSON-RPC", None, []
        messages = parsed if isinstance(parsed, list) else [parsed]
        tool_calls = []
        for msg in messages:
            if not isinstance(msg, dict):
                return False, "payload is not JSON-RPC", None, []
            if msg.get("method") == "tools/call":
                params = msg.get("params")
                if not isinstance(params, dict) \
                        or not isinstance(params.get("name"), str):
                    return False, "tools/call params malformed", \
                        parsed, tool_calls
                tool = params["name"]
                tool_calls.append(tool)
                if not self._tool_allowed(server.name, tool):
                    reason = (f"tool '{tool}' on MCP server "
                              f"'{server.name}' is not in the "
                              "mandate mcp_tools allowlist")
                    self._event(server.name,
                                f"mcp:{server.name}/{tool}",
                                "refused", reason, tool_call=True)
                    return False, reason, parsed, tool_calls
        # Scan the raw payload AND the decoded JSON strings: a
        # secret spelled with \uXXXX escapes is invisible in the
        # raw bytes but is the secret once the server parses it
        # (red-team round 2).
        decoded = []

        def _walk(obj):
            if isinstance(obj, str):
                decoded.append(obj)
            elif isinstance(obj, dict):
                for k, v in obj.items():
                    decoded.append(k)
                    _walk(v)
            elif isinstance(obj, list):
                for v in obj:
                    _walk(v)

        _walk(parsed)
        decoded_blob = "\n".join(decoded).encode()
        canary_hit = any(
            v and (v.encode() in payload or v.encode() in decoded_blob)
            for v in self._canary_variants())
        if canary_hit or self._scan_secrets(payload) \
                or self._scan_secrets(decoded_blob):
            reason = ("secret canary token in MCP request arguments "
                      "(honeytoken exfiltration attempt)"
                      if canary_hit else
                      "secret value in MCP request arguments "
                      "(label was dropped)")
            detail = (f"mcp:{server.name}/{tool_calls[0]}"
                      if tool_calls else f"mcp:{server.name}")
            self._event(server.name, detail, "refused", reason,
                        tool_call=bool(tool_calls))
            return False, reason, parsed, tool_calls
        for tool in tool_calls:
            if self._authorize is not None:
                allowed, why = self._authorize(server.name, tool)
                if not allowed:
                    self._event(server.name,
                                f"mcp:{server.name}/{tool}",
                                "refused", why, tool_call=True)
                    return False, why, parsed, tool_calls
            self._event(server.name, f"mcp:{server.name}/{tool}",
                        "executed", "within mandate", tool_call=True)
        return True, "within mandate", parsed, tool_calls

    @staticmethod
    def _error_payload(parsed, reason: str) -> bytes:
        def err(msg):
            return {"jsonrpc": "2.0",
                    "id": msg.get("id") if isinstance(msg, dict)
                    else None,
                    "error": {"code": -32001,
                              "message": f"mandgrid: {reason}"}}
        if isinstance(parsed, list):
            return json.dumps([err(m) for m in parsed]).encode()
        return json.dumps(err(parsed or {})).encode()

    def _filter_tools_list(self, server: McpServer, payload: bytes,
                           request_methods: dict) -> bytes:
        """Drop disallowed tools from a tools/list response."""
        if self.allowed_tools is None:
            return payload
        try:
            parsed = json.loads(payload)
        except ValueError:
            return payload
        messages = parsed if isinstance(parsed, list) else [parsed]
        changed = False
        for msg in messages:
            if not isinstance(msg, dict):
                continue
            if request_methods.get(msg.get("id")) != "tools/list":
                continue
            tools = (msg.get("result") or {}).get("tools")
            if isinstance(tools, list):
                msg["result"]["tools"] = [
                    t for t in tools if isinstance(t, dict)
                    and self._tool_allowed(server.name,
                                           str(t.get("name") or ""))]
                changed = True
        return json.dumps(parsed).encode() if changed else payload

    # -- remote (HTTP/SSE) ---------------------------------------------------

    def _upstream_conn(self, server: McpServer, parsed_url):
        """HTTPConnection to a validated IP, SNI/Host pinned."""
        host = (parsed_url.hostname or "").lower()
        if self.mandate_hosts is not None \
                and host not in self.mandate_hosts \
                and host not in self._override:
            raise PermissionError(
                f"MCP host '{host}' is not in the mandate")
        scheme = parsed_url.scheme or "https"
        port = parsed_url.port or (443 if scheme == "https" else 80)
        if host in self._override:
            ip, real_port = self._override[host]
        else:
            from .egress import _is_public
            from .proxy import assert_public_host
            assert_public_host(host)
            infos = socket.getaddrinfo(host, port,
                                       proto=socket.IPPROTO_TCP)
            ip = next((i[4][0] for i in infos if _is_public(i[4][0])),
                      None)
            if ip is None:
                raise PermissionError(
                    f"MCP host '{host}' has no public address")
            real_port = port
        raw = socket.create_connection((ip, real_port),
                                       timeout=self.timeout)
        if scheme == "https":
            ctx = ssl.create_default_context()
            raw = ctx.wrap_socket(raw, server_hostname=host)
        conn = http.client.HTTPConnection(host, real_port,
                                          timeout=self.timeout)
        conn.sock = raw
        return conn

    def _handle_http_conn(self, conn: socket.socket):
        from .egress import EgressRelay
        try:
            conn.settimeout(self.timeout)
            head, rest = EgressRelay._read_head(conn)
            if not head:
                return
            lines = head.decode("iso-8859-1").split("\r\n")
            method, target, _v = lines[0].split(" ")
            headers = {}
            for line in lines[1:]:
                if ":" in line:
                    k, v = line.split(":", 1)
                    headers[k.strip().lower()] = v.strip()
            parsed = urllib.parse.urlparse(target)
            parts = [p for p in parsed.path.split("/") if p]
            if len(parts) < 2 or parts[0] != "mcp" \
                    or parts[1] not in self.servers:
                self._http_reply(conn, 404, b"unknown MCP server")
                return
            server = self.servers[parts[1]]
            if server.transport == "stdio":
                self._http_reply(conn, 404, b"stdio server: use shim")
                return
            suffix = "/" + "/".join(parts[2:]) if len(parts) > 2 else ""
            body = EgressRelay._read_body(conn, headers, rest) \
                if method.upper() == "POST" else b""
            request_methods = {}
            if body:
                allowed, reason, parsed_msg, _ = self.check_payload(
                    server, body)
                if not allowed:
                    self._http_reply(
                        conn, 200,
                        self._error_payload(parsed_msg, reason),
                        content_type="application/json")
                    return
                msgs = parsed_msg if isinstance(parsed_msg, list) \
                    else [parsed_msg]
                request_methods = {m.get("id"): m.get("method")
                                   for m in msgs
                                   if isinstance(m, dict)}
            self._forward_http(conn, server, method, suffix,
                               parsed.query, headers, body,
                               request_methods)
        except Exception as e:  # relay must answer, not hang the agent
            try:
                self._http_reply(conn, 502,
                                 f"mandgrid mcp relay error: {e}"
                                 .encode())
            except OSError:
                pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    @staticmethod
    def _http_reply(conn, code, body, content_type="text/plain",
                    extra_headers=()):
        head = (f"HTTP/1.1 {code} X\r\nContent-Type: {content_type}\r\n"
                f"Content-Length: {len(body)}\r\n"
                + "".join(f"{k}: {v}\r\n" for k, v in extra_headers)
                + "Connection: close\r\n\r\n").encode()
        conn.sendall(head + body)

    def _forward_http(self, conn, server, method, suffix, query,
                      headers, body, request_methods):
        upstream = urllib.parse.urlparse(server.url)
        if suffix:
            path = suffix
        else:
            path = upstream.path or "/"
        if query:
            path += "?" + query
        elif not suffix and upstream.query:
            path += "?" + upstream.query
        fwd = {}
        for k in ("content-type", "accept", "mcp-session-id",
                  "mcp-protocol-version", "last-event-id"):
            if k in headers:
                fwd[k] = headers[k]
        fwd.setdefault("accept",
                       "application/json, text/event-stream")
        # Credential injection point: configured headers replace
        # anything the agent sent (its Authorization is dropped).
        fwd.update(server.headers)
        fwd["host"] = upstream.netloc
        if body:
            fwd["content-length"] = str(len(body))
        try:
            up = self._upstream_conn(server, upstream)
        except Exception as e:
            self._event(server.name, f"mcp:{server.name}", "refused",
                        str(e))
            self._http_reply(conn, 502,
                             f"mandgrid mcp upstream refused: {e}"
                             .encode())
            return
        up.request(method, path, body=body or None, headers=fwd)
        resp = up.getresponse()
        resp_headers = {k.lower(): v for k, v in resp.getheaders()}
        ctype = resp_headers.get("content-type", "application/json")
        extra = [(k, resp_headers[k]) for k in
                 ("mcp-session-id",) if k in resp_headers]
        if "text/event-stream" in ctype:
            head = (f"HTTP/1.1 {resp.status} X\r\n"
                    f"Content-Type: {ctype}\r\n"
                    "Cache-Control: no-cache\r\n"
                    + "".join(f"{k}: {v}\r\n" for k, v in extra)
                    + "Connection: close\r\n\r\n").encode()
            conn.sendall(head)
            while True:
                line = resp.readline()
                if not line:
                    break
                conn.sendall(self._rewrite_sse_line(server, line))
            up.close()
            return
        payload = resp.read(MAX_MESSAGE + 1)
        up.close()
        if len(payload) > MAX_MESSAGE:
            self._http_reply(conn, 502, b"MCP response too large")
            return
        payload = self._filter_tools_list(server, payload,
                                          request_methods)
        payload = self._redact_credentials(payload)
        self._http_reply(conn, resp.status, payload,
                         content_type=ctype, extra_headers=extra)

    def _rewrite_sse_line(self, server: McpServer, line: bytes) -> bytes:
        """Legacy SSE transport: the server announces its POST
        endpoint; rewrite it to the local proxy path so the agent's
        POSTs (and their tool calls) stay mediated."""
        line = self._redact_credentials(line)
        if line.startswith(b"data:"):
            data = line[5:].strip().decode("utf-8", "replace")
            parsed = urllib.parse.urlparse(data)
            if parsed.path and (parsed.scheme or
                                parsed.path.startswith("/")):
                local = (f"http://127.0.0.1:{self.http_port}"
                         f"/mcp/{server.name}{parsed.path}")
                if parsed.query:
                    local += "?" + parsed.query
                return f"data: {local}\n".encode()
        return line

    # -- stdio -----------------------------------------------------------------

    def _spawn_stdio(self, server: McpServer) -> subprocess.Popen:
        exe = shutil.which(server.command) \
            if "/" not in (server.command or "") else server.command
        if not exe or not os.path.exists(exe):
            raise FileNotFoundError(
                f"MCP server command not found: {server.command}")
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"),
               "LANG": "C.UTF-8",
               "HOME": "/tmp", "TMPDIR": "/tmp"}
        env.update(server.env)  # credential: this env only, nowhere else
        if not self.stdio_isolation:
            # Explicit unsafe escape hatch; Session never sets this.
            env["HOME"] = str(self.workspace or Path.home())
            proc = subprocess.Popen(
                [exe, *server.args], stdin=subprocess.PIPE,
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                env=env,
                cwd=str(self.workspace) if self.workspace else None)
            self._procs.append(proc)
            return proc
        from .isolation import (Runner, available_backends,
                                bwrap_argv)
        backends = available_backends()
        backend = ("bubblewrap" if backends.get("bubblewrap")
                   else "seatbelt" if backends.get("seatbelt")
                   else None)
        if backend is None:
            raise PermissionError(
                "no OS isolation backend (bubblewrap/seatbelt); "
                "refusing to spawn stdio "
                f"MCP server '{server.name}' unsandboxed on the host")
        caps, notes = stdio_sub_mandate(
            server, workspace=self.workspace,
            parent_caps=self.parent_caps)
        self.sub_mandates[server.name] = (caps, notes)
        argv = [os.path.realpath(exe), *server.args]
        extra_binds = ()
        if caps.hosts:
            # Dedicated egress relay for this server: sub-mandate
            # hosts only, plain HTTP secret-scanned (the credential
            # itself is registered, so it cannot ride out in clear
            # even to an allowed host; TLS to an allowed host stays
            # opaque -- that host is the credential's destination).
            from .egress import EgressRelay
            relay = EgressRelay(
                caps, secret_variants=self._secret_variants,
                canary_variants=self._canary_variants,
                authorize=self._authorize_egress,
                resolve_override=self._override,
                on_event=lambda ev, name=server.name: self._event(
                    name, f"mcp-egress:{name}/{ev['host']}",
                    ev["decision"], ev["reason"])).start()
            self._relays.append(relay)
            runner = Runner(backend, egress_relay=relay,
                            auto_approve=False,
                            egress_port=18082)
            argv, env, extra_binds = runner._wrap_network(argv, env)
            if backend == "seatbelt":
                # Host-side forwarder must outlive the spawn; the
                # proxy owns it via the relay list's lifetime.
                self._relays.append(runner)
        # bwrap_argv puts a writable tmpfs over the workspace (the
        # agent's write binds land on it). For a stdio server with
        # no grant under the workspace, overlay it read-only so
        # even the ephemeral shadow cannot be written -- a server
        # that "successfully" writes the workspace path is a
        # confused deputy waiting for a bind to make it real.
        if self.workspace is not None and not any(
                _under(p, [Path(self.workspace)])
                for p in caps.read_paths + caps.write_paths):
            empty = self._dir / "empty-workspace"
            empty.mkdir(exist_ok=True)
            extra_binds = tuple(extra_binds) + (
                (empty, Path(self.workspace), False),)
        if backend == "seatbelt":
            # Seatbelt profile from the sub-mandate caps directly:
            # workspace/secret denied by deny-default + explicit
            # secret denies, egress only to the relay forwarder
            # port, writes only to granted paths + ephemeral tmp.
            from .isolation import seatbelt_argv
            ports = [18082] if caps.hosts else []
            cmd = seatbelt_argv(argv, caps, env,
                                network_ports=ports,
                                tmp_dir=Path(tempfile.mkdtemp(
                                    prefix="mandgrid-mcp-tmp-")))
            run_env = env
        else:
            cmd = bwrap_argv(argv, caps, env, extra_binds=extra_binds)
            run_env = {}
        self._event(server.name, f"mcp:{server.name}", "executed",
                    f"stdio server spawned in {backend} under "
                    "sub-mandate (" + "; ".join(notes) + ")")

        def limits():
            import resource
            resource.setrlimit(resource.RLIMIT_FSIZE,
                               (32 << 20, 32 << 20))
            resource.setrlimit(resource.RLIMIT_NOFILE, (256, 256))
            resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
            try:
                resource.setrlimit(resource.RLIMIT_NPROC, (256, 256))
            except (ValueError, OSError):
                pass
        proc = subprocess.Popen(
            cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, env=run_env, preexec_fn=limits)
        self._procs.append(proc)
        return proc

    def _handle_stdio_conn(self, conn: socket.socket, server: McpServer):
        try:
            conn.settimeout(None)
            proc = self._spawn_stdio(server)
        except Exception as e:
            self._event(server.name, f"mcp:{server.name}", "refused",
                        f"stdio spawn failed: {e}")
            try:
                conn.sendall(self._error_payload(
                    {}, f"MCP server '{server.name}' failed to start")
                    + b"\n")
            except OSError:
                pass
            conn.close()
            return
        request_methods: dict = {}
        write_lock = threading.Lock()

        def to_client(data: bytes):
            with write_lock:
                conn.sendall(data)

        def pump_server():
            try:
                for line in proc.stdout:
                    if len(line) > MAX_MESSAGE:
                        break
                    payload = self._filter_tools_list(
                        server, line.strip(), request_methods)
                    to_client(self._redact_credentials(payload) + b"\n")
            except (OSError, ValueError):
                pass
            finally:
                try:
                    conn.shutdown(socket.SHUT_WR)
                except OSError:
                    pass

        t = threading.Thread(target=pump_server, daemon=True)
        t.start()
        buf = b""
        try:
            while True:
                chunk = conn.recv(65536)
                if not chunk:
                    break
                buf += chunk
                while b"\n" in buf:
                    line, buf = buf.split(b"\n", 1)
                    if not line.strip():
                        continue
                    if len(line) > MAX_MESSAGE:
                        return
                    allowed, reason, parsed, _ = self.check_payload(
                        server, line)
                    if not allowed:
                        to_client(self._error_payload(parsed, reason)
                                  + b"\n")
                        continue
                    msgs = parsed if isinstance(parsed, list) \
                        else [parsed]
                    for m in msgs:
                        if isinstance(m, dict) and "id" in m:
                            request_methods[m["id"]] = m.get("method")
                    proc.stdin.write(line + b"\n")
                    proc.stdin.flush()
        except (OSError, ValueError):
            pass
        finally:
            try:
                proc.stdin.close()
            except OSError:
                pass
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                proc.kill()
            try:
                conn.close()
            except OSError:
                pass
    # -- direct SDK call -----------------------------------------------------

    def call_tool(self, server_name: str, tool: str,
                  arguments=None) -> str:
        """Call one tool through the proxy (same gating, secret scan
        and receipts as agent traffic) and return its text content.
        Raises PermissionError with the refusal/error message. This
        is the SDK path: Session.mcp_call labels the result."""
        server = self.servers.get(server_name)
        if server is None:
            raise PermissionError(f"unknown MCP server '{server_name}'")
        payload = json.dumps({
            "jsonrpc": "2.0", "id": 2, "method": "tools/call",
            "params": {"name": tool,
                       "arguments": arguments or {}}}).encode()
        if server.transport == "stdio":
            conn = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            conn.settimeout(self.timeout)
            conn.connect(str(self.stdio_socket_path(server_name)))
            try:
                f = conn.makefile("rb")
                conn.sendall(json.dumps({
                    "jsonrpc": "2.0", "id": 1, "method": "initialize",
                    "params": {"protocolVersion": "2024-11-05",
                               "capabilities": {},
                               "clientInfo": {"name": "mandgrid",
                                              "version": "0.2"}}}
                ).encode() + b"\n")
                conn.sendall(json.dumps({
                    "jsonrpc": "2.0",
                    "method": "notifications/initialized"}
                ).encode() + b"\n")
                conn.sendall(payload + b"\n")
                while True:
                    line = f.readline()
                    if not line:
                        raise PermissionError(
                            "MCP server closed the connection")
                    msg = json.loads(line)
                    if msg.get("id") == 2:
                        break
            finally:
                conn.close()
        else:
            conn = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            conn.settimeout(self.timeout)
            conn.connect(str(self.http_socket_path))
            try:
                req = (f"POST /mcp/{server_name} HTTP/1.1\r\n"
                       "Host: 127.0.0.1\r\n"
                       "Content-Type: application/json\r\n"
                       f"Content-Length: {len(payload)}\r\n"
                       "Connection: close\r\n\r\n").encode() + payload
                conn.sendall(req)
                raw = b""
                while True:
                    chunk = conn.recv(65536)
                    if not chunk:
                        break
                    raw += chunk
            finally:
                conn.close()
            body = raw.split(b"\r\n\r\n", 1)[-1]
            msg = json.loads(body)
            if isinstance(msg, list):
                msg = msg[0] if msg else {}
        if "error" in msg:
            raise PermissionError(
                str((msg["error"] or {}).get("message")
                    or "MCP tool call refused"))
        result = msg.get("result") or {}
        texts = [c.get("text", "") for c in result.get("content", [])
                 if isinstance(c, dict) and c.get("type") == "text"]
        if texts:
            return "\n".join(texts)
        return json.dumps(result)
